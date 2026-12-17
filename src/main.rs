mod bizlog;
mod http_utils;
mod monitoring;
mod monitoring_http;
mod otlp_trace;
mod proof;
mod proxy;
mod secure_file;
mod state;
#[cfg(test)]
mod tests;
mod ticket;
mod tunnel;

use anyhow::Result;
use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::middleware;
use axum::routing::{get, post};
use clap::Parser;
use state::{
    AppState, MAX_MONITORING_TOKEN_BYTES, MAX_RELAY_BODY_BYTES, MonitoringTokenDigest,
    normalize_public_origin,
};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

const HEALTHCHECK_TIMEOUT: Duration = Duration::from_secs(2);
const HEALTHCHECK_MAX_PATH_BYTES: usize = 256;
const HEALTHCHECK_MAX_STATUS_LINE_BYTES: usize = 512;
const PREPARE_FILE_MAX_BYTES: u64 = 1 << 20;

enum UtilityCommand {
    Healthcheck(Option<String>),
    PrepareFile(Option<(PathBuf, PathBuf, String)>),
}

#[derive(Debug, Parser)]
#[command(name = "praxis-relay")]
struct Args {
    #[arg(long, default_value = "0.0.0.0:31910")]
    listen: SocketAddr,

    #[arg(long)]
    identity_trust_bundle: PathBuf,

    #[arg(long)]
    identity_issuer: String,

    #[arg(long)]
    public_origin: String,

    #[arg(long, default_value = "service:praxis-control")]
    ticket_authorized_party: String,

    #[arg(long)]
    monitoring_token_file: PathBuf,
}

fn main() -> Result<()> {
    if let Some(command) = utility_command(std::env::args().skip(1)) {
        let ok = match command {
            UtilityCommand::Healthcheck(url) => url.as_deref().is_some_and(run_healthcheck),
            UtilityCommand::PrepareFile(args) => args
                .as_ref()
                .is_some_and(|(src, dst, mode)| run_prepare_file(src, dst, mode)),
        };
        std::process::exit(if ok { 0 } else { 1 });
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(run_server())
}

async fn run_server() -> Result<()> {
    tracing_subscriber::fmt().with_target(false).init();
    let args = Args::parse();
    let tickets = ticket::TicketVerifier::load(
        args.identity_trust_bundle,
        args.identity_issuer,
        args.ticket_authorized_party,
    )?;
    let monitoring_token = secure_file::read_stable_private_string(
        &args.monitoring_token_file,
        MAX_MONITORING_TOKEN_BYTES,
    )?;
    let monitoring_token = MonitoringTokenDigest::parse(monitoring_token.as_str())?;
    let public_origin = normalize_public_origin(args.public_origin)?;
    let monitoring = Arc::new(monitoring::RelayMonitoring::new());
    monitoring.record_identity_trust(true);
    spawn_trust_bundle_reload(tickets.clone(), monitoring.clone());
    let state = AppState::new(tickets, public_origin, monitoring, monitoring_token);
    let app = Router::new()
        .route("/health", get(health))
        .route(
            "/v1/nodes/{node_id}/runtimes/{runtime_id}/routes/{route_id}/tunnel",
            get(tunnel::node_tunnel),
        )
        .route(
            "/v1/routes/{route_id}/nodes/{node_id}/runtimes/{runtime_id}",
            post(proxy::proxy_http),
        )
        .route(
            monitoring::METRICS_PATH,
            get(monitoring_http::monitoring_metrics),
        )
        .route(
            monitoring::DESCRIPTOR_PATH,
            get(monitoring_http::monitoring_descriptor),
        )
        .route(
            monitoring::SNAPSHOT_PATH,
            get(monitoring_http::monitoring_snapshot),
        )
        .layer(DefaultBodyLimit::max(MAX_RELAY_BODY_BYTES))
        .layer(middleware::from_fn(http_utils::security_headers))
        .layer(middleware::from_fn_with_state(
            otlp_trace::OtlpTracer::from_env("praxis-relay"),
            otlp_trace::trace_middleware,
        ))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind(args.listen).await?;
    tracing::info!(address = %args.listen, "Praxis Relay started");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}

fn utility_command<I>(mut args: I) -> Option<UtilityCommand>
where
    I: Iterator<Item = String>,
{
    let first = args.next()?;
    if first == "--healthcheck" {
        return Some(UtilityCommand::Healthcheck(
            match (args.next(), args.next()) {
                (Some(url), None) => Some(url),
                _ => None,
            },
        ));
    }
    if let Some(url) = first.strip_prefix("--healthcheck=") {
        return Some(UtilityCommand::Healthcheck(match args.next() {
            None => Some(url.to_owned()),
            Some(_) => None,
        }));
    }
    if first == "--prepare-file" {
        return Some(UtilityCommand::PrepareFile(
            match (args.next(), args.next(), args.next(), args.next()) {
                (Some(src), Some(dst), Some(mode), None) => {
                    Some((PathBuf::from(src), PathBuf::from(dst), mode))
                }
                _ => None,
            },
        ));
    }
    None
}

fn parse_octal_mode(mode_str: &str) -> Option<u32> {
    if !(3..=4).contains(&mode_str.len()) || !mode_str.bytes().all(|b| matches!(b, b'0'..=b'7')) {
        return None;
    }
    let mode = u32::from_str_radix(mode_str, 8).ok()?;
    (mode <= 0o777).then_some(mode)
}

fn run_prepare_file(src: &Path, dst: &Path, mode_str: &str) -> bool {
    let Some(mode) = parse_octal_mode(mode_str) else {
        return false;
    };
    let Some(parent) = dst.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return false;
    };
    if dst.file_name().is_none() {
        return false;
    }
    if let Ok(meta) = std::fs::symlink_metadata(dst)
        && (meta.file_type().is_symlink() || meta.is_dir())
    {
        return false;
    }
    let Ok(source) = File::open(src) else {
        return false;
    };
    let mut payload = Vec::new();
    if source
        .take(PREPARE_FILE_MAX_BYTES + 1)
        .read_to_end(&mut payload)
        .is_err()
        || payload.len() as u64 > PREPARE_FILE_MAX_BYTES
    {
        payload.fill(0);
        return false;
    }
    let tmp_path = parent.join(format!(".prepare-file.{}.tmp", std::process::id()));
    let _ = std::fs::remove_file(&tmp_path);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    }
    let Ok(mut file) = options.open(&tmp_path) else {
        payload.fill(0);
        return false;
    };
    let write_result = file.write_all(&payload).and_then(|()| file.sync_all());
    payload.fill(0);
    if write_result.is_err() {
        drop(file);
        let _ = std::fs::remove_file(&tmp_path);
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if file
            .set_permissions(std::fs::Permissions::from_mode(mode))
            .is_err()
        {
            drop(file);
            let _ = std::fs::remove_file(&tmp_path);
            return false;
        }
    }
    #[cfg(not(unix))]
    let _ = mode;
    drop(file);
    if std::fs::rename(&tmp_path, dst).is_err() {
        let _ = std::fs::remove_file(&tmp_path);
        return false;
    }
    true
}

fn parse_loopback_healthcheck_url(url: &str) -> Option<(u16, &str)> {
    let rest = url.strip_prefix("http://127.0.0.1:")?;
    let (port_str, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let port: u16 = port_str.parse().ok()?;
    if port == 0
        || path.len() > HEALTHCHECK_MAX_PATH_BYTES
        || !path.starts_with('/')
        || path.bytes().any(|b| b <= 0x20 || b >= 0x7f || b == b'#')
    {
        return None;
    }
    Some((port, path))
}

fn run_healthcheck(url: &str) -> bool {
    let Some((port, path)) = parse_loopback_healthcheck_url(url) else {
        return false;
    };
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, HEALTHCHECK_TIMEOUT) else {
        return false;
    };
    if stream.set_read_timeout(Some(HEALTHCHECK_TIMEOUT)).is_err()
        || stream.set_write_timeout(Some(HEALTHCHECK_TIMEOUT)).is_err()
    {
        return false;
    }
    let request = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    if stream.write_all(request.as_bytes()).is_err() {
        return false;
    }
    let mut buf = [0u8; HEALTHCHECK_MAX_STATUS_LINE_BYTES];
    let mut read_len = 0;
    while read_len < buf.len() {
        match stream.read(&mut buf[read_len..]) {
            Ok(0) => break,
            Ok(n) => {
                read_len += n;
                if buf[..read_len].contains(&b'\n') {
                    break;
                }
            }
            Err(_) => return false,
        }
    }
    let line_end = buf[..read_len]
        .iter()
        .position(|&b| b == b'\n')
        .unwrap_or(read_len);
    let Ok(status_line) = std::str::from_utf8(&buf[..line_end]) else {
        return false;
    };
    let mut parts = status_line.trim_end_matches('\r').split_ascii_whitespace();
    let Some(version) = parts.next() else {
        return false;
    };
    let Some(code) = parts.next() else {
        return false;
    };
    matches!(version, "HTTP/1.1" | "HTTP/1.0") && matches!(code, "200" | "204")
}

fn spawn_trust_bundle_reload(
    verifier: ticket::TicketVerifier,
    monitoring: Arc<monitoring::RelayMonitoring>,
) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(30));
        interval.tick().await;
        loop {
            interval.tick().await;
            let result = verifier.reload_trust_bundle();
            monitoring.record_identity_trust(result.is_ok());
            if result.is_err() {
                tracing::error!("Identity trust bundle reload rejected; retaining previous keys");
            }
        }
    });
}

async fn health() -> &'static str {
    "ok"
}

#[cfg(test)]
mod utility_tests {
    use super::{
        parse_loopback_healthcheck_url, parse_octal_mode, run_healthcheck, run_prepare_file,
    };
    use std::io::{Read, Write};
    use std::net::TcpListener;

    #[test]
    fn parses_loopback_urls_only() {
        assert_eq!(
            parse_loopback_healthcheck_url("http://127.0.0.1:31910/health"),
            Some((31910, "/health"))
        );
        assert_eq!(
            parse_loopback_healthcheck_url("http://127.0.0.1:31910"),
            Some((31910, "/"))
        );
        assert_eq!(
            parse_loopback_healthcheck_url("http://localhost:31910/health"),
            None
        );
        assert_eq!(
            parse_loopback_healthcheck_url("https://127.0.0.1:31910/health"),
            None
        );
        assert_eq!(
            parse_loopback_healthcheck_url("http://127.0.0.1:0/health"),
            None
        );
        assert_eq!(
            parse_loopback_healthcheck_url("http://127.0.0.1:31910/health\r\nX: 1"),
            None
        );
    }

    #[test]
    fn probes_loopback_http_status_codes() {
        for (response, expected) in [
            ("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", true),
            ("HTTP/1.1 204 No Content\r\n\r\n", true),
            ("HTTP/1.1 503 Service Unavailable\r\n\r\n", false),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
            let port = listener.local_addr().expect("local addr").port();
            let handle = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().expect("accept");
                let mut req = [0u8; 256];
                let _ = stream.read(&mut req);
                stream.write_all(response.as_bytes()).expect("write");
            });
            let url = format!("http://127.0.0.1:{port}/health");
            assert_eq!(run_healthcheck(&url), expected);
            handle.join().expect("join");
        }
    }

    #[test]
    fn prepares_secret_file_with_exact_mode_and_overwrites_readonly_target() {
        assert_eq!(parse_octal_mode("0400"), Some(0o400));
        assert_eq!(parse_octal_mode("400"), Some(0o400));
        assert_eq!(parse_octal_mode("4755"), None);
        assert_eq!(parse_octal_mode("0800"), None);

        let dir =
            std::env::temp_dir().join(format!("praxis-relay-prepare-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let src = dir.join("source-token");
        let dst = dir.join("monitoring-token");
        std::fs::write(&src, b"token-v1\n").expect("write src");

        assert!(run_prepare_file(&src, &dst, "0400"));
        assert_eq!(std::fs::read(&dst).expect("read dst"), b"token-v1\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::symlink_metadata(&dst)
                .expect("meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o400);
        }

        std::fs::write(&src, b"token-v2\n").expect("write src v2");
        assert!(run_prepare_file(&src, &dst, "0400"));
        assert_eq!(std::fs::read(&dst).expect("read dst v2"), b"token-v2\n");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
