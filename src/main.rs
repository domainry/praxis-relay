mod proof;
mod secure_file;
mod ticket;

use anyhow::Result;
use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{DefaultBodyLimit, OriginalUri, Path, State};
use axum::http::{HeaderMap, HeaderValue, Request, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine;
use clap::Parser;
use futures_util::{SinkExt, StreamExt};
use praxis_protocol::{RelayHttpStreamFrame, RelayTunnelMessage};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore, mpsc};

use ticket::{ConnectionTicketClaims, TicketPurpose};

const MAX_RELAY_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_CONCURRENT_REQUESTS: usize = 1024;
const MAX_IN_FLIGHT_BODY_BYTES: usize = 64 * 1024 * 1024;
const MAX_RECENT_NODE_TICKETS: usize = 65_536;
const MAX_RECENT_CONNECTION_PROOFS: usize = 131_072;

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
}

#[derive(Clone)]
struct AppState {
    tickets: ticket::TicketVerifier,
    nodes: Arc<Mutex<HashMap<RouteScope, NodeConnection>>>,
    requests: Arc<Mutex<HashMap<String, PendingRequest>>>,
    consumed_node_tickets: Arc<Mutex<HashMap<String, i64>>>,
    consumed_connection_proofs: Arc<Mutex<HashMap<String, i64>>>,
    public_origin: Arc<str>,
    request_slots: Arc<Semaphore>,
    body_slots: Arc<Semaphore>,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct RouteScope {
    tenant_id: String,
    user_id: String,
    node_id: String,
    runtime_id: String,
    route_id: String,
    authorization_revision: String,
}

impl From<&ConnectionTicketClaims> for RouteScope {
    fn from(claims: &ConnectionTicketClaims) -> Self {
        Self {
            tenant_id: claims.tenant_id.clone(),
            user_id: claims.user_id.clone(),
            node_id: claims.node_id.clone(),
            runtime_id: claims.runtime_id.clone(),
            route_id: claims.route_id.clone(),
            authorization_revision: claims.authorization_revision.clone(),
        }
    }
}

#[derive(Clone)]
struct NodeConnection {
    route: RouteScope,
    generation: String,
    sender: mpsc::Sender<RelayTunnelMessage>,
}

struct PendingRequest {
    route: RouteScope,
    generation: String,
    sender: mpsc::Sender<RelayHttpStreamFrame>,
}

struct HttpCancelGuard {
    request_id: String,
    node: NodeConnection,
    _permit: OwnedSemaphorePermit,
    _body_permit: OwnedSemaphorePermit,
    armed: bool,
}

struct HttpResponseStream {
    first: Option<RelayHttpStreamFrame>,
    receiver: mpsc::Receiver<RelayHttpStreamFrame>,
    cancel: HttpCancelGuard,
}

impl Drop for HttpCancelGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.node.sender.try_send(RelayTunnelMessage::HttpCancel {
                request_id: self.request_id.clone(),
            });
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt().with_target(false).init();
    let args = Args::parse();
    let tickets = ticket::TicketVerifier::load(
        args.identity_trust_bundle,
        args.identity_issuer,
        args.ticket_authorized_party,
    )?;
    let public_origin = normalize_public_origin(args.public_origin)?;
    spawn_trust_bundle_reload(tickets.clone());
    let state = AppState {
        tickets,
        nodes: Arc::default(),
        requests: Arc::default(),
        consumed_node_tickets: Arc::default(),
        consumed_connection_proofs: Arc::default(),
        public_origin: public_origin.into(),
        request_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_REQUESTS)),
        body_slots: Arc::new(Semaphore::new(MAX_IN_FLIGHT_BODY_BYTES)),
    };
    let app = Router::new()
        .route("/health", get(health))
        .route(
            "/v1/nodes/{node_id}/runtimes/{runtime_id}/routes/{route_id}/tunnel",
            get(node_tunnel),
        )
        .route(
            "/v1/routes/{route_id}/nodes/{node_id}/runtimes/{runtime_id}",
            post(proxy_http),
        )
        .layer(DefaultBodyLimit::max(MAX_RELAY_BODY_BYTES))
        .layer(middleware::from_fn(security_headers))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind(args.listen).await?;
    tracing::info!(address = %args.listen, "Praxis Relay started");
    axum::serve(listener, app).await?;
    Ok(())
}

fn spawn_trust_bundle_reload(verifier: ticket::TicketVerifier) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(30));
        interval.tick().await;
        loop {
            interval.tick().await;
            if let Err(error) = verifier.reload_trust_bundle() {
                tracing::error!(%error, "Identity trust bundle reload rejected; retaining previous keys");
            }
        }
    });
}

async fn security_headers(request: Request<Body>, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    response
}

async fn health() -> &'static str {
    "ok"
}

async fn node_tunnel(
    State(state): State<AppState>,
    Path((node_id, runtime_id, route_id)): Path<(String, String, String)>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    websocket: WebSocketUpgrade,
) -> Result<Response, (StatusCode, String)> {
    reject_browser_or_query(&headers, &uri)?;
    let claims = state
        .tickets
        .verify(bearer_ticket(&headers)?, TicketPurpose::NodeTunnel)
        .map_err(invalid_ticket)?;
    if claims.node_id != node_id || claims.runtime_id != runtime_id || claims.route_id != route_id {
        return Err(invalid_ticket("scope mismatch"));
    }
    consume_connection_proof(
        &state,
        &headers,
        bearer_ticket(&headers)?,
        &claims,
        "GET",
        uri.path(),
    )
    .await?;
    consume_node_ticket(&state, &claims).await?;
    let route = RouteScope::from(&claims);
    let generation = uuid::Uuid::now_v7().to_string();
    let (sender, outbound) = mpsc::channel::<RelayTunnelMessage>(256);
    {
        let mut nodes = state.nodes.lock().await;
        if nodes.contains_key(&route) {
            return Err(conflict("Relay route already has an active Node tunnel"));
        }
        nodes.insert(
            route.clone(),
            NodeConnection {
                route: route.clone(),
                generation: generation.clone(),
                sender,
            },
        );
    }
    Ok(websocket
        .max_message_size(MAX_RELAY_BODY_BYTES)
        .max_frame_size(MAX_RELAY_BODY_BYTES)
        .on_upgrade(move |socket| async move {
            if let Err(error) = serve_node(state, route, generation, outbound, socket).await {
                tracing::warn!(%error, "Relay Node tunnel closed with an error");
            }
        })
        .into_response())
}

async fn consume_node_ticket(
    state: &AppState,
    claims: &ConnectionTicketClaims,
) -> Result<(), (StatusCode, String)> {
    let now = unix_seconds();
    let mut consumed = state.consumed_node_tickets.lock().await;
    consumed.retain(|_, expires_at| *expires_at > now);
    if consumed.len() >= MAX_RECENT_NODE_TICKETS {
        return Err(unavailable("Relay Node ticket replay cache is full"));
    }
    if consumed
        .insert(claims.token_id.clone(), claims.expires_at)
        .is_some()
    {
        return Err(invalid_ticket("Node tunnel ticket was already consumed"));
    }
    Ok(())
}

async fn serve_node(
    state: AppState,
    route: RouteScope,
    generation: String,
    mut outbound: mpsc::Receiver<RelayTunnelMessage>,
    socket: WebSocket,
) -> Result<()> {
    let (mut sink, mut stream) = socket.split();
    let writer = tokio::spawn(async move {
        while let Some(message) = outbound.recv().await {
            sink.send(Message::Text(serde_json::to_string(&message)?.into()))
                .await?;
        }
        Result::<()>::Ok(())
    });
    while let Some(message) = stream.next().await {
        match message? {
            Message::Text(text) => match serde_json::from_str::<RelayTunnelMessage>(&text)? {
                RelayTunnelMessage::HttpResponseStart {
                    request_id,
                    payload,
                } => {
                    if let Some(sender) =
                        response_sender(&state, &request_id, &route, &generation).await?
                    {
                        let _ = sender.send(RelayHttpStreamFrame::Start { payload }).await;
                    }
                }
                RelayTunnelMessage::HttpResponseChunk {
                    request_id,
                    sequence,
                    payload,
                } => {
                    if let Some(sender) =
                        response_sender(&state, &request_id, &route, &generation).await?
                    {
                        let _ = sender
                            .send(RelayHttpStreamFrame::Chunk { sequence, payload })
                            .await;
                    }
                }
                RelayTunnelMessage::HttpResponseEnd { request_id } => {
                    if let Some(request) =
                        take_response_request(&state, &request_id, &route, &generation).await?
                    {
                        let _ = request.sender.send(RelayHttpStreamFrame::End).await;
                    }
                }
                RelayTunnelMessage::HttpResponseError { request_id, reason } => {
                    if let Some(request) =
                        take_response_request(&state, &request_id, &route, &generation).await?
                    {
                        let _ = request
                            .sender
                            .send(RelayHttpStreamFrame::Error { reason })
                            .await;
                    }
                }
                RelayTunnelMessage::HttpRequest { .. } | RelayTunnelMessage::HttpCancel { .. } => {
                    anyhow::bail!("Node sent a Relay message reserved for the server")
                }
            },
            Message::Close(_) => break,
            Message::Ping(payload) => sink_ping_not_available(payload),
            _ => {}
        }
    }
    let current_generation = state
        .nodes
        .lock()
        .await
        .get(&route)
        .is_some_and(|connection| connection.generation == generation);
    if current_generation {
        state.nodes.lock().await.remove(&route);
    }
    let request_ids = state
        .requests
        .lock()
        .await
        .iter()
        .filter(|(_, request)| request.route == route && request.generation == generation)
        .map(|(request_id, _)| request_id.clone())
        .collect::<Vec<_>>();
    for request_id in request_ids {
        state.requests.lock().await.remove(&request_id);
    }
    writer.abort();
    Ok(())
}

async fn response_sender(
    state: &AppState,
    request_id: &str,
    route: &RouteScope,
    generation: &str,
) -> Result<Option<mpsc::Sender<RelayHttpStreamFrame>>> {
    let requests = state.requests.lock().await;
    match requests.get(request_id) {
        None => Ok(None),
        Some(request) if &request.route == route && request.generation == generation => {
            Ok(Some(request.sender.clone()))
        }
        Some(_) => anyhow::bail!("Node responded to a Relay request owned by another connection"),
    }
}

async fn take_response_request(
    state: &AppState,
    request_id: &str,
    route: &RouteScope,
    generation: &str,
) -> Result<Option<PendingRequest>> {
    let mut requests = state.requests.lock().await;
    match requests.get(request_id) {
        None => Ok(None),
        Some(request) if &request.route == route && request.generation == generation => {
            Ok(requests.remove(request_id))
        }
        Some(_) => anyhow::bail!("Node responded to a Relay request owned by another connection"),
    }
}

fn sink_ping_not_available(_payload: Bytes) {}

async fn proxy_http(
    State(state): State<AppState>,
    Path((route_id, node_id, runtime_id)): Path<(String, String, String)>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, (StatusCode, String)> {
    reject_browser_or_query(&headers, &uri)?;
    let route = authorize_client(
        &state,
        &headers,
        uri.path(),
        &route_id,
        &node_id,
        &runtime_id,
    )
    .await?;
    let node = node(&state, &route).await?;
    let permit = state
        .request_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| too_many_requests("Relay request concurrency limit reached"))?;
    let body_permit = state
        .body_slots
        .clone()
        .try_acquire_many_owned(body.len().max(1) as u32)
        .map_err(|_| too_many_requests("Relay in-flight body limit reached"))?;
    let request_id = uuid::Uuid::now_v7().to_string();
    let (sender, mut receiver) = mpsc::channel(64);
    state.requests.lock().await.insert(
        request_id.clone(),
        PendingRequest {
            route: node.route.clone(),
            generation: node.generation.clone(),
            sender,
        },
    );
    if node
        .sender
        .send(RelayTunnelMessage::HttpRequest {
            request_id: request_id.clone(),
            runtime_id: praxis_protocol::RuntimeId(runtime_id),
            payload: base64::engine::general_purpose::STANDARD.encode(body),
        })
        .await
        .is_err()
    {
        state.requests.lock().await.remove(&request_id);
        return Err(unavailable("Relay Node tunnel is unavailable"));
    }
    let first = match tokio::time::timeout(Duration::from_secs(35), receiver.recv()).await {
        Ok(Some(response)) => response,
        Ok(None) => return Err(unavailable("Relay Node tunnel closed")),
        Err(_) => {
            state.requests.lock().await.remove(&request_id);
            let _ = node.sender.try_send(RelayTunnelMessage::HttpCancel {
                request_id: request_id.clone(),
            });
            return Err(unavailable("Relay Runtime request timed out"));
        }
    };
    if matches!(first, RelayHttpStreamFrame::Error { .. }) {
        return Err(unavailable("Relay Runtime request failed"));
    }
    if !matches!(first, RelayHttpStreamFrame::Start { .. }) {
        state.requests.lock().await.remove(&request_id);
        let _ = node.sender.try_send(RelayTunnelMessage::HttpCancel {
            request_id: request_id.clone(),
        });
        return Err(bad_gateway("Relay Node did not start an HTTP response"));
    }

    let stream = futures_util::stream::unfold(
        HttpResponseStream {
            first: Some(first),
            receiver,
            cancel: HttpCancelGuard {
                request_id,
                node,
                _permit: permit,
                _body_permit: body_permit,
                armed: true,
            },
        },
        |mut state| async move {
            let frame = match state.first.take() {
                Some(frame) => frame,
                None => state.receiver.recv().await?,
            };
            if matches!(
                frame,
                RelayHttpStreamFrame::End | RelayHttpStreamFrame::Error { .. }
            ) {
                state.cancel.armed = false;
            }
            Some((stream_frame(frame), state))
        },
    );
    Ok((
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-ndjson"),
        )],
        Body::from_stream(stream),
    )
        .into_response())
}

fn stream_frame(frame: RelayHttpStreamFrame) -> Result<Bytes, std::io::Error> {
    let frame = match frame {
        RelayHttpStreamFrame::Error { .. } => RelayHttpStreamFrame::Error {
            reason: "relay_runtime_error".to_owned(),
        },
        frame => frame,
    };
    let mut encoded = serde_json::to_vec(&frame).map_err(std::io::Error::other)?;
    encoded.push(b'\n');
    Ok(Bytes::from(encoded))
}

async fn authorize_client(
    state: &AppState,
    headers: &HeaderMap,
    target_path: &str,
    route_id: &str,
    node_id: &str,
    runtime_id: &str,
) -> Result<RouteScope, (StatusCode, String)> {
    let ticket = bearer_ticket(headers)?;
    let claims = state
        .tickets
        .verify(ticket, TicketPurpose::ClientProxy)
        .map_err(invalid_ticket)?;
    if claims.node_id != node_id || claims.route_id != route_id || claims.runtime_id != runtime_id {
        return Err(invalid_ticket("scope mismatch"));
    }
    consume_connection_proof(state, headers, ticket, &claims, "POST", target_path).await?;
    Ok(RouteScope::from(&claims))
}

async fn consume_connection_proof(
    state: &AppState,
    headers: &HeaderMap,
    ticket: &str,
    claims: &ConnectionTicketClaims,
    method: &str,
    target_path: &str,
) -> Result<(), (StatusCode, String)> {
    let target_uri = format!("{}{}", state.public_origin, target_path);
    let verified = proof::verify(
        connection_proof(headers)?,
        ticket,
        &claims.proof_key_thumbprint,
        method,
        &target_uri,
        unix_seconds(),
    )
    .map_err(invalid_ticket)?;
    let now = unix_seconds();
    let mut consumed = state.consumed_connection_proofs.lock().await;
    consumed.retain(|_, expires_at| *expires_at > now);
    if consumed.len() >= MAX_RECENT_CONNECTION_PROOFS {
        return Err(unavailable("Relay connection proof replay cache is full"));
    }
    if consumed
        .insert(verified.replay_key, claims.expires_at)
        .is_some()
    {
        return Err(invalid_ticket("Connection proof was already consumed"));
    }
    Ok(())
}

fn connection_proof(headers: &HeaderMap) -> Result<&str, (StatusCode, String)> {
    let name = axum::http::HeaderName::from_static("dpop");
    let mut values = headers.get_all(name).iter();
    let value = values
        .next()
        .ok_or_else(|| invalid_ticket("missing DPoP header"))?;
    if values.next().is_some() {
        return Err(invalid_ticket("duplicate DPoP header"));
    }
    let value = value
        .to_str()
        .map_err(|_| invalid_ticket("DPoP header is not text"))?;
    if value.is_empty() || value != value.trim() {
        return Err(invalid_ticket("DPoP header is invalid"));
    }
    Ok(value)
}

fn bearer_ticket(headers: &HeaderMap) -> Result<&str, (StatusCode, String)> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let value = values
        .next()
        .ok_or_else(|| invalid_ticket("missing Authorization header"))?;
    if values.next().is_some() {
        return Err(invalid_ticket("duplicate Authorization header"));
    }
    let value = value
        .to_str()
        .map_err(|_| invalid_ticket("Authorization header is not text"))?;
    let ticket = value
        .strip_prefix("Bearer ")
        .filter(|ticket| {
            !ticket.is_empty() && !ticket.bytes().any(|byte| byte.is_ascii_whitespace())
        })
        .ok_or_else(|| invalid_ticket("Bearer scheme is invalid"))?;
    Ok(ticket)
}

async fn node(
    state: &AppState,
    route: &RouteScope,
) -> Result<NodeConnection, (StatusCode, String)> {
    state
        .nodes
        .lock()
        .await
        .get(route)
        .cloned()
        .ok_or_else(|| unavailable("Relay Node is offline"))
}

fn reject_browser_or_query(
    headers: &HeaderMap,
    uri: &axum::http::Uri,
) -> Result<(), (StatusCode, String)> {
    if headers.contains_key(header::ORIGIN) {
        return Err((
            StatusCode::FORBIDDEN,
            "Browser Origin is not allowed on the Relay data plane".to_owned(),
        ));
    }
    if uri.query().is_some() {
        return Err((
            StatusCode::BAD_REQUEST,
            "Relay requests must not contain a query string".to_owned(),
        ));
    }
    Ok(())
}

fn invalid_ticket(_error: impl std::fmt::Display) -> (StatusCode, String) {
    (
        StatusCode::UNAUTHORIZED,
        "Relay Connection Ticket is invalid".to_owned(),
    )
}

fn normalize_public_origin(value: String) -> Result<String> {
    let origin = value.trim().trim_end_matches('/').to_owned();
    let secure_https = origin
        .strip_prefix("https://")
        .is_some_and(valid_origin_authority);
    let local_http = origin
        .strip_prefix("http://")
        .is_some_and(loopback_origin_authority);
    anyhow::ensure!(
        (secure_https || local_http)
            && !origin.contains('?')
            && !origin.contains('#')
            && !origin.bytes().any(|byte| byte.is_ascii_whitespace()),
        "Relay public origin must be HTTPS or loopback HTTP and contain no path, query, or fragment"
    );
    Ok(origin)
}

fn valid_origin_authority(value: &str) -> bool {
    !value.is_empty() && !value.contains('/') && !value.contains('@') && !value.starts_with(':')
}

fn loopback_origin_authority(value: &str) -> bool {
    if value.contains('/') || value.contains('@') {
        return false;
    }
    let (host, port) = if let Some(port) = value.strip_prefix("localhost:") {
        ("localhost", Some(port))
    } else if let Some(port) = value.strip_prefix("127.0.0.1:") {
        ("127.0.0.1", Some(port))
    } else if let Some(port) = value.strip_prefix("[::1]:") {
        ("[::1]", Some(port))
    } else {
        (value, None)
    };
    matches!(host, "localhost" | "127.0.0.1" | "[::1]")
        && port.is_none_or(|value| {
            !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit())
        })
}

fn unavailable(error: impl std::fmt::Display) -> (StatusCode, String) {
    (StatusCode::SERVICE_UNAVAILABLE, error.to_string())
}

fn bad_gateway(error: impl std::fmt::Display) -> (StatusCode, String) {
    (StatusCode::BAD_GATEWAY, error.to_string())
}

fn conflict(error: impl std::fmt::Display) -> (StatusCode, String) {
    (StatusCode::CONFLICT, error.to_string())
}

fn too_many_requests(error: impl std::fmt::Display) -> (StatusCode, String) {
    (StatusCode::TOO_MANY_REQUESTS, error.to_string())
}

fn unix_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bearer_ticket_requires_one_exact_bearer_header() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer header.payload.signature"),
        );
        assert_eq!(bearer_ticket(&headers).unwrap(), "header.payload.signature");

        headers.append(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer second.ticket.value"),
        );
        assert!(bearer_ticket(&headers).is_err());

        let mut wrong_scheme = HeaderMap::new();
        wrong_scheme.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Basic header.payload.signature"),
        );
        assert!(bearer_ticket(&wrong_scheme).is_err());
    }

    #[test]
    fn relay_data_plane_rejects_browser_origins_and_query_strings() {
        let clean = HeaderMap::new();
        assert!(reject_browser_or_query(&clean, &"/v1/routes/route-a".parse().unwrap()).is_ok());
        assert!(
            reject_browser_or_query(&clean, &"/v1/routes/route-a?ticket=secret".parse().unwrap())
                .is_err()
        );

        let mut browser = HeaderMap::new();
        browser.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://console.example.com"),
        );
        assert!(reject_browser_or_query(&browser, &"/v1/routes/route-a".parse().unwrap()).is_err());
    }

    #[test]
    fn route_scope_keeps_tenant_user_and_authorization_revision() {
        let claims = ConnectionTicketClaims {
            token_id: "cti-a".to_owned(),
            tenant_id: "tenant-a".to_owned(),
            user_id: "user-a".to_owned(),
            runtime_id: "runtime-a".to_owned(),
            node_id: "node-a".to_owned(),
            route_id: "route-a".to_owned(),
            purpose: TicketPurpose::ClientProxy,
            authorization_revision: "revision-a".to_owned(),
            proof_key_thumbprint: base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode([0_u8; 32]),
            expires_at: 1_800_000_060,
        };
        let scope = RouteScope::from(&claims);
        assert_eq!(scope.tenant_id, "tenant-a");
        assert_eq!(scope.user_id, "user-a");
        assert_eq!(scope.authorization_revision, "revision-a");
    }

    #[test]
    fn runtime_error_details_are_not_reflected_to_clients() {
        let encoded = stream_frame(RelayHttpStreamFrame::Error {
            reason: "provider token leaked in upstream error".to_owned(),
        })
        .unwrap();
        let frame: RelayHttpStreamFrame = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(
            frame,
            RelayHttpStreamFrame::Error {
                reason: "relay_runtime_error".to_owned()
            }
        );
    }
}
