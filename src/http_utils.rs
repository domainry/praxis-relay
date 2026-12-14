use crate::proof;
use crate::state::{AppState, MAX_RECENT_CONNECTION_PROOFS};
use crate::ticket::ConnectionTicketClaims;
use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, Request, StatusCode, header};
use axum::middleware::Next;
use axum::response::Response;

pub(crate) async fn security_headers(request: Request<Body>, next: Next) -> Response {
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

pub(crate) async fn consume_connection_proof(
    state: &AppState,
    headers: &HeaderMap,
    ticket: &str,
    claims: &ConnectionTicketClaims,
    method: &str,
    target_path: &str,
) -> Result<(), (StatusCode, String)> {
    let target_uri = format!("{}{}", state.public_origin(), target_path);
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
    let mut consumed = state.consumed_connection_proofs().lock().await;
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

pub(crate) fn bearer_ticket(headers: &HeaderMap) -> Result<&str, (StatusCode, String)> {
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

pub(crate) fn reject_browser_or_query(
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

pub(crate) fn invalid_ticket(_error: impl std::fmt::Display) -> (StatusCode, String) {
    (
        StatusCode::UNAUTHORIZED,
        "Relay Connection Ticket is invalid".to_owned(),
    )
}

pub(crate) fn unavailable(error: impl std::fmt::Display) -> (StatusCode, String) {
    (StatusCode::SERVICE_UNAVAILABLE, error.to_string())
}

pub(crate) fn bad_gateway(error: impl std::fmt::Display) -> (StatusCode, String) {
    (StatusCode::BAD_GATEWAY, error.to_string())
}

pub(crate) fn conflict(error: impl std::fmt::Display) -> (StatusCode, String) {
    (StatusCode::CONFLICT, error.to_string())
}

pub(crate) fn too_many_requests(error: impl std::fmt::Display) -> (StatusCode, String) {
    (StatusCode::TOO_MANY_REQUESTS, error.to_string())
}

pub(crate) fn unix_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}
