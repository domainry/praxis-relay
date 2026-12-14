use crate::monitoring;
use crate::state::{
    AppState, MAX_ACTIVE_NODE_TUNNELS, MAX_CONCURRENT_REQUESTS, MAX_IN_FLIGHT_BODY_BYTES,
    MAX_RECENT_CONNECTION_PROOFS, MAX_RECENT_NODE_TICKETS, MonitoringTokenDigest,
};
use axum::extract::{ConnectInfo, OriginalUri, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use std::net::SocketAddr;

pub(crate) const MONITORING_TOKEN_HEADER: &str = "x-praxis-monitoring-token";

pub(crate) async fn monitoring_descriptor(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
) -> Result<axum::Json<monitoring::ProtocolDescriptor>, StatusCode> {
    authorize_monitoring(state.monitoring_token(), peer, &uri, &headers)?;
    require_json_accept(&headers)?;
    Ok(axum::Json(state.monitoring().descriptor()))
}

pub(crate) async fn monitoring_snapshot(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
) -> Result<axum::Json<monitoring::ObservationEnvelope>, StatusCode> {
    authorize_monitoring(state.monitoring_token(), peer, &uri, &headers)?;
    require_json_accept(&headers)?;
    Ok(axum::Json(
        state.monitoring().snapshot(monitoring_facts(&state).await),
    ))
}

pub(crate) async fn monitoring_metrics(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
) -> Result<impl IntoResponse, StatusCode> {
    authorize_monitoring(state.monitoring_token(), peer, &uri, &headers)?;
    if headers.get_all(header::ACCEPT).iter().count() > 1 {
        return Err(StatusCode::BAD_REQUEST);
    }
    let snapshot = state.monitoring().snapshot(monitoring_facts(&state).await);
    Ok((
        [(
            header::CONTENT_TYPE,
            "application/openmetrics-text; version=1.0.0; charset=utf-8",
        )],
        monitoring::write_openmetrics(&snapshot),
    ))
}

pub(crate) fn authorize_monitoring(
    expected: &MonitoringTokenDigest,
    peer: SocketAddr,
    uri: &axum::http::Uri,
    headers: &HeaderMap,
) -> Result<(), StatusCode> {
    if !peer.ip().is_loopback()
        || uri.query().is_some()
        || [
            "authorization",
            "cookie",
            "origin",
            "referer",
            "forwarded",
            "x-forwarded-for",
            "x-forwarded-host",
            "x-forwarded-proto",
            "x-tenant-id",
            "x-domainry-tenant-id",
            "x-praxis-tenant-id",
            "x-user-id",
            "x-domainry-user-id",
            "x-principal-id",
            "x-authorization-revision",
            "dpop",
            "idempotency-key",
            "content-type",
            "content-encoding",
            "content-length",
            "transfer-encoding",
        ]
        .iter()
        .any(|name| headers.contains_key(*name))
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut values = headers.get_all(MONITORING_TOKEN_HEADER).iter();
    let supplied = values.next().and_then(|value| value.to_str().ok());
    if values.next().is_none() && supplied.is_some_and(|token| expected.matches(token)) {
        Ok(())
    } else {
        Err(StatusCode::UNAUTHORIZED)
    }
}

fn require_json_accept(headers: &HeaderMap) -> Result<(), StatusCode> {
    let mut values = headers.get_all(header::ACCEPT).iter();
    let value = values.next().and_then(|value| value.to_str().ok());
    if values.next().is_none()
        && value.is_some_and(|value| value.trim().eq_ignore_ascii_case("application/json"))
    {
        Ok(())
    } else {
        Err(StatusCode::BAD_REQUEST)
    }
}

async fn monitoring_facts(state: &AppState) -> monitoring::RelayFacts {
    let (active_tunnels, stale_tunnels, node_outbound_depth, node_outbound_limit) = {
        let nodes = state.nodes().lock().await;
        let stale = nodes
            .values()
            .filter(|connection| connection.sender.is_closed())
            .count();
        let depth = nodes.values().fold(0_usize, |total, connection| {
            total.saturating_add(
                connection
                    .sender
                    .max_capacity()
                    .saturating_sub(connection.sender.capacity()),
            )
        });
        let limit = nodes.values().fold(0_usize, |total, connection| {
            total.saturating_add(connection.sender.max_capacity())
        });
        (nodes.len(), stale, depth, limit)
    };
    let (response_delivery_depth, response_delivery_limit) = {
        let requests = state.requests().lock().await;
        let depth = requests.values().fold(0_usize, |total, request| {
            total.saturating_add(
                request
                    .sender
                    .max_capacity()
                    .saturating_sub(request.sender.capacity()),
            )
        });
        let limit = requests.values().fold(0_usize, |total, request| {
            total.saturating_add(request.sender.max_capacity())
        });
        (depth, limit)
    };
    let node_ticket_entries = state.consumed_node_tickets().lock().await.len();
    let connection_proof_entries = state.consumed_connection_proofs().lock().await.len();
    let replay_cache_entries = node_ticket_entries.saturating_add(connection_proof_entries);
    monitoring::RelayFacts {
        active_tunnels,
        tunnel_limit: MAX_ACTIVE_NODE_TUNNELS,
        stale_tunnels,
        active_connections: MAX_CONCURRENT_REQUESTS
            .saturating_sub(state.request_slots().available_permits()),
        connection_limit: MAX_CONCURRENT_REQUESTS,
        in_flight_bytes: MAX_IN_FLIGHT_BODY_BYTES
            .saturating_sub(state.body_slots().available_permits()),
        in_flight_byte_limit: MAX_IN_FLIGHT_BODY_BYTES,
        replay_cache_entries,
        replay_cache_limit: MAX_RECENT_NODE_TICKETS + MAX_RECENT_CONNECTION_PROOFS,
        node_outbound_depth,
        node_outbound_limit,
        response_delivery_depth,
        response_delivery_limit,
    }
}
