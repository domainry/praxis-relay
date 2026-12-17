use crate::bizlog::{log_biz_event, trace_id_from_headers};
use crate::http_utils::{
    bearer_ticket, conflict, consume_connection_proof, invalid_ticket, reject_browser_or_query,
    unavailable, unix_seconds,
};
use crate::monitoring;
use crate::state::{
    AppState, BufferedFrame, MAX_ACTIVE_NODE_TUNNELS, MAX_RECENT_NODE_TICKETS,
    MAX_TUNNEL_MESSAGE_BYTES, NodeConnection, RouteScope,
};
use crate::ticket::{ConnectionTicketClaims, TicketPurpose};
use anyhow::Result;
use axum::body::Bytes;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{OriginalUri, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use futures_util::{SinkExt, StreamExt};
use praxis_protocol::{RelayHttpStreamFrame, RelayTunnelMessage};
use tokio::sync::mpsc;

pub(crate) async fn node_tunnel(
    State(state): State<AppState>,
    Path((node_id, runtime_id, route_id)): Path<(String, String, String)>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    websocket: WebSocketUpgrade,
) -> Result<Response, (StatusCode, String)> {
    reject_browser_or_query(&headers, &uri)?;
    let trace_id = trace_id_from_headers(&headers);
    let admission: Result<ConnectionTicketClaims, (StatusCode, String)> = async {
        let ticket = bearer_ticket(&headers)?;
        let claims = state
            .tickets()
            .verify(ticket, TicketPurpose::NodeTunnel)
            .map_err(invalid_ticket)?;
        if claims.node_id != node_id
            || claims.runtime_id != runtime_id
            || claims.route_id != route_id
        {
            return Err(invalid_ticket("scope mismatch"));
        }
        consume_connection_proof(&state, &headers, ticket, &claims, "GET", uri.path()).await?;
        consume_node_ticket(&state, &claims).await?;
        Ok(claims)
    }
    .await;
    state
        .monitoring()
        .record_operation(monitoring::Operation::TicketValidation, admission.is_ok());
    let claims = match admission {
        Ok(claims) => claims,
        Err((status, reason)) => {
            log_biz_event(
                "WARN",
                "praxis-relay",
                "relay.tunnel.rejected",
                trace_id.as_deref(),
                &[
                    ("node_id", serde_json::json!(node_id)),
                    ("runtime_id", serde_json::json!(runtime_id)),
                    ("route_id", serde_json::json!(route_id)),
                    ("stage", serde_json::json!("admission")),
                    ("http_status", serde_json::json!(status.as_u16())),
                    ("error_code", serde_json::json!(reason)),
                ],
            );
            return Err((status, reason));
        }
    };
    let route = RouteScope::from(&claims);
    let generation = uuid::Uuid::now_v7().to_string();
    let (sender, outbound) = mpsc::channel::<RelayTunnelMessage>(256);
    {
        let mut nodes = state.nodes().lock().await;
        if nodes.len() >= MAX_ACTIVE_NODE_TUNNELS {
            state
                .monitoring()
                .record_operation(monitoring::Operation::Tunnel, false);
            log_biz_event(
                "WARN",
                "praxis-relay",
                "relay.tunnel.rejected",
                trace_id.as_deref(),
                &[
                    ("node_id", serde_json::json!(route.node_id)),
                    ("runtime_id", serde_json::json!(route.runtime_id)),
                    ("route_id", serde_json::json!(route.route_id)),
                    ("stage", serde_json::json!("capacity")),
                    ("error_code", serde_json::json!("relay_tunnel_capacity_exhausted")),
                ],
            );
            return Err(unavailable("relay_tunnel_capacity_exhausted"));
        }
        if nodes.contains_key(&route) {
            state
                .monitoring()
                .record_operation(monitoring::Operation::Tunnel, false);
            log_biz_event(
                "WARN",
                "praxis-relay",
                "relay.tunnel.rejected",
                trace_id.as_deref(),
                &[
                    ("node_id", serde_json::json!(route.node_id)),
                    ("runtime_id", serde_json::json!(route.runtime_id)),
                    ("route_id", serde_json::json!(route.route_id)),
                    ("stage", serde_json::json!("route_conflict")),
                    ("error_code", serde_json::json!("route_already_active")),
                ],
            );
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
        .max_message_size(MAX_TUNNEL_MESSAGE_BYTES)
        .max_frame_size(MAX_TUNNEL_MESSAGE_BYTES)
        .on_upgrade(move |socket| async move {
            let started = std::time::Instant::now();
            log_biz_event(
                "INFO",
                "praxis-relay",
                "relay.tunnel.connected",
                trace_id.as_deref(),
                &[
                    ("node_id", serde_json::json!(route.node_id)),
                    ("runtime_id", serde_json::json!(route.runtime_id)),
                    ("route_id", serde_json::json!(route.route_id)),
                    ("generation", serde_json::json!(generation)),
                ],
            );
            let log_route = route.clone();
            let log_generation = generation.clone();
            let result = serve_node(state.clone(), route, generation, outbound, socket).await;
            state
                .monitoring()
                .record_operation(monitoring::Operation::Tunnel, result.is_ok());
            match &result {
                Ok(()) => {
                    log_biz_event(
                        "INFO",
                        "praxis-relay",
                        "relay.tunnel.closed",
                        trace_id.as_deref(),
                        &[
                            ("node_id", serde_json::json!(log_route.node_id)),
                            ("runtime_id", serde_json::json!(log_route.runtime_id)),
                            ("route_id", serde_json::json!(log_route.route_id)),
                            ("generation", serde_json::json!(log_generation)),
                            ("duration_ms", serde_json::json!(started.elapsed().as_millis() as u64)),
                        ],
                    );
                }
                Err(err) => {
                    log_biz_event(
                        "WARN",
                        "praxis-relay",
                        "relay.tunnel.closed",
                        trace_id.as_deref(),
                        &[
                            ("node_id", serde_json::json!(log_route.node_id)),
                            ("runtime_id", serde_json::json!(log_route.runtime_id)),
                            ("route_id", serde_json::json!(log_route.route_id)),
                            ("generation", serde_json::json!(log_generation)),
                            ("duration_ms", serde_json::json!(started.elapsed().as_millis() as u64)),
                            ("error_code", serde_json::json!(err.to_string())),
                            ("retryable", serde_json::json!(true)),
                        ],
                    );
                    tracing::warn!("Relay Node tunnel closed with an error");
                }
            }
        })
        .into_response())
}

async fn consume_node_ticket(
    state: &AppState,
    claims: &ConnectionTicketClaims,
) -> Result<(), (StatusCode, String)> {
    let now = unix_seconds();
    let mut consumed = state.consumed_node_tickets().lock().await;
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
    let session = async {
        while let Some(message) = stream.next().await {
            match message? {
                Message::Text(text) => match serde_json::from_str::<RelayTunnelMessage>(&text)? {
                    RelayTunnelMessage::HttpResponseStart {
                        request_id,
                        payload,
                    } => {
                        deliver_response_frame(
                            &state,
                            &request_id,
                            &route,
                            &generation,
                            RelayHttpStreamFrame::Start { payload },
                            false,
                        )
                        .await?;
                    }
                    RelayTunnelMessage::HttpResponseChunk {
                        request_id,
                        sequence,
                        payload,
                    } => {
                        deliver_response_frame(
                            &state,
                            &request_id,
                            &route,
                            &generation,
                            RelayHttpStreamFrame::Chunk { sequence, payload },
                            false,
                        )
                        .await?;
                    }
                    RelayTunnelMessage::HttpResponseEnd { request_id } => {
                        deliver_response_frame(
                            &state,
                            &request_id,
                            &route,
                            &generation,
                            RelayHttpStreamFrame::End,
                            true,
                        )
                        .await?;
                    }
                    RelayTunnelMessage::HttpResponseError { request_id, reason } => {
                        deliver_response_frame(
                            &state,
                            &request_id,
                            &route,
                            &generation,
                            RelayHttpStreamFrame::Error { reason },
                            true,
                        )
                        .await?;
                    }
                    RelayTunnelMessage::HttpRequest { .. }
                    | RelayTunnelMessage::HttpCancel { .. } => {
                        anyhow::bail!("Node sent a Relay message reserved for the server")
                    }
                },
                Message::Close(_) => break,
                Message::Ping(payload) => sink_ping_not_available(payload),
                _ => {}
            }
        }
        Result::<()>::Ok(())
    }
    .await;
    let current_generation = state
        .nodes()
        .lock()
        .await
        .get(&route)
        .is_some_and(|connection| connection.generation == generation);
    if current_generation {
        state.nodes().lock().await.remove(&route);
    }
    let request_ids = state
        .requests()
        .lock()
        .await
        .iter()
        .filter(|(_, request)| request.route == route && request.generation == generation)
        .map(|(request_id, _)| request_id.clone())
        .collect::<Vec<_>>();
    for request_id in request_ids {
        state.requests().lock().await.remove(&request_id);
    }
    writer.abort();
    session
}

async fn deliver_response_frame(
    state: &AppState,
    request_id: &str,
    route: &RouteScope,
    generation: &str,
    frame: RelayHttpStreamFrame,
    terminal: bool,
) -> Result<()> {
    let sender = {
        let mut requests = state.requests().lock().await;
        match requests.get(request_id) {
            None => return Ok(()),
            Some(request) if &request.route == route && request.generation == generation => {
                let sender = request.sender.clone();
                if terminal {
                    requests.remove(request_id);
                }
                sender
            }
            Some(_) => {
                anyhow::bail!("Node responded to a Relay request owned by another connection")
            }
        }
    };
    let frame_bytes = relay_frame_bytes(&frame).max(1);
    let permit = match state
        .body_slots()
        .clone()
        .try_acquire_many_owned(u32::try_from(frame_bytes).unwrap_or(u32::MAX))
    {
        Ok(permit) => permit,
        Err(_) => {
            state.requests().lock().await.remove(request_id);
            state
                .monitoring()
                .record_backpressure(monitoring::BackpressureKind::ResponseDelivery);
            return Ok(());
        }
    };
    state.monitoring().record_bytes(frame_bytes);
    match sender.try_send(BufferedFrame {
        frame,
        _body_permit: permit,
    }) {
        Ok(()) => Ok(()),
        Err(_) => {
            state.requests().lock().await.remove(request_id);
            state
                .monitoring()
                .record_backpressure(monitoring::BackpressureKind::ResponseDelivery);
            Ok(())
        }
    }
}

fn relay_frame_bytes(frame: &RelayHttpStreamFrame) -> usize {
    match frame {
        RelayHttpStreamFrame::Start { payload } | RelayHttpStreamFrame::Chunk { payload, .. } => {
            payload.len()
        }
        RelayHttpStreamFrame::Error { reason } => reason.len(),
        RelayHttpStreamFrame::End => 1,
    }
}

fn sink_ping_not_available(_payload: Bytes) {}

#[cfg(test)]
mod burst_tests {
    use super::*;
    use crate::state::RESPONSE_CHANNEL_CAPACITY;
    use std::sync::Arc;
    use tokio::sync::Semaphore;

    #[test]
    fn fragmented_history_can_queue_its_end_before_the_http_consumer_runs() {
        let (sender, mut receiver) = mpsc::channel(RESPONSE_CHANNEL_CAPACITY);
        let budget = Arc::new(Semaphore::new(512 * 1024));
        let push = |frame: RelayHttpStreamFrame| {
            let bytes = relay_frame_bytes(&frame) as u32;
            let permit = budget.clone().try_acquire_many_owned(bytes).unwrap();
            assert!(
                sender
                    .try_send(BufferedFrame {
                        frame,
                        _body_permit: permit
                    })
                    .is_ok()
            );
        };
        push(RelayHttpStreamFrame::Start {
            payload: "head".into(),
        });
        for sequence in 0..80 {
            push(RelayHttpStreamFrame::Chunk {
                sequence,
                payload: "x".repeat(4096),
            });
        }
        push(RelayHttpStreamFrame::End);
        assert!(budget.available_permits() < 512 * 1024);
        assert!(matches!(
            receiver.try_recv().unwrap().frame,
            RelayHttpStreamFrame::Start { .. }
        ));
        for expected in 0..80 {
            assert!(matches!(receiver.try_recv().unwrap().frame,
                RelayHttpStreamFrame::Chunk { sequence, .. } if sequence == expected));
        }
        assert!(matches!(
            receiver.try_recv().unwrap().frame,
            RelayHttpStreamFrame::End
        ));
        assert_eq!(budget.available_permits(), 512 * 1024);
    }
}
