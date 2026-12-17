use crate::bizlog::{log_biz_event, trace_id_from_headers};
use crate::http_utils::{
    bad_gateway, bearer_ticket, consume_connection_proof, invalid_ticket, reject_browser_or_query,
    too_many_requests, unavailable,
};
use crate::monitoring;
use crate::state::{
    AppState, HttpCancelGuard, HttpResponseStream, MAX_RELAY_BODY_BYTES, MAX_TUNNEL_MESSAGE_BYTES,
    PendingRequest, RESPONSE_CHANNEL_CAPACITY, RouteScope,
};
use crate::ticket::TicketPurpose;
use axum::body::{Body, Bytes, to_bytes};
use axum::extract::{OriginalUri, Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use praxis_protocol::{RelayHttpStreamFrame, RelayTunnelMessage};
use std::time::Duration;
use tokio::sync::mpsc;

pub(crate) async fn proxy_http(
    State(state): State<AppState>,
    Path((route_id, node_id, runtime_id)): Path<(String, String, String)>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, (StatusCode, String)> {
    reject_browser_or_query(&headers, &uri)?;
    let trace_id = trace_id_from_headers(&headers);
    let route = authorize_client(
        &state,
        &headers,
        uri.path(),
        &route_id,
        &node_id,
        &runtime_id,
    )
    .await?;
    let node = match state.node(&route).await {
        Ok(node) => node,
        Err(error) => {
            state
                .monitoring()
                .record_operation(monitoring::Operation::Forward, false);
            log_biz_event(
                "WARN",
                "praxis-relay",
                "relay.proxy.route_unavailable",
                trace_id.as_deref(),
                &[
                    ("node_id", serde_json::json!(route.node_id)),
                    ("runtime_id", serde_json::json!(route.runtime_id)),
                    ("route_id", serde_json::json!(route.route_id)),
                    ("http_status", serde_json::json!(error.0.as_u16())),
                    ("error_code", serde_json::json!(error.1)),
                    ("retryable", serde_json::json!(true)),
                ],
            );
            return Err(error);
        }
    };
    let permit = match state.request_slots().clone().try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => {
            state
                .monitoring()
                .record_backpressure(monitoring::BackpressureKind::NodeOutbound);
            state
                .monitoring()
                .record_operation(monitoring::Operation::Forward, false);
            log_biz_event(
                "WARN",
                "praxis-relay",
                "relay.proxy.backpressure",
                trace_id.as_deref(),
                &[
                    ("node_id", serde_json::json!(route.node_id)),
                    ("runtime_id", serde_json::json!(route.runtime_id)),
                    ("route_id", serde_json::json!(route.route_id)),
                    ("reason", serde_json::json!("request_concurrency_limit")),
                    ("retryable", serde_json::json!(true)),
                ],
            );
            return Err(too_many_requests("Relay request concurrency limit reached"));
        }
    };
    let declared_body_bytes = declared_body_length(&headers)?;
    let buffered_body_bytes = base64_encoded_length(declared_body_bytes)?;
    let body_permit = match state
        .body_slots()
        .clone()
        .try_acquire_many_owned(u32::try_from(buffered_body_bytes.max(1)).unwrap_or(u32::MAX))
    {
        Ok(permit) => permit,
        Err(_) => {
            state
                .monitoring()
                .record_backpressure(monitoring::BackpressureKind::NodeOutbound);
            state
                .monitoring()
                .record_operation(monitoring::Operation::Forward, false);
            log_biz_event(
                "WARN",
                "praxis-relay",
                "relay.proxy.backpressure",
                trace_id.as_deref(),
                &[
                    ("node_id", serde_json::json!(route.node_id)),
                    ("runtime_id", serde_json::json!(route.runtime_id)),
                    ("route_id", serde_json::json!(route.route_id)),
                    ("reason", serde_json::json!("in_flight_body_limit")),
                    ("retryable", serde_json::json!(true)),
                ],
            );
            return Err(too_many_requests("Relay in-flight body limit reached"));
        }
    };
    let body = to_bytes(body, MAX_RELAY_BODY_BYTES).await.map_err(|_| {
        (
            StatusCode::PAYLOAD_TOO_LARGE,
            "Relay body is too large".to_owned(),
        )
    })?;
    if body.len() != declared_body_bytes {
        return Err((
            StatusCode::BAD_REQUEST,
            "Relay Content-Length does not match the body".to_owned(),
        ));
    }
    let payload = base64::engine::general_purpose::STANDARD.encode(body);
    debug_assert_eq!(payload.len(), buffered_body_bytes);
    state.monitoring().record_bytes(payload.len());
    let request_id = uuid::Uuid::now_v7().to_string();
    let (sender, mut receiver) = mpsc::channel(RESPONSE_CHANNEL_CAPACITY);
    state.requests().lock().await.insert(
        request_id.clone(),
        PendingRequest {
            route: node.route.clone(),
            generation: node.generation.clone(),
            sender,
        },
    );
    let outbound = node.sender.try_send(RelayTunnelMessage::HttpRequest {
        request_id: request_id.clone(),
        runtime_id: praxis_protocol::RuntimeId(runtime_id),
        payload,
    });
    if let Err(error) = outbound {
        state.requests().lock().await.remove(&request_id);
        state
            .monitoring()
            .record_operation(monitoring::Operation::Forward, false);
        return match error {
            mpsc::error::TrySendError::Full(_) => {
                state
                    .monitoring()
                    .record_backpressure(monitoring::BackpressureKind::NodeOutbound);
                Err(too_many_requests("Relay Node tunnel is backpressured"))
            }
            mpsc::error::TrySendError::Closed(_) => {
                Err(unavailable("Relay Node tunnel is unavailable"))
            }
        };
    }
    let first = match tokio::time::timeout(Duration::from_secs(35), receiver.recv()).await {
        Ok(Some(response)) => response,
        Ok(None) => {
            state
                .monitoring()
                .record_operation(monitoring::Operation::Forward, false);
            return Err(unavailable("Relay Node tunnel closed"));
        }
        Err(_) => {
            state.requests().lock().await.remove(&request_id);
            let _ = node.sender.try_send(RelayTunnelMessage::HttpCancel {
                request_id: request_id.clone(),
            });
            state
                .monitoring()
                .record_operation(monitoring::Operation::Forward, false);
            return Err(unavailable("Relay Runtime request timed out"));
        }
    };
    if matches!(&first.frame, RelayHttpStreamFrame::Error { .. }) {
        state
            .monitoring()
            .record_operation(monitoring::Operation::Forward, false);
        return Err(unavailable("Relay Runtime request failed"));
    }
    if !matches!(&first.frame, RelayHttpStreamFrame::Start { .. }) {
        state.requests().lock().await.remove(&request_id);
        let _ = node.sender.try_send(RelayTunnelMessage::HttpCancel {
            request_id: request_id.clone(),
        });
        state
            .monitoring()
            .record_operation(monitoring::Operation::Forward, false);
        return Err(bad_gateway("Relay Node did not start an HTTP response"));
    }

    let stream = futures_util::stream::unfold(
        HttpResponseStream {
            first: Some(first),
            receiver,
            cancel: HttpCancelGuard::new(
                request_id,
                node,
                permit,
                body_permit,
                state.monitoring().clone(),
            ),
        },
        |mut state| async move {
            let buffered = match state.first.take() {
                Some(frame) => frame,
                None => state.receiver.recv().await?,
            };
            let frame = buffered.frame;
            if matches!(
                &frame,
                RelayHttpStreamFrame::End | RelayHttpStreamFrame::Error { .. }
            ) {
                state
                    .cancel
                    .complete(matches!(&frame, RelayHttpStreamFrame::End));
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

pub(crate) fn declared_body_length(headers: &HeaderMap) -> Result<usize, (StatusCode, String)> {
    if headers.contains_key(header::TRANSFER_ENCODING) {
        return Err((
            StatusCode::BAD_REQUEST,
            "Relay requests must not use Transfer-Encoding".to_owned(),
        ));
    }
    let mut values = headers.get_all(header::CONTENT_LENGTH).iter();
    let value = values
        .next()
        .ok_or_else(|| {
            (
                StatusCode::LENGTH_REQUIRED,
                "Relay requests require Content-Length".to_owned(),
            )
        })?
        .to_str()
        .map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                "Relay Content-Length is invalid".to_owned(),
            )
        })?;
    if values.next().is_some() {
        return Err((
            StatusCode::BAD_REQUEST,
            "Relay Content-Length is ambiguous".to_owned(),
        ));
    }
    let length = value.parse::<usize>().map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            "Relay Content-Length is invalid".to_owned(),
        )
    })?;
    if length.to_string() != value {
        return Err((
            StatusCode::BAD_REQUEST,
            "Relay Content-Length is invalid".to_owned(),
        ));
    }
    if length > MAX_RELAY_BODY_BYTES {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            "Relay body is too large".to_owned(),
        ));
    }
    Ok(length)
}

pub(crate) fn base64_encoded_length(bytes: usize) -> Result<usize, (StatusCode, String)> {
    bytes
        .checked_add(2)
        .map(|value| value / 3 * 4)
        .filter(|value| *value <= MAX_TUNNEL_MESSAGE_BYTES)
        .ok_or_else(|| {
            (
                StatusCode::PAYLOAD_TOO_LARGE,
                "Relay body is too large".to_owned(),
            )
        })
}

pub(crate) fn stream_frame(frame: RelayHttpStreamFrame) -> Result<Bytes, std::io::Error> {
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
    let admission: Result<RouteScope, (StatusCode, String)> = async {
        let ticket = bearer_ticket(headers)?;
        let claims = state
            .tickets()
            .verify(ticket, TicketPurpose::ClientProxy)
            .map_err(invalid_ticket)?;
        if claims.node_id != node_id
            || claims.route_id != route_id
            || claims.runtime_id != runtime_id
        {
            return Err(invalid_ticket("scope mismatch"));
        }
        consume_connection_proof(state, headers, ticket, &claims, "POST", target_path).await?;
        Ok(RouteScope::from(&claims))
    }
    .await;
    state
        .monitoring()
        .record_operation(monitoring::Operation::TicketValidation, admission.is_ok());
    admission
}
