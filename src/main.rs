mod ticket;

use anyhow::{Context, Result};
use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine;
use clap::Parser;
use domainry_code_protocol::{RelayAudience, RelayHttpStreamFrame, RelayTunnelMessage};
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, mpsc};
use tower_http::cors::{Any, CorsLayer};

const MAX_RELAY_BODY_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Parser)]
#[command(name = "domainry-code-relay")]
struct Args {
    #[arg(long, default_value = "0.0.0.0:31910")]
    listen: SocketAddr,
}

#[derive(Clone)]
struct AppState {
    tickets: ticket::TicketVerifier,
    nodes: Arc<Mutex<HashMap<String, NodeConnection>>>,
    requests: Arc<Mutex<HashMap<String, PendingRequest>>>,
}

#[derive(Clone)]
struct NodeConnection {
    node_id: String,
    generation: String,
    sender: mpsc::UnboundedSender<RelayTunnelMessage>,
}

struct PendingRequest {
    node_id: String,
    generation: String,
    sender: mpsc::Sender<RelayHttpStreamFrame>,
}

struct HttpCancelGuard {
    request_id: String,
    node: NodeConnection,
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
            let _ = self.node.sender.send(RelayTunnelMessage::HttpCancel {
                request_id: self.request_id.clone(),
            });
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt().with_target(false).init();
    let args = Args::parse();
    let secret = std::env::var("DOMAINRY_RELAY_SHARED_SECRET")
        .context("DOMAINRY_RELAY_SHARED_SECRET is required")?;
    let state = AppState {
        tickets: ticket::TicketVerifier::new(secret)?,
        nodes: Arc::default(),
        requests: Arc::default(),
    };
    let app = Router::new()
        .route("/health", get(health))
        .route("/v1/nodes/{node_id}/tunnel", get(node_tunnel))
        .route(
            "/v1/proxy/{workspace_id}/{node_id}/{runtime_id}",
            post(proxy_http),
        )
        .layer(DefaultBodyLimit::max(MAX_RELAY_BODY_BYTES))
        .layer(
            CorsLayer::new()
                .allow_origin(Any)
                .allow_methods(Any)
                .allow_headers(Any),
        )
        .with_state(state);
    let listener = tokio::net::TcpListener::bind(args.listen).await?;
    tracing::info!(address = %args.listen, "Domainry Code Relay started");
    axum::serve(listener, app).await?;
    Ok(())
}

async fn health() -> &'static str {
    "ok"
}

async fn node_tunnel(
    State(state): State<AppState>,
    Path(node_id): Path<String>,
    headers: HeaderMap,
    websocket: WebSocketUpgrade,
) -> Result<Response, (StatusCode, String)> {
    let claims = state
        .tickets
        .verify(bearer_ticket(&headers)?)
        .map_err(unauthorized)?;
    if claims.audience != RelayAudience::Node || claims.node_id.0 != node_id {
        return Err(unauthorized("Relay Node ticket scope does not match path"));
    }
    Ok(websocket
        .on_upgrade(move |socket| async move {
            if let Err(error) = serve_node(state, node_id, socket).await {
                tracing::warn!(%error, "Relay Node tunnel closed with an error");
            }
        })
        .into_response())
}

async fn serve_node(state: AppState, node_id: String, socket: WebSocket) -> Result<()> {
    let generation = uuid::Uuid::now_v7().to_string();
    let (sender, mut outbound) = mpsc::unbounded_channel::<RelayTunnelMessage>();
    state.nodes.lock().await.insert(
        node_id.clone(),
        NodeConnection {
            node_id: node_id.clone(),
            generation: generation.clone(),
            sender,
        },
    );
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
                        response_sender(&state, &request_id, &node_id, &generation).await?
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
                        response_sender(&state, &request_id, &node_id, &generation).await?
                    {
                        let _ = sender
                            .send(RelayHttpStreamFrame::Chunk { sequence, payload })
                            .await;
                    }
                }
                RelayTunnelMessage::HttpResponseEnd { request_id } => {
                    if let Some(request) =
                        take_response_request(&state, &request_id, &node_id, &generation).await?
                    {
                        let _ = request.sender.send(RelayHttpStreamFrame::End).await;
                    }
                }
                RelayTunnelMessage::HttpResponseError { request_id, reason } => {
                    if let Some(request) =
                        take_response_request(&state, &request_id, &node_id, &generation).await?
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
        .get(&node_id)
        .is_some_and(|connection| connection.generation == generation);
    if current_generation {
        state.nodes.lock().await.remove(&node_id);
    }
    let request_ids = state
        .requests
        .lock()
        .await
        .iter()
        .filter(|(_, request)| request.node_id == node_id && request.generation == generation)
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
    node_id: &str,
    generation: &str,
) -> Result<Option<mpsc::Sender<RelayHttpStreamFrame>>> {
    let requests = state.requests.lock().await;
    match requests.get(request_id) {
        None => Ok(None),
        Some(request) if request.node_id == node_id && request.generation == generation => {
            Ok(Some(request.sender.clone()))
        }
        Some(_) => anyhow::bail!("Node responded to a Relay request owned by another connection"),
    }
}

async fn take_response_request(
    state: &AppState,
    request_id: &str,
    node_id: &str,
    generation: &str,
) -> Result<Option<PendingRequest>> {
    let mut requests = state.requests.lock().await;
    match requests.get(request_id) {
        None => Ok(None),
        Some(request) if request.node_id == node_id && request.generation == generation => {
            Ok(requests.remove(request_id))
        }
        Some(_) => anyhow::bail!("Node responded to a Relay request owned by another connection"),
    }
}

fn sink_ping_not_available(_payload: Bytes) {}

async fn proxy_http(
    State(state): State<AppState>,
    Path((workspace_id, node_id, runtime_id)): Path<(String, String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, (StatusCode, String)> {
    authorize_client(
        &state,
        bearer_ticket(&headers)?,
        &workspace_id,
        &node_id,
        &runtime_id,
    )?;
    let node = node(&state, &node_id).await?;
    let request_id = uuid::Uuid::now_v7().to_string();
    let (sender, mut receiver) = mpsc::channel(64);
    state.requests.lock().await.insert(
        request_id.clone(),
        PendingRequest {
            node_id: node_id.clone(),
            generation: node.generation.clone(),
            sender,
        },
    );
    if node
        .sender
        .send(RelayTunnelMessage::HttpRequest {
            request_id: request_id.clone(),
            runtime_id: domainry_code_protocol::RuntimeId(runtime_id),
            payload: base64::engine::general_purpose::STANDARD.encode(body),
        })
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
            let _ = node.sender.send(RelayTunnelMessage::HttpCancel {
                request_id: request_id.clone(),
            });
            return Err(unavailable("Relay Runtime request timed out"));
        }
    };
    if let RelayHttpStreamFrame::Error { reason } = &first {
        return Err(unavailable(reason.clone()));
    }
    if !matches!(first, RelayHttpStreamFrame::Start { .. }) {
        state.requests.lock().await.remove(&request_id);
        let _ = node.sender.send(RelayTunnelMessage::HttpCancel {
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
    let mut encoded = serde_json::to_vec(&frame).map_err(std::io::Error::other)?;
    encoded.push(b'\n');
    Ok(Bytes::from(encoded))
}

fn authorize_client(
    state: &AppState,
    ticket: &str,
    workspace_id: &str,
    node_id: &str,
    runtime_id: &str,
) -> Result<(), (StatusCode, String)> {
    let claims = state.tickets.verify(ticket).map_err(unauthorized)?;
    if claims.audience != RelayAudience::Client
        || claims.node_id.0 != node_id
        || claims.workspace_id.as_ref().map(|value| value.0.as_str()) != Some(workspace_id)
        || claims.runtime_id.as_ref().map(|value| value.0.as_str()) != Some(runtime_id)
    {
        return Err(unauthorized(
            "Relay client ticket scope does not match path",
        ));
    }
    Ok(())
}

fn bearer_ticket(headers: &HeaderMap) -> Result<&str, (StatusCode, String)> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .filter(|ticket| !ticket.is_empty())
        .ok_or_else(|| unauthorized("Relay Bearer ticket is required"))
}

async fn node(state: &AppState, node_id: &str) -> Result<NodeConnection, (StatusCode, String)> {
    state
        .nodes
        .lock()
        .await
        .get(node_id)
        .cloned()
        .ok_or_else(|| unavailable("Relay Node is offline"))
}

fn unauthorized(error: impl std::fmt::Display) -> (StatusCode, String) {
    (StatusCode::UNAUTHORIZED, error.to_string())
}

fn unavailable(error: impl std::fmt::Display) -> (StatusCode, String) {
    (StatusCode::SERVICE_UNAVAILABLE, error.to_string())
}

fn bad_gateway(error: impl std::fmt::Display) -> (StatusCode, String) {
    (StatusCode::BAD_GATEWAY, error.to_string())
}
