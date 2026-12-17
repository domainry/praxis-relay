use crate::http_utils::unavailable;
use crate::monitoring;
use crate::ticket::{ConnectionTicketClaims, TicketVerifier};
use anyhow::Result;
use axum::http::StatusCode;
use praxis_protocol::{RelayHttpStreamFrame, RelayTunnelMessage};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Arc;
use subtle::ConstantTimeEq;
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore, mpsc};

pub(crate) const MAX_RELAY_BODY_BYTES: usize = 4 * 1024 * 1024;
pub(crate) const MAX_TUNNEL_MESSAGE_BYTES: usize = 6 * 1024 * 1024;
pub(crate) const MAX_CONCURRENT_REQUESTS: usize = 1024;
pub(crate) const MAX_IN_FLIGHT_BODY_BYTES: usize = 64 * 1024 * 1024;
pub(crate) const MAX_ACTIVE_NODE_TUNNELS: usize = 16_384;
pub(crate) const MAX_RECENT_NODE_TICKETS: usize = 65_536;
pub(crate) const MAX_RECENT_CONNECTION_PROOFS: usize = 131_072;
// Small upstream chunks can arrive in bursts before the HTTP writer is scheduled.
// The shared byte semaphore still limits all buffered response payloads.
pub(crate) const RESPONSE_CHANNEL_CAPACITY: usize = 128;
pub(crate) const MAX_MONITORING_TOKEN_BYTES: usize = 4 * 1024;

#[derive(Clone)]
pub(crate) struct AppState {
    tickets: TicketVerifier,
    nodes: Arc<Mutex<HashMap<RouteScope, NodeConnection>>>,
    requests: Arc<Mutex<HashMap<String, PendingRequest>>>,
    consumed_node_tickets: Arc<Mutex<HashMap<String, i64>>>,
    consumed_connection_proofs: Arc<Mutex<HashMap<String, i64>>>,
    public_origin: Arc<str>,
    request_slots: Arc<Semaphore>,
    body_slots: Arc<Semaphore>,
    monitoring: Arc<monitoring::RelayMonitoring>,
    monitoring_token: MonitoringTokenDigest,
}

impl AppState {
    pub(crate) fn new(
        tickets: TicketVerifier,
        public_origin: String,
        monitoring: Arc<monitoring::RelayMonitoring>,
        monitoring_token: MonitoringTokenDigest,
    ) -> Self {
        Self {
            tickets,
            nodes: Arc::default(),
            requests: Arc::default(),
            consumed_node_tickets: Arc::default(),
            consumed_connection_proofs: Arc::default(),
            public_origin: public_origin.into(),
            request_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_REQUESTS)),
            body_slots: Arc::new(Semaphore::new(MAX_IN_FLIGHT_BODY_BYTES)),
            monitoring,
            monitoring_token,
        }
    }

    pub(crate) fn tickets(&self) -> &TicketVerifier {
        &self.tickets
    }

    pub(crate) fn nodes(&self) -> &Arc<Mutex<HashMap<RouteScope, NodeConnection>>> {
        &self.nodes
    }

    pub(crate) fn requests(&self) -> &Arc<Mutex<HashMap<String, PendingRequest>>> {
        &self.requests
    }

    pub(crate) fn consumed_node_tickets(&self) -> &Arc<Mutex<HashMap<String, i64>>> {
        &self.consumed_node_tickets
    }

    pub(crate) fn consumed_connection_proofs(&self) -> &Arc<Mutex<HashMap<String, i64>>> {
        &self.consumed_connection_proofs
    }

    pub(crate) fn public_origin(&self) -> &str {
        &self.public_origin
    }

    pub(crate) fn request_slots(&self) -> &Arc<Semaphore> {
        &self.request_slots
    }

    pub(crate) fn body_slots(&self) -> &Arc<Semaphore> {
        &self.body_slots
    }

    pub(crate) fn monitoring(&self) -> &Arc<monitoring::RelayMonitoring> {
        &self.monitoring
    }

    pub(crate) fn monitoring_token(&self) -> &MonitoringTokenDigest {
        &self.monitoring_token
    }

    pub(crate) async fn node(
        &self,
        route: &RouteScope,
    ) -> Result<NodeConnection, (StatusCode, String)> {
        self.nodes
            .lock()
            .await
            .get(route)
            .cloned()
            .ok_or_else(|| unavailable("Relay Node is offline"))
    }
}

#[derive(Clone)]
pub(crate) struct MonitoringTokenDigest([u8; 32]);

impl MonitoringTokenDigest {
    pub(crate) fn parse(token: &str) -> Result<Self> {
        anyhow::ensure!(
            (32..=MAX_MONITORING_TOKEN_BYTES).contains(&token.len())
                && !token
                    .bytes()
                    .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control()),
            "Monitoring token is invalid"
        );
        Ok(Self(Sha256::digest(token.as_bytes()).into()))
    }

    pub(crate) fn matches(&self, token: &str) -> bool {
        let supplied: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        bool::from(self.0.ct_eq(&supplied))
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) struct RouteScope {
    pub(crate) tenant_id: String,
    pub(crate) user_id: String,
    pub(crate) node_id: String,
    pub(crate) runtime_id: String,
    pub(crate) route_id: String,
    pub(crate) authorization_revision: String,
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
pub(crate) struct NodeConnection {
    pub(crate) route: RouteScope,
    pub(crate) generation: String,
    pub(crate) sender: mpsc::Sender<RelayTunnelMessage>,
}

pub(crate) struct PendingRequest {
    pub(crate) route: RouteScope,
    pub(crate) generation: String,
    pub(crate) sender: mpsc::Sender<BufferedFrame>,
}

pub(crate) struct BufferedFrame {
    pub(crate) frame: RelayHttpStreamFrame,
    pub(crate) _body_permit: OwnedSemaphorePermit,
}

pub(crate) struct HttpCancelGuard {
    request_id: String,
    node: NodeConnection,
    _permit: OwnedSemaphorePermit,
    _body_permit: OwnedSemaphorePermit,
    monitoring: Arc<monitoring::RelayMonitoring>,
    armed: bool,
}

impl HttpCancelGuard {
    pub(crate) fn new(
        request_id: String,
        node: NodeConnection,
        permit: OwnedSemaphorePermit,
        body_permit: OwnedSemaphorePermit,
        monitoring: Arc<monitoring::RelayMonitoring>,
    ) -> Self {
        Self {
            request_id,
            node,
            _permit: permit,
            _body_permit: body_permit,
            monitoring,
            armed: true,
        }
    }

    pub(crate) fn complete(&mut self, succeeded: bool) {
        self.monitoring
            .record_operation(monitoring::Operation::Forward, succeeded);
        self.armed = false;
    }
}

impl Drop for HttpCancelGuard {
    fn drop(&mut self) {
        if self.armed {
            self.monitoring
                .record_operation(monitoring::Operation::Forward, false);
            let _ = self.node.sender.try_send(RelayTunnelMessage::HttpCancel {
                request_id: self.request_id.clone(),
            });
        }
    }
}

pub(crate) struct HttpResponseStream {
    pub(crate) first: Option<BufferedFrame>,
    pub(crate) receiver: mpsc::Receiver<BufferedFrame>,
    pub(crate) cancel: HttpCancelGuard,
}

pub(crate) fn normalize_public_origin(value: String) -> Result<String> {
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
