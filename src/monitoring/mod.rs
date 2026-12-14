mod model;
mod openmetrics;
mod snapshot;
#[cfg(test)]
mod tests;

pub use model::{ObservationEnvelope, ProtocolDescriptor, RelayFacts};
pub use openmetrics::write_openmetrics;

use model::{Identity, OwnerObservation, owner_descriptor, timestamp};
use snapshot::{
    build_capacities, dependency_observation, owner_status, queue_observation, slo_observation,
};
use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const DESCRIPTOR_PATH: &str = "/internal/monitoring/v2/descriptor";
pub const SNAPSHOT_PATH: &str = "/internal/monitoring/v2/snapshot";
pub const METRICS_PATH: &str = "/metrics";

pub(super) const CONTRACT_VERSION: &str = "domainry-monitoring-observation-v2";
pub(super) const PROTOCOL_VERSION: &str = "domainry-monitoring-protocol-v2";
pub(super) const OWNER: &str = "relay";
pub(super) const MODULE: &str = "praxis_relay";
pub(super) const WINDOW_MILLIS: i64 = 5 * 60 * 1_000;
pub(super) const WINDOW_SECONDS: i64 = WINDOW_MILLIS / 1_000;
pub(super) const DEPENDENCY_FRESHNESS_MILLIS: i64 = 90 * 1_000;
const MAX_EVENTS: usize = 8_192;

pub(super) const CAPACITY_KEYS: [&str; 6] = [
    "relay.active_connections",
    "relay.bandwidth",
    "relay.in_flight_bytes",
    "relay.replay_cache",
    "relay.stale_tunnels",
    "relay.tunnels",
];
pub(super) const QUEUE_KEYS: [&str; 2] = ["relay.node_outbound", "relay.response_delivery"];
pub(super) const DEPENDENCY_KEYS: [&str; 1] = ["relay.identity_trust"];
pub(super) const SLO_KEYS: [&str; 3] = ["relay.forward", "relay.ticket_validation", "relay.tunnel"];

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    Forward,
    TicketValidation,
    Tunnel,
}

impl Operation {
    pub(super) const fn key(self) -> &'static str {
        match self {
            Self::Forward => "relay.forward",
            Self::TicketValidation => "relay.ticket_validation",
            Self::Tunnel => "relay.tunnel",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum BackpressureKind {
    NodeOutbound,
    ResponseDelivery,
}

#[derive(Clone, Copy)]
pub(super) enum EventKind {
    Operation(Operation, bool),
    Backpressure(BackpressureKind),
    Bytes(u64),
}

#[derive(Clone, Copy)]
pub(super) struct Event {
    observed_at: i64,
    pub(super) kind: EventKind,
}

#[derive(Clone, Copy)]
pub(super) struct DependencyRecord {
    pub(super) observed_at: Option<i64>,
    pub(super) success: bool,
}

struct MonitoringState {
    identity_trust: DependencyRecord,
    events: VecDeque<Event>,
}

pub struct RelayMonitoring {
    state: Mutex<MonitoringState>,
}

impl RelayMonitoring {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(MonitoringState {
                identity_trust: DependencyRecord {
                    observed_at: None,
                    success: false,
                },
                events: VecDeque::new(),
            }),
        }
    }

    pub fn record_identity_trust(&self, success: bool) {
        let mut state = self.lock_state();
        state.identity_trust = DependencyRecord {
            observed_at: Some(now_millis()),
            success,
        };
    }

    pub fn record_operation(&self, operation: Operation, good: bool) {
        self.record_event(EventKind::Operation(operation, good));
    }

    pub fn record_backpressure(&self, kind: BackpressureKind) {
        self.record_event(EventKind::Backpressure(kind));
    }

    pub fn record_bytes(&self, bytes: usize) {
        self.record_event(EventKind::Bytes(u64::try_from(bytes).unwrap_or(u64::MAX)));
    }

    pub fn descriptor(&self) -> ProtocolDescriptor {
        ProtocolDescriptor::saas()
    }

    pub fn snapshot(&self, facts: RelayFacts) -> ObservationEnvelope {
        let observed_at = now_millis();
        let (identity_trust, events) = {
            let mut state = self.lock_state();
            retain_current(&mut state.events, observed_at);
            (state.identity_trust, state.events.clone())
        };
        let bandwidth = events.iter().fold(0_u64, |total, event| match event.kind {
            EventKind::Bytes(bytes) => total.saturating_add(bytes),
            _ => total,
        }) as f64
            / WINDOW_SECONDS as f64;
        let node_backpressure = backpressure_count(&events, BackpressureKind::NodeOutbound);
        let response_backpressure = backpressure_count(&events, BackpressureKind::ResponseDelivery);
        let capacities = build_capacities(facts, bandwidth, observed_at);
        let queues = [
            queue_observation(
                QUEUE_KEYS[0],
                facts.node_outbound_depth,
                facts.node_outbound_limit,
                node_backpressure,
                observed_at,
            ),
            queue_observation(
                QUEUE_KEYS[1],
                facts.response_delivery_depth,
                facts.response_delivery_limit,
                response_backpressure,
                observed_at,
            ),
        ];
        let dependencies = [dependency_observation(identity_trust, observed_at)];
        let slo_inputs = SLO_KEYS.map(|key| slo_observation(key, &events, observed_at));
        let status = owner_status(&capacities, &queues, &dependencies, &slo_inputs);
        let timestamp = timestamp(observed_at);
        ObservationEnvelope::new(
            timestamp.clone(),
            Identity::current(),
            OwnerObservation::new(
                owner_descriptor(),
                timestamp,
                status,
                capacities,
                queues,
                dependencies,
                slo_inputs,
            ),
        )
    }

    fn record_event(&self, kind: EventKind) {
        let observed_at = now_millis();
        let mut state = self.lock_state();
        retain_current(&mut state.events, observed_at);
        if state.events.len() == MAX_EVENTS {
            state.events.pop_front();
        }
        state.events.push_back(Event { observed_at, kind });
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, MonitoringState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

fn backpressure_count(events: &VecDeque<Event>, kind: BackpressureKind) -> u64 {
    events
        .iter()
        .filter(|event| matches!(event.kind, EventKind::Backpressure(current) if current == kind))
        .count() as u64
}

fn retain_current(events: &mut VecDeque<Event>, now: i64) {
    let oldest = now.saturating_sub(WINDOW_MILLIS);
    while events
        .front()
        .is_some_and(|event| event.observed_at < oldest)
    {
        events.pop_front();
    }
}

fn now_millis() -> i64 {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_millis();
    i64::try_from(millis).unwrap_or(i64::MAX)
}
