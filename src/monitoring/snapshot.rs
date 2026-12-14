use super::{
    CAPACITY_KEYS, DEPENDENCY_FRESHNESS_MILLIS, DEPENDENCY_KEYS, DependencyRecord, Event,
    EventKind, OWNER, Operation, WINDOW_SECONDS,
    model::{
        Availability, CapacityObservation, CapacityState, DependencyObservation, DependencyState,
        OwnerStatus, QueueObservation, QueueState, RelayFacts, SignalMeta, SloInput,
    },
};
use std::collections::VecDeque;

pub(super) fn build_capacities(
    facts: RelayFacts,
    bandwidth: f64,
    observed_at: i64,
) -> [CapacityObservation; 6] {
    [
        capacity_with_limit(
            CAPACITY_KEYS[0],
            "relay_connection",
            "connections",
            facts.active_connections as f64,
            facts.connection_limit as f64,
            observed_at,
            "relay_connection_limit",
        ),
        capacity_without_limit(
            CAPACITY_KEYS[1],
            "ciphertext_bandwidth",
            "bytes_per_second",
            bandwidth,
            observed_at,
            "relay_observed_bandwidth",
            CapacityState::Normal,
        ),
        capacity_with_limit(
            CAPACITY_KEYS[2],
            "in_flight_body",
            "bytes",
            facts.in_flight_bytes as f64,
            facts.in_flight_byte_limit as f64,
            observed_at,
            "relay_in_flight_bytes",
        ),
        capacity_with_limit(
            CAPACITY_KEYS[3],
            "replay_cache",
            "entries",
            facts.replay_cache_entries as f64,
            facts.replay_cache_limit as f64,
            observed_at,
            "relay_replay_cache",
        ),
        capacity_without_limit(
            CAPACITY_KEYS[4],
            "stale_tunnel",
            "tunnels",
            facts.stale_tunnels as f64,
            observed_at,
            "relay_stale_tunnels",
            if facts.stale_tunnels == 0 {
                CapacityState::Normal
            } else {
                CapacityState::Critical
            },
        ),
        capacity_with_limit(
            CAPACITY_KEYS[5],
            "node_tunnel",
            "tunnels",
            facts.active_tunnels as f64,
            facts.tunnel_limit as f64,
            observed_at,
            "relay_tunnel_limit",
        ),
    ]
}

fn capacity_with_limit(
    key: &'static str,
    resource_kind: &'static str,
    unit: &'static str,
    current: f64,
    limit: f64,
    observed_at: i64,
    threshold_profile: &'static str,
) -> CapacityObservation {
    if limit <= 0.0 {
        return CapacityObservation::unknown(
            key,
            resource_kind,
            "relay_memory",
            unit,
            "capacity_limit_not_observed",
            threshold_profile,
        );
    }
    let ratio = Some(current / limit);
    let state = match ratio {
        _ if current >= limit => CapacityState::Exhausted,
        Some(value) if value >= 0.9 => CapacityState::Critical,
        Some(value) if value >= 0.8 => CapacityState::Warning,
        _ => CapacityState::Normal,
    };
    CapacityObservation {
        key,
        owner: OWNER,
        resource_kind,
        meta: SignalMeta::available(observed_at, "relay_memory", unit, 0),
        current: Some(current),
        configured_limit: Some(limit),
        effective_limit: Some(limit),
        reserved: None,
        headroom: Some((limit - current).max(0.0)),
        utilization_ratio: ratio,
        arrival_rate: None,
        completion_rate: None,
        net_growth_rate: None,
        drain_eta_seconds: None,
        exhaustion_eta_seconds: None,
        state,
        threshold_profile,
    }
}

fn capacity_without_limit(
    key: &'static str,
    resource_kind: &'static str,
    unit: &'static str,
    current: f64,
    observed_at: i64,
    threshold_profile: &'static str,
    state: CapacityState,
) -> CapacityObservation {
    CapacityObservation {
        key,
        owner: OWNER,
        resource_kind,
        meta: SignalMeta::available(observed_at, "relay_recorder", unit, WINDOW_SECONDS),
        current: Some(current),
        configured_limit: None,
        effective_limit: None,
        reserved: None,
        headroom: None,
        utilization_ratio: None,
        arrival_rate: None,
        completion_rate: None,
        net_growth_rate: None,
        drain_eta_seconds: None,
        exhaustion_eta_seconds: None,
        state,
        threshold_profile,
    }
}

pub(super) fn queue_observation(
    key: &'static str,
    depth: usize,
    limit: usize,
    backpressure: u64,
    observed_at: i64,
) -> QueueObservation {
    let state = if backpressure > 0 {
        QueueState::NotConverging
    } else if depth == 0 {
        QueueState::Stable
    } else if limit > 0 && depth.saturating_mul(10) >= limit.saturating_mul(8) {
        QueueState::Growing
    } else {
        QueueState::Converging
    };
    QueueObservation {
        key,
        owner: OWNER,
        meta: SignalMeta::available(observed_at, "relay_channels", "messages", WINDOW_SECONDS),
        depth: Some(depth as f64),
        oldest_age_seconds: None,
        arrival_rate: None,
        completion_rate: None,
        drain_eta_seconds: None,
        capacity_key: None,
        retry_count: None,
        dead_letter_count: None,
        state,
    }
}

pub(super) fn dependency_observation(record: DependencyRecord, now: i64) -> DependencyObservation {
    let base = |meta, state, error_ratio| DependencyObservation {
        key: DEPENDENCY_KEYS[0],
        owner: OWNER,
        kind: "identity_trust",
        required: true,
        meta,
        state,
        error_ratio,
    };
    let Some(observed_at) = record.observed_at else {
        return base(
            SignalMeta::unknown("relay_trust_bundle", "attempts"),
            DependencyState::Unknown,
            None,
        );
    };
    if now.saturating_sub(observed_at) > DEPENDENCY_FRESHNESS_MILLIS {
        return base(
            SignalMeta::stale(observed_at, "relay_trust_bundle", "attempts"),
            DependencyState::Degraded,
            Some(if record.success { 0.0 } else { 1.0 }),
        );
    }
    base(
        SignalMeta::available(observed_at, "relay_trust_bundle", "attempts", 0),
        if record.success {
            DependencyState::Available
        } else {
            DependencyState::Unavailable
        },
        Some(if record.success { 0.0 } else { 1.0 }),
    )
}

pub(super) fn slo_observation(
    key: &'static str,
    events: &VecDeque<Event>,
    observed_at: i64,
) -> SloInput {
    let operation = match key {
        "relay.forward" => Operation::Forward,
        "relay.ticket_validation" => Operation::TicketValidation,
        "relay.tunnel" => Operation::Tunnel,
        _ => unreachable!("SLO keys are closed"),
    };
    let mut good = 0_u64;
    let mut bad = 0_u64;
    for event in events {
        if let EventKind::Operation(current, succeeded) = event.kind
            && current == operation
        {
            if succeeded {
                good += 1;
            } else {
                bad += 1;
            }
        }
    }
    SloInput {
        key: operation.key(),
        owner: OWNER,
        meta: SignalMeta::available(
            observed_at,
            "relay_operation_recorder",
            "attempts",
            WINDOW_SECONDS,
        ),
        objective: 0.99,
        total: (good + bad) as f64,
        good: good as f64,
        bad: bad as f64,
    }
}

pub(super) fn owner_status(
    capacities: &[CapacityObservation; 6],
    queues: &[QueueObservation; 2],
    dependencies: &[DependencyObservation; 1],
    slo_inputs: &[SloInput; 3],
) -> OwnerStatus {
    if dependencies[0].state == DependencyState::Unavailable {
        return OwnerStatus::Unavailable;
    }
    let slo_burn = slo_inputs
        .iter()
        .any(|slo| slo.total >= 10.0 && slo.bad / slo.total > 1.0 - slo.objective);
    if dependencies[0].state != DependencyState::Available
        || capacities.iter().any(|capacity| {
            capacity.meta.availability != Availability::NotConfigured
                && capacity.state != CapacityState::Normal
        })
        || queues.iter().any(|queue| {
            queue.meta.availability != Availability::NotConfigured
                && matches!(
                    queue.state,
                    QueueState::Growing | QueueState::NotConverging | QueueState::Unknown
                )
        })
        || slo_burn
    {
        return OwnerStatus::Degraded;
    }
    OwnerStatus::Healthy
}
