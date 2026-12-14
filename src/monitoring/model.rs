use super::{
    CAPACITY_KEYS, CONTRACT_VERSION, DEPENDENCY_KEYS, MODULE, OWNER, PROTOCOL_VERSION, QUEUE_KEYS,
    SLO_KEYS,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

#[derive(Clone, Copy)]
pub struct RelayFacts {
    pub active_tunnels: usize,
    pub tunnel_limit: usize,
    pub stale_tunnels: usize,
    pub active_connections: usize,
    pub connection_limit: usize,
    pub in_flight_bytes: usize,
    pub in_flight_byte_limit: usize,
    pub replay_cache_entries: usize,
    pub replay_cache_limit: usize,
    pub node_outbound_depth: usize,
    pub node_outbound_limit: usize,
    pub response_delivery_depth: usize,
    pub response_delivery_limit: usize,
}

#[derive(Serialize)]
pub struct ProtocolDescriptor {
    protocol_version: &'static str,
    mode: &'static str,
    capabilities: [&'static str; 1],
}

impl ProtocolDescriptor {
    pub(super) const fn saas() -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            mode: "saas",
            capabilities: ["snapshot"],
        }
    }
}

#[derive(Clone, Serialize)]
pub(super) struct OwnerDescriptor {
    contract_version: &'static str,
    schema_hash: String,
    owner: &'static str,
    module: &'static str,
    service: &'static str,
    topology: &'static str,
    freshness_seconds: i64,
    capacity_keys: [&'static str; 6],
    queue_keys: [&'static str; 2],
    dependency_keys: [&'static str; 1],
    slo_keys: [&'static str; 3],
    control_keys: [&'static str; 0],
}

impl OwnerDescriptor {
    #[cfg(test)]
    pub(super) fn schema_hash(&self) -> &str {
        &self.schema_hash
    }
}

#[derive(Serialize)]
struct DescriptorSchema<'a> {
    contract_version: &'static str,
    owner: &'static str,
    module: &'static str,
    service: &'static str,
    topology: &'static str,
    freshness_seconds: i64,
    capacity_keys: &'a [&'static str; 6],
    queue_keys: &'a [&'static str; 2],
    dependency_keys: &'a [&'static str; 1],
    slo_keys: &'a [&'static str; 3],
    control_keys: &'a [&'static str; 0],
}

pub(super) fn owner_descriptor() -> OwnerDescriptor {
    let mut descriptor = OwnerDescriptor {
        contract_version: CONTRACT_VERSION,
        schema_hash: String::new(),
        owner: OWNER,
        module: MODULE,
        service: MODULE,
        topology: "saas",
        freshness_seconds: 30,
        capacity_keys: CAPACITY_KEYS,
        queue_keys: QUEUE_KEYS,
        dependency_keys: DEPENDENCY_KEYS,
        slo_keys: SLO_KEYS,
        control_keys: [],
    };
    let payload = serde_json::to_vec(&DescriptorSchema {
        contract_version: descriptor.contract_version,
        owner: descriptor.owner,
        module: descriptor.module,
        service: descriptor.service,
        topology: descriptor.topology,
        freshness_seconds: descriptor.freshness_seconds,
        capacity_keys: &descriptor.capacity_keys,
        queue_keys: &descriptor.queue_keys,
        dependency_keys: &descriptor.dependency_keys,
        slo_keys: &descriptor.slo_keys,
        control_keys: &descriptor.control_keys,
    })
    .expect("Monitoring descriptor is serializable");
    descriptor.schema_hash = format!("{:x}", Sha256::digest(payload));
    descriptor
}

#[derive(Serialize)]
pub struct ObservationEnvelope {
    contract_version: &'static str,
    observed_at: String,
    runtime_id: &'static str,
    identity: Identity,
    owners: [OwnerObservation; 1],
    collection_errors: [CollectionError; 0],
}

impl ObservationEnvelope {
    pub(super) fn new(observed_at: String, identity: Identity, owner: OwnerObservation) -> Self {
        Self {
            contract_version: CONTRACT_VERSION,
            observed_at,
            runtime_id: "praxis_relay_global",
            identity,
            owners: [owner],
            collection_errors: [],
        }
    }

    pub(super) fn owner(&self) -> &OwnerObservation {
        &self.owners[0]
    }
}

#[derive(Serialize)]
pub(super) struct Identity {
    service_name: &'static str,
    service_version: &'static str,
}

impl Identity {
    pub(super) const fn current() -> Self {
        Self {
            service_name: MODULE,
            service_version: env!("CARGO_PKG_VERSION"),
        }
    }
}

#[derive(Serialize)]
struct CollectionError {
    owner: &'static str,
    code: &'static str,
}

#[derive(Serialize)]
pub(super) struct OwnerObservation {
    descriptor: OwnerDescriptor,
    observed_at: String,
    pub(super) status: OwnerStatus,
    pub(super) capacities: [CapacityObservation; 6],
    pub(super) queues: [QueueObservation; 2],
    pub(super) dependencies: [DependencyObservation; 1],
    pub(super) slo_inputs: [SloInput; 3],
    controls: [ControlDescriptor; 0],
}

impl OwnerObservation {
    pub(super) fn new(
        descriptor: OwnerDescriptor,
        observed_at: String,
        status: OwnerStatus,
        capacities: [CapacityObservation; 6],
        queues: [QueueObservation; 2],
        dependencies: [DependencyObservation; 1],
        slo_inputs: [SloInput; 3],
    ) -> Self {
        Self {
            descriptor,
            observed_at,
            status,
            capacities,
            queues,
            dependencies,
            slo_inputs,
            controls: [],
        }
    }
}

#[derive(Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum OwnerStatus {
    Healthy,
    Degraded,
    Unavailable,
}

#[derive(Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum Availability {
    Available,
    Unknown,
    Stale,
    #[cfg_attr(not(test), allow(dead_code))]
    NotConfigured,
}

impl Availability {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Available => "available",
            Self::Unknown => "unknown",
            Self::Stale => "stale",
            Self::NotConfigured => "not_configured",
        }
    }
}

#[derive(Serialize)]
pub(super) struct SignalMeta {
    pub(super) availability: Availability,
    known: bool,
    stale: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    observed_at: Option<String>,
    source: &'static str,
    pub(super) unit: &'static str,
    #[serde(skip_serializing_if = "is_zero")]
    window_seconds: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_code: Option<&'static str>,
}

impl SignalMeta {
    pub(super) fn available(
        observed_at: i64,
        source: &'static str,
        unit: &'static str,
        window: i64,
    ) -> Self {
        Self {
            availability: Availability::Available,
            known: true,
            stale: false,
            observed_at: Some(timestamp(observed_at)),
            source,
            unit,
            window_seconds: window,
            error_code: None,
        }
    }

    pub(super) fn stale(observed_at: i64, source: &'static str, unit: &'static str) -> Self {
        Self {
            availability: Availability::Stale,
            known: true,
            stale: true,
            observed_at: Some(timestamp(observed_at)),
            source,
            unit,
            window_seconds: 0,
            error_code: None,
        }
    }

    pub(super) const fn unknown(source: &'static str, unit: &'static str) -> Self {
        Self::unknown_with_code(source, unit, "dependency_not_observed")
    }

    pub(super) const fn unknown_with_code(
        source: &'static str,
        unit: &'static str,
        error_code: &'static str,
    ) -> Self {
        Self {
            availability: Availability::Unknown,
            known: false,
            stale: false,
            observed_at: None,
            source,
            unit,
            window_seconds: 0,
            error_code: Some(error_code),
        }
    }

    #[cfg(test)]
    pub(super) const fn not_configured(source: &'static str, unit: &'static str) -> Self {
        Self {
            availability: Availability::NotConfigured,
            known: false,
            stale: false,
            observed_at: None,
            source,
            unit,
            window_seconds: 0,
            error_code: None,
        }
    }
}

#[derive(Serialize)]
pub(super) struct CapacityObservation {
    pub(super) key: &'static str,
    pub(super) owner: &'static str,
    pub(super) resource_kind: &'static str,
    pub(super) meta: SignalMeta,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) current: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) configured_limit: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) effective_limit: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) reserved: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) headroom: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) utilization_ratio: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) arrival_rate: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) completion_rate: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) net_growth_rate: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) drain_eta_seconds: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) exhaustion_eta_seconds: Option<f64>,
    pub(super) state: CapacityState,
    pub(super) threshold_profile: &'static str,
}

impl CapacityObservation {
    pub(super) const fn unknown(
        key: &'static str,
        resource_kind: &'static str,
        source: &'static str,
        unit: &'static str,
        error_code: &'static str,
        threshold_profile: &'static str,
    ) -> Self {
        Self {
            key,
            owner: OWNER,
            resource_kind,
            meta: SignalMeta::unknown_with_code(source, unit, error_code),
            current: None,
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
            state: CapacityState::Unknown,
            threshold_profile,
        }
    }

    #[cfg(test)]
    pub(super) const fn not_configured(
        key: &'static str,
        resource_kind: &'static str,
        source: &'static str,
        unit: &'static str,
        threshold_profile: &'static str,
    ) -> Self {
        Self {
            key,
            owner: OWNER,
            resource_kind,
            meta: SignalMeta::not_configured(source, unit),
            current: None,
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
            state: CapacityState::Unknown,
            threshold_profile,
        }
    }

    #[cfg(test)]
    pub(super) fn with_observed_rates(mut self, arrival_rate: f64, completion_rate: f64) -> Self {
        if !self.meta.known
            || !arrival_rate.is_finite()
            || !completion_rate.is_finite()
            || arrival_rate < 0.0
            || completion_rate < 0.0
        {
            return self;
        }
        let net_growth = arrival_rate - completion_rate;
        self.arrival_rate = Some(arrival_rate);
        self.completion_rate = Some(completion_rate);
        self.net_growth_rate = Some(net_growth);
        self.exhaustion_eta_seconds = if net_growth > 0.0 {
            self.headroom.map(|headroom| headroom / net_growth)
        } else {
            None
        };
        self
    }
}

#[derive(Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum CapacityState {
    Normal,
    Warning,
    Critical,
    Exhausted,
    Unknown,
}

impl CapacityState {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Warning => "warning",
            Self::Critical => "critical",
            Self::Exhausted => "exhausted",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Serialize)]
pub(super) struct QueueObservation {
    pub(super) key: &'static str,
    pub(super) owner: &'static str,
    pub(super) meta: SignalMeta,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) depth: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) oldest_age_seconds: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) arrival_rate: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) completion_rate: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) drain_eta_seconds: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) capacity_key: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) retry_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) dead_letter_count: Option<u64>,
    pub(super) state: QueueState,
}

#[cfg(test)]
impl QueueObservation {
    pub(super) const fn unknown(
        key: &'static str,
        source: &'static str,
        unit: &'static str,
        error_code: &'static str,
    ) -> Self {
        Self {
            key,
            owner: OWNER,
            meta: SignalMeta::unknown_with_code(source, unit, error_code),
            depth: None,
            oldest_age_seconds: None,
            arrival_rate: None,
            completion_rate: None,
            drain_eta_seconds: None,
            capacity_key: None,
            retry_count: None,
            dead_letter_count: None,
            state: QueueState::Unknown,
        }
    }

    pub(super) const fn not_configured(
        key: &'static str,
        source: &'static str,
        unit: &'static str,
    ) -> Self {
        Self {
            key,
            owner: OWNER,
            meta: SignalMeta::not_configured(source, unit),
            depth: None,
            oldest_age_seconds: None,
            arrival_rate: None,
            completion_rate: None,
            drain_eta_seconds: None,
            capacity_key: None,
            retry_count: None,
            dead_letter_count: None,
            state: QueueState::Unknown,
        }
    }

    pub(super) fn with_observed_flow(
        mut self,
        oldest_age_seconds: Option<f64>,
        arrival_rate: f64,
        completion_rate: f64,
        capacity_key: Option<&'static str>,
        retry_count: Option<u64>,
        dead_letter_count: Option<u64>,
    ) -> Self {
        if !self.meta.known
            || !arrival_rate.is_finite()
            || !completion_rate.is_finite()
            || arrival_rate < 0.0
            || completion_rate < 0.0
        {
            return self;
        }
        self.oldest_age_seconds = oldest_age_seconds.filter(|age| age.is_finite() && *age >= 0.0);
        self.arrival_rate = Some(arrival_rate);
        self.completion_rate = Some(completion_rate);
        self.drain_eta_seconds = match self.depth {
            Some(depth) if depth > 0.0 && completion_rate > arrival_rate => {
                Some(depth / (completion_rate - arrival_rate))
            }
            _ => None,
        };
        self.capacity_key = capacity_key;
        self.retry_count = retry_count;
        self.dead_letter_count = dead_letter_count;
        self
    }
}

#[derive(Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum QueueState {
    Converging,
    Stable,
    Growing,
    NotConverging,
    #[cfg_attr(not(test), allow(dead_code))]
    Unknown,
}

impl QueueState {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Converging => "converging",
            Self::Stable => "stable",
            Self::Growing => "growing",
            Self::NotConverging => "not_converging",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Serialize)]
pub(super) struct DependencyObservation {
    pub(super) key: &'static str,
    pub(super) owner: &'static str,
    pub(super) kind: &'static str,
    pub(super) required: bool,
    pub(super) meta: SignalMeta,
    pub(super) state: DependencyState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) error_ratio: Option<f64>,
}

#[derive(Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum DependencyState {
    Available,
    Degraded,
    Unavailable,
    Unknown,
}

impl DependencyState {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Available => "available",
            Self::Degraded => "degraded",
            Self::Unavailable => "unavailable",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Serialize)]
pub(super) struct SloInput {
    pub(super) key: &'static str,
    pub(super) owner: &'static str,
    pub(super) meta: SignalMeta,
    pub(super) objective: f64,
    pub(super) total: f64,
    pub(super) good: f64,
    pub(super) bad: f64,
}

#[derive(Serialize)]
struct ControlDescriptor {
    key: &'static str,
}

pub(super) fn timestamp(millis: i64) -> String {
    match OffsetDateTime::from_unix_timestamp_nanos(i128::from(millis) * 1_000_000) {
        Ok(value) => value
            .format(&Rfc3339)
            .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned()),
        Err(_) => "1970-01-01T00:00:00Z".to_owned(),
    }
}

const fn is_zero(value: &i64) -> bool {
    *value == 0
}
