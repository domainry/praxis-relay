use super::{
    RelayFacts, RelayMonitoring,
    model::{CapacityObservation, QueueObservation, owner_descriptor},
    openmetrics::write_openmetrics,
    snapshot::{build_capacities, queue_observation},
};

#[test]
fn descriptor_hash_is_stable() {
    let descriptor = owner_descriptor();
    assert_eq!(
        descriptor.schema_hash(),
        "6e3566f7c4589dee03eb72f4658acb15dde455692fea541692d2ccbc998e0a5b"
    );
}

#[test]
fn snapshot_has_no_route_or_principal_identity() {
    let monitoring = RelayMonitoring::new();
    monitoring.record_identity_trust(true);
    let snapshot = monitoring.snapshot(RelayFacts {
        active_tunnels: 1,
        tunnel_limit: 1024,
        stale_tunnels: 0,
        active_connections: 1,
        connection_limit: 1024,
        in_flight_bytes: 128,
        in_flight_byte_limit: 1024,
        replay_cache_entries: 2,
        replay_cache_limit: 2048,
        node_outbound_depth: 0,
        node_outbound_limit: 256,
        response_delivery_depth: 0,
        response_delivery_limit: 64,
    });
    let encoded = serde_json::to_string(&snapshot).unwrap();
    let metrics = write_openmetrics(&snapshot);
    assert!(encoded.contains("praxis_relay_global"));
    for forbidden in [
        "tenant_id",
        "user_id",
        "node_id",
        "route_id",
        "authorization_revision",
        "token",
        "secret",
        "payload",
        "prompt",
    ] {
        assert!(!encoded.contains(forbidden), "snapshot leaked {forbidden}");
        assert!(
            !metrics.to_ascii_lowercase().contains(forbidden),
            "metrics leaked {forbidden}"
        );
    }
}

#[test]
fn capacity_and_queue_observations_serialize_typed_fields_and_preserve_unknowns() {
    let observed_at = 1_765_000_000_000_i64;
    let capacities = build_capacities(
        RelayFacts {
            active_tunnels: 10,
            tunnel_limit: 100,
            stale_tunnels: 0,
            active_connections: 20,
            connection_limit: 0,
            in_flight_bytes: 256,
            in_flight_byte_limit: 1024,
            replay_cache_entries: 4,
            replay_cache_limit: 2048,
            node_outbound_depth: 0,
            node_outbound_limit: 256,
            response_delivery_depth: 0,
            response_delivery_limit: 64,
        },
        512.0,
        observed_at,
    );

    let unconfigured_connections = serde_json::to_value(&capacities[0]).unwrap();
    assert_eq!(unconfigured_connections["key"], "relay.active_connections");
    assert_eq!(unconfigured_connections["meta"]["availability"], "unknown");
    assert_eq!(unconfigured_connections["state"], "unknown");
    assert!(unconfigured_connections.get("current").is_none());
    assert!(unconfigured_connections.get("configured_limit").is_none());
    assert!(unconfigured_connections.get("effective_limit").is_none());
    assert!(unconfigured_connections.get("headroom").is_none());
    assert!(unconfigured_connections.get("net_growth_rate").is_none());
    assert!(
        unconfigured_connections
            .get("exhaustion_eta_seconds")
            .is_none()
    );

    let bandwidth = serde_json::to_value(&capacities[1]).unwrap();
    assert_eq!(bandwidth["key"], "relay.bandwidth");
    assert_eq!(bandwidth["current"], 512.0);
    assert!(bandwidth.get("configured_limit").is_none());
    assert!(bandwidth.get("exhaustion_eta_seconds").is_none());

    let tunnels = serde_json::to_value(
        capacities
            .into_iter()
            .nth(5)
            .unwrap()
            .with_observed_rates(6.0, 1.0),
    )
    .unwrap();
    assert_eq!(tunnels["key"], "relay.tunnels");
    assert_eq!(tunnels["current"], 10.0);
    assert_eq!(tunnels["configured_limit"], 100.0);
    assert_eq!(tunnels["effective_limit"], 100.0);
    assert_eq!(tunnels["headroom"], 90.0);
    assert_eq!(tunnels["arrival_rate"], 6.0);
    assert_eq!(tunnels["completion_rate"], 1.0);
    assert_eq!(tunnels["net_growth_rate"], 5.0);
    assert_eq!(tunnels["exhaustion_eta_seconds"], 18.0);
    assert_eq!(tunnels["threshold_profile"], "relay_tunnel_limit");
    assert_eq!(tunnels["meta"]["unit"], "tunnels");
    assert_eq!(tunnels["meta"]["source"], "relay_memory");
    assert_eq!(tunnels["state"], "normal");

    let not_configured_capacity = serde_json::to_value(CapacityObservation::not_configured(
        "relay.tunnels",
        "node_tunnel",
        "relay_config",
        "tunnels",
        "relay_tunnel_limit",
    ))
    .unwrap();
    assert_eq!(
        not_configured_capacity["meta"]["availability"],
        "not_configured"
    );
    assert_eq!(not_configured_capacity["state"], "unknown");
    assert!(not_configured_capacity.get("current").is_none());
    assert!(not_configured_capacity.get("configured_limit").is_none());

    let idle_queue = serde_json::to_value(queue_observation(
        "relay.node_outbound",
        0,
        256,
        0,
        observed_at,
    ))
    .unwrap();
    assert_eq!(idle_queue["depth"], 0.0);
    assert_eq!(idle_queue["state"], "stable");
    assert!(idle_queue.get("oldest_age_seconds").is_none());
    assert!(idle_queue.get("arrival_rate").is_none());
    assert!(idle_queue.get("completion_rate").is_none());
    assert!(idle_queue.get("drain_eta_seconds").is_none());
    assert!(idle_queue.get("capacity_key").is_none());
    assert!(idle_queue.get("retry_count").is_none());
    assert!(idle_queue.get("dead_letter_count").is_none());

    let flowing_queue = serde_json::to_value(
        queue_observation("relay.node_outbound", 12, 256, 0, observed_at).with_observed_flow(
            Some(15.0),
            2.0,
            5.0,
            Some("relay.tunnels"),
            Some(2),
            Some(1),
        ),
    )
    .unwrap();
    assert_eq!(flowing_queue["depth"], 12.0);
    assert_eq!(flowing_queue["oldest_age_seconds"], 15.0);
    assert_eq!(flowing_queue["arrival_rate"], 2.0);
    assert_eq!(flowing_queue["completion_rate"], 5.0);
    assert_eq!(flowing_queue["drain_eta_seconds"], 4.0);
    assert_eq!(flowing_queue["capacity_key"], "relay.tunnels");
    assert_eq!(flowing_queue["retry_count"], 2);
    assert_eq!(flowing_queue["dead_letter_count"], 1);
    assert_eq!(flowing_queue["state"], "converging");

    for (label, encoded) in [
        (
            "unknown",
            serde_json::to_value(QueueObservation::unknown(
                "relay.node_outbound",
                "relay_channels",
                "messages",
                "queue_not_observed",
            ))
            .unwrap(),
        ),
        (
            "not_configured",
            serde_json::to_value(QueueObservation::not_configured(
                "relay.node_outbound",
                "relay_config",
                "messages",
            ))
            .unwrap(),
        ),
    ] {
        assert_eq!(encoded["meta"]["availability"], label);
        assert_eq!(encoded["state"], "unknown");
        assert!(encoded.get("depth").is_none());
        assert!(encoded.get("drain_eta_seconds").is_none());
        assert!(encoded.get("retry_count").is_none());
        assert!(encoded.get("dead_letter_count").is_none());
    }
}
