use super::{
    MODULE, OWNER,
    model::{Availability, ObservationEnvelope, OwnerStatus},
};
use std::fmt::Write;

pub fn write_openmetrics(snapshot: &ObservationEnvelope) -> String {
    let owner = snapshot.owner();
    let mut output = String::new();
    for name in [
        "domainry_owner_status",
        "domainry_owner_signal_availability",
        "domainry_owner_capacity_state",
        "domainry_owner_capacity_current",
        "domainry_owner_capacity_limit",
        "domainry_owner_capacity_effective_limit",
        "domainry_owner_capacity_reserved",
        "domainry_owner_capacity_headroom",
        "domainry_owner_capacity_utilization_ratio",
        "domainry_owner_capacity_arrival_rate",
        "domainry_owner_capacity_completion_rate",
        "domainry_owner_capacity_net_growth_rate",
        "domainry_owner_capacity_drain_eta_seconds",
        "domainry_owner_capacity_exhaustion_eta_seconds",
        "domainry_owner_queue_state",
        "domainry_owner_queue_depth",
        "domainry_owner_queue_oldest_age_seconds",
        "domainry_owner_queue_arrival_rate",
        "domainry_owner_queue_completion_rate",
        "domainry_owner_queue_drain_eta_seconds",
        "domainry_owner_queue_retry_count",
        "domainry_owner_queue_dead_letter_count",
        "domainry_owner_dependency_state",
        "domainry_owner_dependency_error_ratio",
        "domainry_owner_slo_objective",
        "domainry_owner_slo_total",
        "domainry_owner_slo_good",
        "domainry_owner_slo_bad",
    ] {
        let _ = writeln!(output, "# HELP {name} Source-owned Relay monitoring value.");
        let _ = writeln!(output, "# TYPE {name} gauge");
    }
    write_metric(
        &mut output,
        "domainry_owner_status",
        &[("owner", OWNER), ("module", MODULE), ("topology", "saas")],
        match owner.status {
            OwnerStatus::Healthy => 0.0,
            OwnerStatus::Degraded => 1.0,
            OwnerStatus::Unavailable => 2.0,
        },
    );
    for capacity in &owner.capacities {
        write_availability(
            &mut output,
            "capacity",
            signal_key(capacity.key),
            capacity.meta.availability,
        );
        write_metric(
            &mut output,
            "domainry_owner_capacity_state",
            &[
                ("owner", OWNER),
                ("key", signal_key(capacity.key)),
                ("state", capacity.state.as_str()),
            ],
            1.0,
        );
        let labels = [
            ("owner", OWNER),
            ("key", signal_key(capacity.key)),
            ("unit", capacity.meta.unit),
        ];
        write_optional_metric(
            &mut output,
            "domainry_owner_capacity_current",
            &labels,
            capacity.current,
        );
        write_optional_metric(
            &mut output,
            "domainry_owner_capacity_limit",
            &labels,
            capacity.configured_limit,
        );
        write_optional_metric(
            &mut output,
            "domainry_owner_capacity_effective_limit",
            &labels,
            capacity.effective_limit,
        );
        write_optional_metric(
            &mut output,
            "domainry_owner_capacity_reserved",
            &labels,
            capacity.reserved,
        );
        write_optional_metric(
            &mut output,
            "domainry_owner_capacity_headroom",
            &labels,
            capacity.headroom,
        );
        let key_labels = [("owner", OWNER), ("key", signal_key(capacity.key))];
        write_optional_metric(
            &mut output,
            "domainry_owner_capacity_utilization_ratio",
            &key_labels,
            capacity.utilization_ratio,
        );
        write_optional_metric(
            &mut output,
            "domainry_owner_capacity_arrival_rate",
            &key_labels,
            capacity.arrival_rate,
        );
        write_optional_metric(
            &mut output,
            "domainry_owner_capacity_completion_rate",
            &key_labels,
            capacity.completion_rate,
        );
        write_optional_metric(
            &mut output,
            "domainry_owner_capacity_net_growth_rate",
            &key_labels,
            capacity.net_growth_rate,
        );
        write_optional_metric(
            &mut output,
            "domainry_owner_capacity_drain_eta_seconds",
            &key_labels,
            capacity.drain_eta_seconds,
        );
        write_optional_metric(
            &mut output,
            "domainry_owner_capacity_exhaustion_eta_seconds",
            &key_labels,
            capacity.exhaustion_eta_seconds,
        );
    }
    for queue in &owner.queues {
        write_availability(
            &mut output,
            "queue",
            signal_key(queue.key),
            queue.meta.availability,
        );
        write_metric(
            &mut output,
            "domainry_owner_queue_state",
            &[
                ("owner", OWNER),
                ("key", signal_key(queue.key)),
                ("state", queue.state.as_str()),
            ],
            1.0,
        );
        let queue_labels = [("owner", OWNER), ("key", signal_key(queue.key))];
        write_optional_metric(
            &mut output,
            "domainry_owner_queue_depth",
            &queue_labels,
            queue.depth,
        );
        write_optional_metric(
            &mut output,
            "domainry_owner_queue_oldest_age_seconds",
            &queue_labels,
            queue.oldest_age_seconds,
        );
        write_optional_metric(
            &mut output,
            "domainry_owner_queue_arrival_rate",
            &queue_labels,
            queue.arrival_rate,
        );
        write_optional_metric(
            &mut output,
            "domainry_owner_queue_completion_rate",
            &queue_labels,
            queue.completion_rate,
        );
        write_optional_metric(
            &mut output,
            "domainry_owner_queue_drain_eta_seconds",
            &queue_labels,
            queue.drain_eta_seconds,
        );
        write_optional_metric(
            &mut output,
            "domainry_owner_queue_retry_count",
            &queue_labels,
            queue.retry_count.map(|count| count as f64),
        );
        write_optional_metric(
            &mut output,
            "domainry_owner_queue_dead_letter_count",
            &queue_labels,
            queue.dead_letter_count.map(|count| count as f64),
        );
    }
    let dependency = &owner.dependencies[0];
    write_availability(
        &mut output,
        "dependency",
        signal_key(dependency.key),
        dependency.meta.availability,
    );
    write_metric(
        &mut output,
        "domainry_owner_dependency_state",
        &[
            ("owner", OWNER),
            ("key", signal_key(dependency.key)),
            ("kind", dependency.kind),
            ("required", "true"),
            ("state", dependency.state.as_str()),
        ],
        1.0,
    );
    write_optional_metric(
        &mut output,
        "domainry_owner_dependency_error_ratio",
        &[("owner", OWNER), ("key", signal_key(dependency.key))],
        dependency.error_ratio,
    );
    for slo in &owner.slo_inputs {
        write_availability(
            &mut output,
            "slo",
            signal_key(slo.key),
            slo.meta.availability,
        );
        let labels = [("owner", OWNER), ("key", signal_key(slo.key))];
        for (name, value) in [
            ("domainry_owner_slo_objective", slo.objective),
            ("domainry_owner_slo_total", slo.total),
            ("domainry_owner_slo_good", slo.good),
            ("domainry_owner_slo_bad", slo.bad),
        ] {
            write_metric(&mut output, name, &labels, value);
        }
    }
    output.push_str("# EOF\n");
    output
}

fn write_availability(output: &mut String, kind: &str, key: &str, value: Availability) {
    write_metric(
        output,
        "domainry_owner_signal_availability",
        &[
            ("owner", OWNER),
            ("kind", kind),
            ("key", key),
            ("availability", value.as_str()),
        ],
        1.0,
    );
}

fn write_optional_metric(
    output: &mut String,
    name: &str,
    labels: &[(&str, &str)],
    value: Option<f64>,
) {
    if let Some(value) = value {
        write_metric(output, name, labels, value);
    }
}

fn write_metric(output: &mut String, name: &str, labels: &[(&str, &str)], value: f64) {
    output.push_str(name);
    if !labels.is_empty() {
        output.push('{');
        for (index, (key, value)) in labels.iter().enumerate() {
            if index > 0 {
                output.push(',');
            }
            let _ = write!(output, "{key}=\"");
            escape_label(output, value);
            output.push('"');
        }
        output.push('}');
    }
    let _ = writeln!(output, " {value}");
}

fn escape_label(output: &mut String, value: &str) {
    for character in value.chars() {
        match character {
            '\\' => output.push_str("\\\\"),
            '"' => output.push_str("\\\""),
            '\n' => output.push_str("\\n"),
            character => output.push(character),
        }
    }
}

fn signal_key(key: &str) -> &str {
    key.strip_prefix("relay.").unwrap_or("unknown")
}
