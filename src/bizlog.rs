use axum::http::HeaderMap;
use serde_json::{Map, Value};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

const SENSITIVE_KEY_TOKENS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "token",
    "authorization",
    "cookie",
    "prompt",
    "transcript",
    "private_key",
    "api_key",
    "credential",
    "ciphertext",
    "plaintext",
];

fn is_sensitive_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    SENSITIVE_KEY_TOKENS
        .iter()
        .any(|needle| lower.contains(needle))
}

pub(crate) fn trace_id_from_headers(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get("traceparent")?.to_str().ok()?.trim();
    let mut parts = raw.split('-');
    let _version = parts.next()?;
    let trace_id = parts.next()?;
    let span_id = parts.next()?;
    if trace_id.len() != 32
        || span_id.len() != 16
        || !trace_id.bytes().all(|b| b.is_ascii_hexdigit())
        || !span_id.bytes().all(|b| b.is_ascii_hexdigit())
        || trace_id.bytes().all(|b| b == b'0')
    {
        return None;
    }
    Some(trace_id.to_ascii_lowercase())
}

pub(crate) fn format_biz_event(
    level: &str,
    service: &str,
    event: &str,
    trace_id: Option<&str>,
    fields: &[(&str, Value)],
) -> String {
    let mut obj = Map::new();
    let ts = OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_default();
    obj.insert("ts".to_string(), Value::String(ts));
    obj.insert("level".to_string(), Value::String(level.to_string()));
    obj.insert("service".to_string(), Value::String(service.to_string()));
    obj.insert("event".to_string(), Value::String(event.to_string()));
    if let Some(tid) = trace_id.filter(|s| !s.is_empty()) {
        obj.insert("trace_id".to_string(), Value::String(tid.to_string()));
    }
    for (k, v) in fields {
        if k.is_empty() || is_sensitive_key(k) {
            continue;
        }
        obj.insert((*k).to_string(), v.clone());
    }
    Value::Object(obj).to_string()
}

pub(crate) fn log_biz_event(
    level: &str,
    service: &str,
    event: &str,
    trace_id: Option<&str>,
    fields: &[(&str, Value)],
) {
    let line = format_biz_event(level, service, event, trace_id, fields);
    println!("{line}");
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;
    use serde_json::json;

    #[test]
    fn formats_json_and_strips_sensitive_keys() {
        let line = format_biz_event(
            "WARN",
            "praxis-relay",
            "relay.tunnel.rejected",
            Some("4bf92f3577b34da6a3ce929d0e0e4736"),
            &[
                ("node_id", json!("node-1")),
                ("runtime_id", json!("rt-1")),
                ("auth_token", json!("should-drop")),
                ("password", json!("should-drop")),
                ("reason", json!("capacity_exhausted")),
            ],
        );
        let parsed: Value = serde_json::from_str(&line).expect("valid json");
        assert_eq!(parsed["level"], "WARN");
        assert_eq!(parsed["service"], "praxis-relay");
        assert_eq!(parsed["event"], "relay.tunnel.rejected");
        assert_eq!(parsed["trace_id"], "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(parsed["node_id"], "node-1");
        assert_eq!(parsed["reason"], "capacity_exhausted");
        assert!(parsed.get("auth_token").is_none());
        assert!(parsed.get("password").is_none());
    }

    #[test]
    fn extracts_valid_traceparent() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "traceparent",
            HeaderValue::from_static(
                "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            ),
        );
        assert_eq!(
            trace_id_from_headers(&headers).as_deref(),
            Some("4bf92f3577b34da6a3ce929d0e0e4736")
        );

        let mut bad = HeaderMap::new();
        bad.insert(
            "traceparent",
            HeaderValue::from_static(
                "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
            ),
        );
        assert!(trace_id_from_headers(&bad).is_none());
    }
}
