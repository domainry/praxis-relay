use crate::http_utils::{bearer_ticket, reject_browser_or_query};
use crate::monitoring;
use crate::monitoring_http::{MONITORING_TOKEN_HEADER, authorize_monitoring};
use crate::proxy::{base64_encoded_length, declared_body_length, stream_frame};
use crate::state::{MAX_RELAY_BODY_BYTES, MonitoringTokenDigest, RouteScope};
use crate::ticket::{ConnectionTicketClaims, TicketPurpose};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use base64::Engine;
use praxis_protocol::RelayHttpStreamFrame;

const MONITORING_TOKEN: &str = "0123456789abcdef0123456789abcdef";

#[test]
fn bearer_ticket_requires_one_exact_bearer_header() {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer header.payload.signature"),
    );
    assert_eq!(bearer_ticket(&headers).unwrap(), "header.payload.signature");

    headers.append(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer second.ticket.value"),
    );
    assert!(bearer_ticket(&headers).is_err());

    let mut wrong_scheme = HeaderMap::new();
    wrong_scheme.insert(
        header::AUTHORIZATION,
        HeaderValue::from_static("Basic header.payload.signature"),
    );
    assert!(bearer_ticket(&wrong_scheme).is_err());
}

#[test]
fn relay_data_plane_rejects_browser_origins_and_query_strings() {
    let clean = HeaderMap::new();
    assert!(reject_browser_or_query(&clean, &"/v1/routes/route-a".parse().unwrap()).is_ok());
    assert!(
        reject_browser_or_query(&clean, &"/v1/routes/route-a?ticket=secret".parse().unwrap())
            .is_err()
    );

    let mut browser = HeaderMap::new();
    browser.insert(
        header::ORIGIN,
        HeaderValue::from_static("https://console.example.com"),
    );
    assert!(reject_browser_or_query(&browser, &"/v1/routes/route-a".parse().unwrap()).is_err());
}

#[test]
fn route_scope_keeps_tenant_user_and_authorization_revision() {
    let claims = ConnectionTicketClaims {
        token_id: "cti-a".to_owned(),
        tenant_id: "tenant-a".to_owned(),
        user_id: "user-a".to_owned(),
        runtime_id: "runtime-a".to_owned(),
        node_id: "node-a".to_owned(),
        route_id: "route-a".to_owned(),
        purpose: TicketPurpose::ClientProxy,
        authorization_revision: "revision-a".to_owned(),
        proof_key_thumbprint: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0_u8; 32]),
        expires_at: 1_800_000_060,
    };
    let scope = RouteScope::from(&claims);
    assert_eq!(scope.tenant_id, "tenant-a");
    assert_eq!(scope.user_id, "user-a");
    assert_eq!(scope.authorization_revision, "revision-a");
}

#[test]
fn runtime_error_details_are_not_reflected_to_clients() {
    let encoded = stream_frame(RelayHttpStreamFrame::Error {
        reason: "provider token leaked in upstream error".to_owned(),
    })
    .unwrap();
    let frame: RelayHttpStreamFrame = serde_json::from_slice(&encoded).unwrap();
    assert_eq!(
        frame,
        RelayHttpStreamFrame::Error {
            reason: "relay_runtime_error".to_owned()
        }
    );
}

#[test]
fn relay_body_accounting_requires_canonical_bounded_content_length() {
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("4194304"));
    assert_eq!(
        declared_body_length(&headers).unwrap(),
        MAX_RELAY_BODY_BYTES
    );
    assert_eq!(
        base64_encoded_length(MAX_RELAY_BODY_BYTES).unwrap(),
        5_592_408
    );

    headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("04194304"));
    assert_eq!(
        declared_body_length(&headers).unwrap_err().0,
        StatusCode::BAD_REQUEST
    );
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("4194305"));
    assert_eq!(
        declared_body_length(&headers).unwrap_err().0,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("1"));
    headers.insert(
        header::TRANSFER_ENCODING,
        HeaderValue::from_static("chunked"),
    );
    assert_eq!(
        declared_body_length(&headers).unwrap_err().0,
        StatusCode::BAD_REQUEST
    );
}

#[test]
fn monitoring_auth_requires_loopback_and_one_exact_local_token() {
    let expected = MonitoringTokenDigest::parse(MONITORING_TOKEN).unwrap();
    let uri = monitoring::SNAPSHOT_PATH.parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        MONITORING_TOKEN_HEADER,
        HeaderValue::from_static(MONITORING_TOKEN),
    );
    assert!(
        authorize_monitoring(&expected, "127.0.0.1:1234".parse().unwrap(), &uri, &headers).is_ok()
    );
    assert_eq!(
        authorize_monitoring(
            &expected,
            "192.0.2.10:1234".parse().unwrap(),
            &uri,
            &headers,
        ),
        Err(StatusCode::BAD_REQUEST)
    );

    let mut missing = HeaderMap::new();
    assert_eq!(
        authorize_monitoring(&expected, "[::1]:1234".parse().unwrap(), &uri, &missing),
        Err(StatusCode::UNAUTHORIZED)
    );
    missing.insert(
        MONITORING_TOKEN_HEADER,
        HeaderValue::from_static("wrong-token"),
    );
    assert_eq!(
        authorize_monitoring(&expected, "[::1]:1234".parse().unwrap(), &uri, &missing),
        Err(StatusCode::UNAUTHORIZED)
    );
    missing.append(
        MONITORING_TOKEN_HEADER,
        HeaderValue::from_static(MONITORING_TOKEN),
    );
    assert_eq!(
        authorize_monitoring(&expected, "[::1]:1234".parse().unwrap(), &uri, &missing),
        Err(StatusCode::UNAUTHORIZED)
    );
}

#[test]
fn monitoring_auth_rejects_caller_scope_and_browser_context() {
    let expected = MonitoringTokenDigest::parse(MONITORING_TOKEN).unwrap();
    for header_name in [
        "authorization",
        "origin",
        "cookie",
        "x-forwarded-for",
        "x-tenant-id",
        "x-user-id",
        "x-principal-id",
        "dpop",
        "content-length",
    ] {
        let mut headers = HeaderMap::new();
        headers.insert(
            MONITORING_TOKEN_HEADER,
            HeaderValue::from_static(MONITORING_TOKEN),
        );
        headers.insert(
            axum::http::HeaderName::from_bytes(header_name.as_bytes()).unwrap(),
            HeaderValue::from_static("caller-controlled"),
        );
        assert_eq!(
            authorize_monitoring(
                &expected,
                "127.0.0.1:1234".parse().unwrap(),
                &monitoring::SNAPSHOT_PATH.parse().unwrap(),
                &headers,
            ),
            Err(StatusCode::BAD_REQUEST),
            "accepted forbidden header {header_name}",
        );
    }
    let mut headers = HeaderMap::new();
    headers.insert(
        MONITORING_TOKEN_HEADER,
        HeaderValue::from_static(MONITORING_TOKEN),
    );
    assert_eq!(
        authorize_monitoring(
            &expected,
            "127.0.0.1:1234".parse().unwrap(),
            &format!("{}?tenant_id=tenant-a", monitoring::SNAPSHOT_PATH)
                .parse()
                .unwrap(),
            &headers,
        ),
        Err(StatusCode::BAD_REQUEST)
    );
}

#[test]
fn monitoring_token_rejects_short_or_whitespace_bearing_secrets() {
    assert!(MonitoringTokenDigest::parse("short").is_err());
    assert!(MonitoringTokenDigest::parse("0123456789abcdef0123456789abcdef\n").is_err());
    assert!(MonitoringTokenDigest::parse("0123456789abcdef 123456789abcdef").is_err());
}
