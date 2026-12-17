use anyhow::{Context, Result, ensure};
use base64::Engine;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::Deserialize;
use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

const MAX_CONNECTION_TICKET_BYTES: usize = 16 * 1024;
const MAX_TRUST_BUNDLE_BYTES: usize = 64 * 1024;
const MAX_CONNECTION_TICKET_TTL_SECONDS: i64 = 120;
const MAX_CLOCK_SKEW_SECONDS: i64 = 30;
const RELAY_AUDIENCE: &str = "praxis-relay";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TicketPurpose {
    ClientProxy,
    NodeTunnel,
}

impl TicketPurpose {
    fn claim(self) -> &'static str {
        match self {
            Self::ClientProxy => "relay_client_proxy",
            Self::NodeTunnel => "relay_node_tunnel",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConnectionTicketClaims {
    pub token_id: String,
    pub tenant_id: String,
    pub user_id: String,
    pub runtime_id: String,
    pub node_id: String,
    pub route_id: String,
    pub purpose: TicketPurpose,
    pub authorization_revision: String,
    pub proof_key_thumbprint: String,
    pub expires_at: i64,
}

#[derive(Clone)]
pub struct TicketVerifier {
    issuer: Arc<str>,
    authorized_party: Arc<str>,
    trust: TrustBundle,
}

impl fmt::Debug for TicketVerifier {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TicketVerifier")
            .field("issuer", &self.issuer)
            .field("audience", &RELAY_AUDIENCE)
            .field("authorized_party", &self.authorized_party)
            .field("trust_bundle", &"[redacted]")
            .finish()
    }
}

impl TicketVerifier {
    pub fn load(
        trust_bundle_path: impl Into<PathBuf>,
        issuer: impl Into<String>,
        authorized_party: impl Into<String>,
    ) -> Result<Self> {
        let issuer = normalize_issuer(issuer.into())?;
        let authorized_party = authorized_party.into().trim().to_owned();
        ensure!(
            valid_identifier(&authorized_party, 128),
            "Connection Ticket authorized party is invalid"
        );
        Ok(Self {
            issuer: issuer.into(),
            authorized_party: authorized_party.into(),
            trust: TrustBundle::load(trust_bundle_path.into())?,
        })
    }

    pub fn reload_trust_bundle(&self) -> Result<()> {
        self.trust.reload()
    }

    pub fn verify(
        &self,
        ticket: &str,
        expected_purpose: TicketPurpose,
    ) -> Result<ConnectionTicketClaims> {
        self.verify_at(ticket, expected_purpose, unix_seconds())
    }

    fn verify_at(
        &self,
        ticket: &str,
        expected_purpose: TicketPurpose,
        now: i64,
    ) -> Result<ConnectionTicketClaims> {
        ensure!(
            !ticket.is_empty()
                && ticket.len() <= MAX_CONNECTION_TICKET_BYTES
                && ticket == ticket.trim(),
            "Connection Ticket format is invalid"
        );
        let mut parts = ticket.split('.');
        let encoded_header = parts
            .next()
            .context("Connection Ticket format is invalid")?;
        let encoded_payload = parts
            .next()
            .context("Connection Ticket format is invalid")?;
        let encoded_signature = parts
            .next()
            .context("Connection Ticket format is invalid")?;
        ensure!(
            parts.next().is_none()
                && !encoded_header.is_empty()
                && !encoded_payload.is_empty()
                && !encoded_signature.is_empty(),
            "Connection Ticket format is invalid"
        );

        let header: TicketHeader = decode_json_segment(encoded_header, 4096)?;
        ensure!(
            header.algorithm == "EdDSA"
                && header.kind == "praxis-connection+jwt"
                && valid_identifier(&header.key_id, 128)
                && header.critical.is_empty(),
            "Connection Ticket header is invalid"
        );
        let signature_bytes = decode_segment(encoded_signature, 128)?;
        let signature = Signature::from_slice(&signature_bytes)
            .context("Connection Ticket signature is invalid")?;
        let verification_key = self.trust.key(&header.key_id)?;
        verification_key
            .verify(
                format!("{encoded_header}.{encoded_payload}").as_bytes(),
                &signature,
            )
            .context("Connection Ticket signature is invalid")?;

        let payload: TicketPayload = decode_json_segment(encoded_payload, 12 * 1024)?;
        ensure!(
            payload.issuer == self.issuer.as_ref()
                && payload.audience == RELAY_AUDIENCE
                && payload.authorized_party == self.authorized_party.as_ref()
                && payload.principal_type == "connection_ticket"
                && payload.purpose == expected_purpose.claim()
                && payload.subject == format!("runtime:{}", payload.runtime_id)
                && valid_identifier(&payload.token_id, 128)
                && valid_identifier(&payload.tenant_id, 128)
                && valid_identifier(&payload.user_id, 128)
                && valid_identifier(&payload.runtime_id, 128)
                && valid_identifier(&payload.node_id, 128)
                && valid_identifier(&payload.route_id, 128)
                && valid_identifier(&payload.authorization_revision, 256)
                && payload
                    .execution_profile
                    .as_deref()
                    .is_none_or(|value| valid_identifier(value, 128))
                && crate::proof::valid_thumbprint(&payload.confirmation.thumbprint),
            "Connection Ticket claims are invalid"
        );
        let lifetime = payload
            .expires_at
            .checked_sub(payload.issued_at)
            .context("Connection Ticket lifetime is invalid")?;
        ensure!(
            payload.not_before == payload.issued_at
                && lifetime > 0
                && lifetime <= MAX_CONNECTION_TICKET_TTL_SECONDS
                && now >= payload.issued_at.saturating_sub(MAX_CLOCK_SKEW_SECONDS)
                && now < payload.expires_at,
            "Connection Ticket lifetime is invalid"
        );

        Ok(ConnectionTicketClaims {
            token_id: payload.token_id,
            tenant_id: payload.tenant_id,
            user_id: payload.user_id,
            runtime_id: payload.runtime_id,
            node_id: payload.node_id,
            route_id: payload.route_id,
            purpose: expected_purpose,
            authorization_revision: payload.authorization_revision,
            proof_key_thumbprint: payload.confirmation.thumbprint,
            expires_at: payload.expires_at,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TicketHeader {
    #[serde(rename = "alg")]
    algorithm: String,
    #[serde(rename = "kid")]
    key_id: String,
    #[serde(rename = "typ")]
    kind: String,
    #[serde(rename = "crit", default)]
    critical: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TicketPayload {
    #[serde(rename = "iss")]
    issuer: String,
    #[serde(rename = "sub")]
    subject: String,
    #[serde(rename = "aud")]
    audience: String,
    #[serde(rename = "azp")]
    authorized_party: String,
    #[serde(rename = "exp")]
    expires_at: i64,
    #[serde(rename = "iat")]
    issued_at: i64,
    #[serde(rename = "nbf")]
    not_before: i64,
    #[serde(rename = "jti")]
    token_id: String,
    principal_type: String,
    tenant_id: String,
    user_id: String,
    runtime_id: String,
    #[serde(default)]
    execution_profile: Option<String>,
    node_id: String,
    route_id: String,
    purpose: String,
    authorization_revision: String,
    #[serde(rename = "cnf")]
    confirmation: TicketConfirmation,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TicketConfirmation {
    #[serde(rename = "jkt")]
    thumbprint: String,
}

#[derive(Clone)]
struct TrustBundle {
    path: Arc<PathBuf>,
    keys: Arc<RwLock<HashMap<String, VerifyingKey>>>,
}

impl TrustBundle {
    fn load(path: PathBuf) -> Result<Self> {
        let keys = read_trust_bundle(&path)?;
        Ok(Self {
            path: Arc::new(path),
            keys: Arc::new(RwLock::new(keys)),
        })
    }

    fn reload(&self) -> Result<()> {
        let replacement = read_trust_bundle(&self.path)?;
        *self
            .keys
            .write()
            .map_err(|_| anyhow::anyhow!("Identity trust bundle lock is poisoned"))? = replacement;
        Ok(())
    }

    fn key(&self, key_id: &str) -> Result<VerifyingKey> {
        self.keys
            .read()
            .map_err(|_| anyhow::anyhow!("Identity trust bundle lock is poisoned"))?
            .get(key_id)
            .copied()
            .context("Connection Ticket signing key is not trusted")
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JsonWebKeySet {
    keys: Vec<JsonWebKey>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JsonWebKey {
    #[serde(rename = "kty")]
    key_type: String,
    #[serde(rename = "use")]
    usage: String,
    #[serde(rename = "alg")]
    algorithm: String,
    #[serde(rename = "kid")]
    key_id: String,
    #[serde(rename = "crv")]
    curve: String,
    x: String,
}

fn read_trust_bundle(path: &Path) -> Result<HashMap<String, VerifyingKey>> {
    ensure!(
        !path.as_os_str().is_empty(),
        "Identity trust bundle path is required"
    );
    let contents = crate::secure_file::read_stable_public_file(path, MAX_TRUST_BUNDLE_BYTES)?;
    let document: JsonWebKeySet =
        serde_json::from_slice(&contents).context("Identity trust bundle JSON is invalid")?;
    ensure!(
        !document.keys.is_empty() && document.keys.len() <= 16,
        "Identity trust bundle key count is invalid"
    );
    let mut keys = HashMap::with_capacity(document.keys.len());
    for key in document.keys {
        ensure!(
            key.key_type == "OKP"
                && key.usage == "sig"
                && key.algorithm == "EdDSA"
                && key.curve == "Ed25519"
                && valid_identifier(&key.key_id, 128),
            "Identity trust bundle contains an invalid signing key"
        );
        let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(key.x)
            .context("Identity trust bundle key material is invalid")?;
        let public_key: [u8; 32] = decoded
            .try_into()
            .map_err(|_| anyhow::anyhow!("Identity trust bundle key material is invalid"))?;
        let verification_key = VerifyingKey::from_bytes(&public_key)
            .context("Identity trust bundle Ed25519 key is invalid")?;
        ensure!(
            keys.insert(key.key_id, verification_key).is_none(),
            "Identity trust bundle contains a duplicate key id"
        );
    }
    Ok(keys)
}

fn decode_json_segment<T: for<'de> Deserialize<'de>>(value: &str, max_bytes: usize) -> Result<T> {
    let decoded = decode_segment(value, max_bytes)?;
    serde_json::from_slice(&decoded).context("Connection Ticket JSON is invalid")
}

fn decode_segment(value: &str, max_bytes: usize) -> Result<Vec<u8>> {
    ensure!(
        !value.is_empty() && value.len() <= max_bytes.saturating_mul(2),
        "Connection Ticket segment size is invalid"
    );
    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(value)
        .context("Connection Ticket base64 is invalid")?;
    ensure!(
        decoded.len() <= max_bytes,
        "Connection Ticket segment size is invalid"
    );
    Ok(decoded)
}

fn valid_identifier(value: &str, max_length: usize) -> bool {
    !value.is_empty()
        && value.len() <= max_length
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-'))
}

fn normalize_issuer(value: String) -> Result<String> {
    let issuer = value.trim().trim_end_matches('/').to_owned();
    let secure_https = issuer
        .strip_prefix("https://")
        .is_some_and(valid_https_authority);
    let local_http = issuer
        .strip_prefix("http://")
        .is_some_and(loopback_http_authority);
    ensure!(
        (secure_https || local_http)
            && !issuer.contains('?')
            && !issuer.contains('#')
            && !issuer.bytes().any(|byte| byte.is_ascii_whitespace()),
        "Identity issuer must use HTTPS or loopback HTTP and contain no query or fragment"
    );
    Ok(issuer)
}

fn valid_https_authority(value: &str) -> bool {
    let authority = value.split('/').next().unwrap_or_default();
    !authority.is_empty()
        && !authority.starts_with(':')
        && !authority.contains('@')
        && !authority.bytes().any(|byte| byte.is_ascii_whitespace())
}

fn loopback_http_authority(value: &str) -> bool {
    let authority = value.split('/').next().unwrap_or_default();
    let (host, port) = if let Some(port) = authority.strip_prefix("localhost:") {
        ("localhost", Some(port))
    } else if let Some(port) = authority.strip_prefix("127.0.0.1:") {
        ("127.0.0.1", Some(port))
    } else if let Some(port) = authority.strip_prefix("[::1]:") {
        ("[::1]", Some(port))
    } else {
        (authority, None)
    };
    matches!(host, "localhost" | "127.0.0.1" | "[::1]")
        && port.is_none_or(|value| {
            !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit())
        })
}

fn unix_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::{Value, json};
    use std::fs;

    struct TestFiles {
        directory: PathBuf,
    }

    impl TestFiles {
        fn new() -> Self {
            let directory = std::env::temp_dir()
                .join(format!("praxis-relay-ticket-test-{}", uuid::Uuid::now_v7()));
            fs::create_dir(&directory).unwrap();
            Self { directory }
        }

        fn bundle(&self, signing_key: &SigningKey) -> PathBuf {
            let path = self.directory.join("identity-jwks.json");
            let contents = json!({
                "keys": [{
                    "kty": "OKP",
                    "use": "sig",
                    "alg": "EdDSA",
                    "kid": "0123456789abcdef",
                    "crv": "Ed25519",
                    "x": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signing_key.verifying_key().as_bytes())
                }]
            });
            fs::write(&path, serde_json::to_vec(&contents).unwrap()).unwrap();
            path
        }
    }

    impl Drop for TestFiles {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.directory);
        }
    }

    fn ticket(signing_key: &SigningKey, now: i64, purpose: TicketPurpose) -> String {
        ticket_with(
            signing_key,
            now,
            purpose,
            |header| header,
            |payload| payload,
        )
    }

    fn ticket_with(
        signing_key: &SigningKey,
        now: i64,
        purpose: TicketPurpose,
        edit_header: impl FnOnce(Value) -> Value,
        edit_payload: impl FnOnce(Value) -> Value,
    ) -> String {
        let header = edit_header(json!({
            "alg": "EdDSA",
            "kid": "0123456789abcdef",
            "typ": "praxis-connection+jwt"
        }));
        let payload = edit_payload(json!({
            "iss": "https://identity.example.com/runtime",
            "sub": "runtime:runtime-a",
            "aud": "praxis-relay",
            "azp": "service:praxis-control",
            "exp": now + 60,
            "iat": now,
            "nbf": now,
            "jti": "cti_example",
            "principal_type": "connection_ticket",
            "tenant_id": "tenant-a",
            "user_id": "user-a",
            "runtime_id": "runtime-a",
            "node_id": "node-a",
            "route_id": "route-a",
            "purpose": purpose.claim(),
            "authorization_revision": "revision-a",
            "cnf": {"jkt": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0_u8; 32])}
        }));
        let encoded_header = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&header).unwrap());
        let encoded_payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&payload).unwrap());
        let signing_input = format!("{encoded_header}.{encoded_payload}");
        let signature = signing_key.sign(signing_input.as_bytes());
        format!(
            "{signing_input}.{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signature.to_bytes())
        )
    }

    fn verifier(files: &TestFiles, signing_key: &SigningKey) -> TicketVerifier {
        TicketVerifier::load(
            files.bundle(signing_key),
            "https://identity.example.com/runtime/",
            "service:praxis-control",
        )
        .unwrap()
    }

    #[test]
    fn verifies_exact_identity_route_and_purpose_claims() {
        let files = TestFiles::new();
        let signing_key = SigningKey::from_bytes(&[7; 32]);
        let now = 1_800_000_000;
        let verifier = verifier(&files, &signing_key);
        let claims = verifier
            .verify_at(
                &ticket(&signing_key, now, TicketPurpose::ClientProxy),
                TicketPurpose::ClientProxy,
                now + 1,
            )
            .unwrap();
        assert_eq!(claims.tenant_id, "tenant-a");
        assert_eq!(claims.user_id, "user-a");
        assert_eq!(claims.runtime_id, "runtime-a");
        assert_eq!(claims.node_id, "node-a");
        assert_eq!(claims.route_id, "route-a");
        assert_eq!(claims.authorization_revision, "revision-a");
        assert!(crate::proof::valid_thumbprint(&claims.proof_key_thumbprint));
    }

    #[test]
    fn rejects_wrong_purpose_issuer_audience_party_and_unknown_claims() {
        let files = TestFiles::new();
        let signing_key = SigningKey::from_bytes(&[8; 32]);
        let now = 1_800_000_000;
        let verifier = verifier(&files, &signing_key);
        let client_ticket = ticket(&signing_key, now, TicketPurpose::ClientProxy);
        assert!(
            verifier
                .verify_at(&client_ticket, TicketPurpose::NodeTunnel, now)
                .is_err()
        );
        for field in ["iss", "aud", "azp"] {
            let token = ticket_with(
                &signing_key,
                now,
                TicketPurpose::ClientProxy,
                |header| header,
                |mut payload| {
                    payload[field] = Value::String("wrong-value".to_owned());
                    payload
                },
            );
            assert!(
                verifier
                    .verify_at(&token, TicketPurpose::ClientProxy, now)
                    .is_err()
            );
        }
        let unknown = ticket_with(
            &signing_key,
            now,
            TicketPurpose::ClientProxy,
            |header| header,
            |mut payload| {
                payload["unexpected"] = Value::Bool(true);
                payload
            },
        );
        assert!(
            verifier
                .verify_at(&unknown, TicketPurpose::ClientProxy, now)
                .is_err()
        );
    }

    #[test]
    fn rejects_wrong_type_algorithm_signature_and_lifetime() {
        let files = TestFiles::new();
        let signing_key = SigningKey::from_bytes(&[9; 32]);
        let now = 1_800_000_000;
        let verifier = verifier(&files, &signing_key);
        for field in ["alg", "typ"] {
            let token = ticket_with(
                &signing_key,
                now,
                TicketPurpose::ClientProxy,
                |mut header| {
                    header[field] = Value::String("wrong-value".to_owned());
                    header
                },
                |payload| payload,
            );
            assert!(
                verifier
                    .verify_at(&token, TicketPurpose::ClientProxy, now)
                    .is_err()
            );
        }
        let mut tampered = ticket(&signing_key, now, TicketPurpose::ClientProxy);
        tampered.push('x');
        assert!(
            verifier
                .verify_at(&tampered, TicketPurpose::ClientProxy, now)
                .is_err()
        );
        assert!(
            verifier
                .verify_at(
                    &ticket(&signing_key, now, TicketPurpose::ClientProxy),
                    TicketPurpose::ClientProxy,
                    now + 61,
                )
                .is_err()
        );
        let overlong = ticket_with(
            &signing_key,
            now,
            TicketPurpose::ClientProxy,
            |header| header,
            |mut payload| {
                payload["exp"] = Value::from(now + MAX_CONNECTION_TICKET_TTL_SECONDS + 1);
                payload
            },
        );
        assert!(
            verifier
                .verify_at(&overlong, TicketPurpose::ClientProxy, now)
                .is_err()
        );
    }

    #[test]
    fn reloads_rotated_public_keys_without_storing_a_signing_secret() {
        let files = TestFiles::new();
        let first = SigningKey::from_bytes(&[10; 32]);
        let second = SigningKey::from_bytes(&[11; 32]);
        let now = 1_800_000_000;
        let path = files.bundle(&first);
        let verifier = TicketVerifier::load(
            &path,
            "https://identity.example.com/runtime",
            "service:praxis-control",
        )
        .unwrap();
        assert!(
            verifier
                .verify_at(
                    &ticket(&first, now, TicketPurpose::NodeTunnel),
                    TicketPurpose::NodeTunnel,
                    now,
                )
                .is_ok()
        );
        files.bundle(&second);
        verifier.reload_trust_bundle().unwrap();
        assert!(
            verifier
                .verify_at(
                    &ticket(&first, now, TicketPurpose::NodeTunnel),
                    TicketPurpose::NodeTunnel,
                    now,
                )
                .is_err()
        );
        assert!(
            verifier
                .verify_at(
                    &ticket(&second, now, TicketPurpose::NodeTunnel),
                    TicketPurpose::NodeTunnel,
                    now,
                )
                .is_ok()
        );
        let debug = format!("{verifier:?}");
        assert!(!debug.contains("eyJ"));
        assert!(!debug.contains(path.to_string_lossy().as_ref()));
        assert!(debug.contains("[redacted]"));
    }

    #[cfg(unix)]
    #[test]
    fn rejects_writable_and_symbolic_link_trust_bundles() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let files = TestFiles::new();
        let signing_key = SigningKey::from_bytes(&[12; 32]);
        let path = files.bundle(&signing_key);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(
            TicketVerifier::load(
                &path,
                "https://identity.example.com/runtime",
                "service:praxis-control"
            )
            .is_err()
        );
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let link = files.directory.join("identity-jwks-link.json");
        symlink(&path, &link).unwrap();
        assert!(
            TicketVerifier::load(
                &link,
                "https://identity.example.com/runtime",
                "service:praxis-control"
            )
            .is_err()
        );
    }
}
