use anyhow::{Context, Result, ensure};
use base64::Engine;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::Deserialize;
use sha2::{Digest, Sha256};

const MAX_PROOF_BYTES: usize = 16 * 1024;
const MAX_CLOCK_SKEW_SECONDS: i64 = 10;

pub struct ConnectionProof {
    pub replay_key: String,
}

pub fn verify(
    proof: &str,
    ticket: &str,
    expected_thumbprint: &str,
    method: &str,
    target_uri: &str,
    now: i64,
) -> Result<ConnectionProof> {
    ensure!(
        !proof.is_empty()
            && proof.len() <= MAX_PROOF_BYTES
            && proof == proof.trim()
            && valid_thumbprint(expected_thumbprint),
        "Connection proof format is invalid"
    );
    let mut parts = proof.split('.');
    let encoded_header = parts.next().context("Connection proof format is invalid")?;
    let encoded_payload = parts.next().context("Connection proof format is invalid")?;
    let encoded_signature = parts.next().context("Connection proof format is invalid")?;
    ensure!(
        parts.next().is_none()
            && !encoded_header.is_empty()
            && !encoded_payload.is_empty()
            && !encoded_signature.is_empty(),
        "Connection proof format is invalid"
    );

    let header: ProofHeader = decode_json_segment(encoded_header, 4096)?;
    ensure!(
        header.algorithm == "EdDSA"
            && header.kind == "dpop+jwt"
            && header.critical.is_empty()
            && header.key.key_type == "OKP"
            && header.key.curve == "Ed25519",
        "Connection proof header is invalid"
    );
    let public_key = decode_segment(&header.key.x, 32)?;
    ensure!(
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&public_key) == header.key.x,
        "Connection proof key is not canonical"
    );
    let public_key: [u8; 32] = public_key
        .try_into()
        .map_err(|_| anyhow::anyhow!("Connection proof key is invalid"))?;
    let canonical = format!(
        "{{\"crv\":\"Ed25519\",\"kty\":\"OKP\",\"x\":\"{}\"}}",
        header.key.x
    );
    let thumbprint = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(Sha256::digest(canonical.as_bytes()));
    ensure!(
        thumbprint == expected_thumbprint,
        "Connection proof key does not match ticket"
    );
    let verification_key =
        VerifyingKey::from_bytes(&public_key).context("Connection proof Ed25519 key is invalid")?;
    let signature = Signature::from_slice(&decode_segment(encoded_signature, 128)?)
        .context("Connection proof signature is invalid")?;
    verification_key
        .verify(
            format!("{encoded_header}.{encoded_payload}").as_bytes(),
            &signature,
        )
        .context("Connection proof signature is invalid")?;

    let payload: ProofPayload = decode_json_segment(encoded_payload, 8192)?;
    let expected_ticket_hash =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(ticket.as_bytes()));
    ensure!(
        payload.method == method
            && payload.target_uri == target_uri
            && payload.ticket_hash == expected_ticket_hash
            && valid_identifier(&payload.token_id, 128)
            && payload.issued_at >= now.saturating_sub(MAX_CLOCK_SKEW_SECONDS)
            && payload.issued_at <= now.saturating_add(MAX_CLOCK_SKEW_SECONDS),
        "Connection proof claims are invalid"
    );
    Ok(ConnectionProof {
        replay_key: thumbprint + ":" + &payload.token_id,
    })
}

pub fn valid_thumbprint(value: &str) -> bool {
    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(value);
    decoded.is_ok_and(|bytes| {
        bytes.len() == 32 && base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes) == value
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProofHeader {
    #[serde(rename = "alg")]
    algorithm: String,
    #[serde(rename = "typ")]
    kind: String,
    #[serde(rename = "crit", default)]
    critical: Vec<String>,
    #[serde(rename = "jwk")]
    key: ProofKey,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProofKey {
    #[serde(rename = "kty")]
    key_type: String,
    #[serde(rename = "crv")]
    curve: String,
    x: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProofPayload {
    #[serde(rename = "htm")]
    method: String,
    #[serde(rename = "htu")]
    target_uri: String,
    #[serde(rename = "iat")]
    issued_at: i64,
    #[serde(rename = "jti")]
    token_id: String,
    #[serde(rename = "ath")]
    ticket_hash: String,
}

fn decode_json_segment<T: for<'de> Deserialize<'de>>(value: &str, max_bytes: usize) -> Result<T> {
    serde_json::from_slice(&decode_segment(value, max_bytes)?)
        .context("Connection proof JSON is invalid")
}

fn decode_segment(value: &str, max_bytes: usize) -> Result<Vec<u8>> {
    ensure!(
        !value.is_empty() && value.len() <= max_bytes.saturating_mul(2),
        "Connection proof segment size is invalid"
    );
    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(value)
        .context("Connection proof base64 is invalid")?;
    ensure!(
        decoded.len() <= max_bytes,
        "Connection proof segment size is invalid"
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

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::json;

    fn signed_proof(
        signing_key: &SigningKey,
        ticket: &str,
        method: &str,
        target_uri: &str,
        now: i64,
    ) -> (String, String) {
        let x = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(signing_key.verifying_key().as_bytes());
        let canonical = format!("{{\"crv\":\"Ed25519\",\"kty\":\"OKP\",\"x\":\"{x}\"}}");
        let thumbprint = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(Sha256::digest(canonical.as_bytes()));
        let header = json!({
            "alg": "EdDSA",
            "typ": "dpop+jwt",
            "jwk": {"kty": "OKP", "crv": "Ed25519", "x": x}
        });
        let payload = json!({
            "htm": method,
            "htu": target_uri,
            "iat": now,
            "jti": "proof-example",
            "ath": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(ticket.as_bytes()))
        });
        let encoded_header = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&header).unwrap());
        let encoded_payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&payload).unwrap());
        let signing_input = format!("{encoded_header}.{encoded_payload}");
        let signature = signing_key.sign(signing_input.as_bytes());
        (
            format!(
                "{signing_input}.{}",
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signature.to_bytes())
            ),
            thumbprint,
        )
    }

    #[test]
    fn verifies_ticket_method_target_and_holder_binding() {
        let key = SigningKey::from_bytes(&[11; 32]);
        let ticket = "ticket.header.signature";
        let target = "https://relay.example.com/v1/routes/route-a/nodes/node-a/runtimes/runtime-a";
        let (proof, thumbprint) = signed_proof(&key, ticket, "POST", target, 1_800_000_000);
        assert!(verify(&proof, ticket, &thumbprint, "POST", target, 1_800_000_001).is_ok());
        assert!(verify(&proof, ticket, &thumbprint, "GET", target, 1_800_000_001).is_err());
        assert!(
            verify(
                &proof,
                "other-ticket",
                &thumbprint,
                "POST",
                target,
                1_800_000_001
            )
            .is_err()
        );
    }
}
