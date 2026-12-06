use anyhow::{Context, Result, ensure};
use base64::Engine;
use domainry_code_protocol::{RelayTicketClaims, UnixMillis};
use hmac::{Hmac, Mac};
use sha2::Sha256;

#[derive(Clone)]
pub struct TicketVerifier {
    key: Vec<u8>,
}

impl TicketVerifier {
    pub fn new(secret: String) -> Result<Self> {
        ensure!(
            secret.as_bytes().len() >= 32,
            "Relay shared secret must be at least 32 bytes"
        );
        Ok(Self {
            key: secret.into_bytes(),
        })
    }

    pub fn verify(&self, ticket: &str) -> Result<RelayTicketClaims> {
        let (payload, signature) = ticket
            .split_once('.')
            .context("Relay ticket format is invalid")?;
        let signature = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(signature)?;
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.key)?;
        mac.update(payload.as_bytes());
        mac.verify_slice(&signature)
            .map_err(|_| anyhow::anyhow!("Relay ticket signature is invalid"))?;
        let claims: RelayTicketClaims = serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(payload)?,
        )?;
        ensure!(claims.expires_at.0 > now().0, "Relay ticket has expired");
        Ok(claims)
    }
}

fn now() -> UnixMillis {
    UnixMillis(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as i64,
    )
}
