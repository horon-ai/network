//! One-shot room invite tokens (`hni1_<base64url>`) and fingerprint-pinned relay discovery
//! (`GET /v1/endpoint`).

use crate::{CONNECT_TIMEOUT, Endpoint, net};
use anyhow::{Context, Result, ensure};
use horon_network_crypto::{
    Public, Zeroize, Zeroizing, decode_base64url, derive_invite_redeem_secret, encode_base64url,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt;

/// Wire prefix for compact one-shot Horon Network room invite tokens.
pub const INVITE_TOKEN_PREFIX: &str = "hni1_";
/// Maximum accepted length of a serialized `hni1_...` invite token.
pub const MAX_INVITE_TOKEN_LEN: usize = 4096;
/// Maximum accepted size of a `GET /v1/endpoint` discovery document (16 KiB).
pub const MAX_ENDPOINT_DISCOVERY_BYTES: usize = 16 * 1024;
/// Default static public join page hosted on GitHub Pages.
pub const DEFAULT_PUBLIC_JOIN_PAGE_URL: &str = "https://horon-ai.github.io/network/join.html";

/// Compact one-shot room invite payload encoded inside `hni1_<base64url>`.
///
/// The `secret` field holds the base64url-encoded 32-byte root invite secret. Clients derive:
/// - `redeem_secret = HKDF(secret, "horon/invite/redeem-secret/v1")` (sent to the relay), and
/// - `e2ee_wrap_key = HKDF(secret, "horon/invite/e2ee-key/v1")` (client-only; never sent to relay).
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InviteToken {
    /// Format version (currently `1`).
    pub v: u8,
    /// Relay base URL (`https://...` or loopback `http://...`; never `unix:`).
    pub url: String,
    /// Pinned lowercase 64-hex SHA-256 fingerprint of the relay's [`Public`] key.
    pub relay_fp: String,
    /// Target room identifier.
    pub room: String,
    /// Unique invite identifier (`16..=64` valid ID chars).
    pub invite_id: String,
    /// Unpadded base64url encoding of the 32-byte root invite secret.
    pub secret: String,
    /// Optional suggested or relay-bound actor identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    /// Indicates whether the target room is end-to-end encrypted.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub e2ee: bool,
    /// Optional advisory Unix expiration timestamp (relay enforces authoritatively).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
}

impl fmt::Debug for InviteToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InviteToken")
            .field("v", &self.v)
            .field("url", &self.url)
            .field("relay_fp", &self.relay_fp)
            .field("room", &self.room)
            .field("invite_id", &self.invite_id)
            .field("secret", &"[REDACTED]")
            .field("actor", &self.actor)
            .field("e2ee", &self.e2ee)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl Drop for InviteToken {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

/// Parameters for [`crate::Client::create_invite`].
#[derive(Clone, Debug)]
pub struct CreateInviteOptions {
    pub room: String,
    pub relay_url: String,
    pub target_actor: Option<String>,
    pub allow_register: bool,
    pub capability: String,
    pub role: String,
    pub ttl: i64,
    pub max_uses: i64,
    pub welcome_seq: Option<i64>,
}

/// Output returned by [`crate::Client::create_invite`].
pub struct CreatedInvite {
    pub invite_id: String,
    pub room: String,
    pub token: Zeroizing<String>,
    pub payload: InviteToken,
    pub e2ee: bool,
    pub expires_at: i64,
    pub welcome_seq: Option<i64>,
    pub response: Value,
}

/// E2EE epoch key unwrapped from a redeemed invite and ready to persist locally.
pub struct BootstrappedE2eeKey {
    pub room: String,
    pub epoch: i64,
    pub owner_fingerprint: String,
    pub key: Zeroizing<[u8; 32]>,
}

/// Output returned by [`crate::Client::redeem_invite`].
pub struct RedeemedInvite {
    pub registered: bool,
    pub actor: String,
    pub room: String,
    pub role: String,
    pub e2ee: bool,
    pub epoch: i64,
    pub welcome_seq: Option<i64>,
    pub e2ee_key: Option<BootstrappedE2eeKey>,
    pub response: Value,
}

fn valid_hex_fingerprint(fp: &str) -> bool {
    fp.len() == 64
        && fp
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Validates a shareable relay URL suitable for an invite token (never `unix:`).
pub fn validate_invite_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    ensure!(
        !trimmed.is_empty() && !trimmed.starts_with("unix:"),
        "invite URL must be an http(s):// or ws(s):// relay URL, not unix:"
    );
    ensure!(
        !trimmed.contains('\\') && !trimmed.chars().any(char::is_control),
        "invite URL must not contain backslashes or control characters"
    );
    let Some((_, rest)) = trimmed.split_once("://") else {
        anyhow::bail!("invite URL must include scheme://host");
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    ensure!(
        !authority.contains('@'),
        "invite URL must not contain credentials or userinfo"
    );
    let parsed = reqwest::Url::parse(trimmed).context("invalid invite relay URL")?;
    ensure!(
        matches!(parsed.scheme(), "http" | "https" | "ws" | "wss")
            && parsed.host_str().is_some_and(|h| !h.is_empty())
            && parsed.username().is_empty()
            && parsed.password().is_none()
            && parsed.query().is_none()
            && parsed.fragment().is_none(),
        "invite URL must include a host without credentials, query, or fragment"
    );
    Ok(parsed.as_str().trim_end_matches('/').to_owned())
}

/// Builds the `GET /v1/endpoint` discovery URL for `relay_url`.
pub fn discovery_endpoint_url(relay_url: &str) -> Result<String> {
    let normalized = validate_invite_url(relay_url)?;
    let mut parsed = reqwest::Url::parse(&normalized).context("invalid relay URL")?;
    let http_scheme = match parsed.scheme() {
        "http" | "ws" => "http",
        "https" | "wss" => "https",
        _ => anyhow::bail!("unsupported relay URL scheme"),
    };
    parsed
        .set_scheme(http_scheme)
        .map_err(|()| anyhow::anyhow!("cannot convert relay URL to HTTP(S)"))?;
    let base_path = parsed.path().trim_end_matches('/');
    parsed.set_path(&format!("{base_path}/v1/endpoint"));
    Ok(parsed.to_string())
}

/// Builds a public join URL putting `encoded_token` strictly in the `#fragment`
/// so the invite secret is never transmitted to static page hosts or server logs.
pub fn public_join_url(base_url: &str, encoded_token: &str) -> Result<String> {
    let trimmed = base_url.trim();
    ensure!(
        !trimmed.is_empty()
            && !trimmed.contains('\\')
            && !trimmed.chars().any(char::is_control)
            && !trimmed.contains('#'),
        "public join page URL must be a valid URL without fragment or control characters"
    );
    let parsed = reqwest::Url::parse(trimmed).context("invalid public join page URL")?;
    let is_loopback = parsed.host_str().is_some_and(|h| {
        h.eq_ignore_ascii_case("localhost") || h == "127.0.0.1" || h == "[::1]" || h == "::1"
    });
    ensure!(
        (parsed.scheme() == "https" || (parsed.scheme() == "http" && is_loopback))
            && parsed.host_str().is_some_and(|h| !h.is_empty())
            && parsed.username().is_empty()
            && parsed.password().is_none()
            && parsed.query().is_none(),
        "public join page URL must use https:// (or loopback http://) without credentials or query"
    );
    ensure!(
        encoded_token.starts_with(INVITE_TOKEN_PREFIX)
            && encoded_token.len() <= MAX_INVITE_TOKEN_LEN
            && encoded_token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'),
        "invalid encoded invite token"
    );
    Ok(format!("{trimmed}#{encoded_token}"))
}

/// Returns `true` when `raw` looks like a one-shot invite token or invite URL rather than a room ID.
#[must_use]
pub fn is_invite_input(raw: &str) -> bool {
    let t = raw.trim();
    t.starts_with(INVITE_TOKEN_PREFIX)
        || t.contains(&format!("#{INVITE_TOKEN_PREFIX}"))
        || t.starts_with("http://")
        || t.starts_with("https://")
}

impl InviteToken {
    /// Validates every field of this invite payload.
    pub fn validate(&self) -> Result<()> {
        ensure!(self.v == 1, "unsupported invite token version {}", self.v);
        let _ = validate_invite_url(&self.url)?;
        ensure!(
            valid_hex_fingerprint(&self.relay_fp),
            "invite token has invalid relay fingerprint"
        );
        horon_network_core::valid_id(&self.room).context("invalid room in invite token")?;
        horon_network_core::valid_id(&self.invite_id)
            .context("invalid invite_id in invite token")?;
        ensure!(
            self.invite_id.len() >= 16,
            "invite_id in invite token is too short"
        );
        let _ = self.secret_bytes()?;
        if let Some(ref actor) = self.actor {
            horon_network_core::valid_id(actor).context("invalid actor in invite token")?;
            ensure!(
                actor != "admin",
                "invite token cannot target the administrator account"
            );
        }
        Ok(())
    }

    /// Decodes the 32-byte root invite secret into zeroized memory.
    pub fn secret_bytes(&self) -> Result<Zeroizing<[u8; 32]>> {
        let decoded = Zeroizing::new(
            decode_base64url(&self.secret).context("invalid invite secret encoding")?,
        );
        let arr: [u8; 32] = decoded
            .as_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("invite secret must be 32 bytes"))?;
        Ok(Zeroizing::new(arr))
    }

    /// Derives the 64-character lowercase hex redemption secret sent to the relay.
    pub fn redeem_secret_hex(&self) -> Result<Zeroizing<String>> {
        let root = self.secret_bytes()?;
        let redeem = derive_invite_redeem_secret(&root);
        Ok(Zeroizing::new(hex::encode(*redeem)))
    }

    /// Encodes this invite payload as `hni1_<base64url>`.
    pub fn encode(&self) -> Result<Zeroizing<String>> {
        self.validate()?;
        let json_bytes = Zeroizing::new(serde_json::to_vec(self)?);
        let encoded = Zeroizing::new(format!(
            "{INVITE_TOKEN_PREFIX}{}",
            encode_base64url(&json_bytes)
        ));
        ensure!(
            encoded.len() <= MAX_INVITE_TOKEN_LEN,
            "encoded invite token exceeds {MAX_INVITE_TOKEN_LEN} bytes"
        );
        Ok(encoded)
    }

    /// Decodes and validates a bare `hni1_<base64url>` token.
    pub fn decode(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        ensure!(
            trimmed.len() <= MAX_INVITE_TOKEN_LEN,
            "invite token exceeds {MAX_INVITE_TOKEN_LEN} bytes"
        );
        let body = trimmed
            .strip_prefix(INVITE_TOKEN_PREFIX)
            .context("invite token must start with `hni1_`")?;
        ensure!(
            !body.is_empty()
                && body
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'),
            "invite token contains invalid characters"
        );
        let json_bytes =
            Zeroizing::new(decode_base64url(body).context("invalid base64url invite token")?);
        let token: Self =
            serde_json::from_slice(&json_bytes).context("invalid JSON inside invite token")?;
        token.validate()?;
        Ok(token)
    }

    /// Parses either a bare `hni1_...` token or a join URL whose `#fragment` is `hni1_...`.
    ///
    /// Rejects query-string tokens (e.g. `?token=hni1_...`) so secrets are never encouraged
    /// inside HTTP query strings.
    pub fn parse_input(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.starts_with(INVITE_TOKEN_PREFIX) {
            return Self::decode(trimmed);
        }
        ensure!(
            !trimmed.contains('\\') && !trimmed.chars().any(char::is_control),
            "invite URL contains invalid characters"
        );
        let parsed = reqwest::Url::parse(trimmed)
            .context("expected an `hni1_...` invite token or join URL with `#hni1_...` fragment")?;
        ensure!(
            matches!(parsed.scheme(), "http" | "https"),
            "invite join URL must use https:// or http://"
        );
        ensure!(
            parsed.query().is_none(),
            "invite tokens must be placed in the `#fragment`, never in the query string"
        );
        let fragment = parsed
            .fragment()
            .context("invite join URL is missing `#hni1_...` fragment")?;
        Self::decode(fragment)
    }
}

#[derive(Deserialize)]
struct DiscoveryResponse {
    relay: Public,
}

/// Fetches `GET /v1/endpoint` from `relay_url` and verifies the relay's public key fingerprint
/// against `expected_relay_fp` pinned inside the invite token.
pub async fn fetch_verified_endpoint(relay_url: &str, expected_relay_fp: &str) -> Result<Endpoint> {
    fetch_verified_endpoint_with_env(
        relay_url,
        expected_relay_fp,
        &net::CaEnv::from_process(),
        &net::ProxyEnv::from_process(),
    )
    .await
}

/// Fetches `GET /v1/endpoint` using explicit CA and proxy environments and verifies the pinned
/// relay fingerprint.
pub async fn fetch_verified_endpoint_with_env(
    relay_url: &str,
    expected_relay_fp: &str,
    ca_env: &net::CaEnv,
    proxy_env: &net::ProxyEnv,
) -> Result<Endpoint> {
    ensure!(
        valid_hex_fingerprint(expected_relay_fp),
        "expected a 64-char lowercase SHA-256 relay fingerprint"
    );
    let normalized = validate_invite_url(relay_url)?;
    let discovery_url = discovery_endpoint_url(&normalized)?;
    let parsed_discovery = reqwest::Url::parse(&discovery_url)?;
    let proxy = net::resolve_proxy(&parsed_discovery, proxy_env)?;
    let http = net::http_client_builder_for_proxy(ca_env, proxy)?
        .user_agent(net::USER_AGENT)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(std::time::Duration::from_secs(10))
        .build()?;
    let mut res = http
        .get(&discovery_url)
        .header("Accept", "application/json")
        .send()
        .await
        .with_context(|| format!("failed to fetch relay endpoint info from {discovery_url}"))?;
    let status = res.status();
    ensure!(
        status == reqwest::StatusCode::OK,
        "relay endpoint discovery returned HTTP {}",
        status.as_u16()
    );
    if let Some(len) = res.content_length() {
        ensure!(
            len <= MAX_ENDPOINT_DISCOVERY_BYTES as u64,
            "relay endpoint discovery response exceeds {MAX_ENDPOINT_DISCOVERY_BYTES} bytes"
        );
    }
    let mut body = Vec::new();
    while let Some(chunk) = res.chunk().await? {
        ensure!(
            body.len() + chunk.len() <= MAX_ENDPOINT_DISCOVERY_BYTES,
            "relay endpoint discovery response exceeds {MAX_ENDPOINT_DISCOVERY_BYTES} bytes"
        );
        body.extend_from_slice(&chunk);
    }
    let doc: DiscoveryResponse =
        serde_json::from_slice(&body).context("invalid relay endpoint discovery JSON")?;
    let actual_fp = doc.relay.fingerprint();
    ensure!(
        actual_fp == expected_relay_fp,
        "relay public key fingerprint mismatch: expected {expected_relay_fp}, got {actual_fp}"
    );
    Ok(Endpoint {
        url: normalized,
        relay: doc.relay,
    })
}
