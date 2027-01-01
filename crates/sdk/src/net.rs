//! Unified TLS root trust, HTTP/HTTPS proxy resolution, and WebSocket `CONNECT` tunneling.

use anyhow::{Context, Result, bail, ensure};
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::{CertificateDer, ServerName, pem::PemObject};
#[cfg(unix)]
use std::collections::HashSet;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::{
    ffi::{OsStr, OsString},
    fs::{self, File},
    io::{self, Read},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::{Path, PathBuf},
    pin::Pin,
    sync::Arc,
    task::{Context as TaskContext, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::TlsConnector;
use tokio_tungstenite::{
    Connector, MaybeTlsStream, WebSocketStream, client_async_tls_with_config,
    tungstenite::protocol::WebSocketConfig,
};

/// Maximum size of any single explicit CA PEM file (4 MiB).
pub const MAX_CA_FILE_BYTES: usize = 4 * 1024 * 1024;
/// Standard User-Agent header sent on HTTP and WebSocket relay requests so strict proxies
/// and edge WAFs do not reject headerless upgrade requests with HTTP 400/403.
pub const USER_AGENT: &str = concat!("horon-network/", env!("CARGO_PKG_VERSION"));
/// Maximum total bytes read across all files in `SSL_CERT_DIR` (16 MiB).
pub const MAX_CA_DIR_TOTAL_BYTES: usize = 16 * 1024 * 1024;
/// Maximum number of unique files read from `SSL_CERT_DIR`.
pub const MAX_CA_DIR_FILES: usize = 512;
/// Maximum bytes read for an HTTP `CONNECT` proxy response header block (16 KiB).
const MAX_CONNECT_RESPONSE_BYTES: usize = 16 * 1024;

/// Custom Certificate Authority overrides captured from standard environment variables.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CaEnv {
    /// Path from `SSL_CERT_FILE`.
    pub ssl_cert_file: Option<PathBuf>,
    /// Directory list from `SSL_CERT_DIR` (platform path separator).
    pub ssl_cert_dir: Option<OsString>,
    /// Path from `REQUESTS_CA_BUNDLE`.
    pub requests_ca_bundle: Option<PathBuf>,
    /// Path from `CURL_CA_BUNDLE`.
    pub curl_ca_bundle: Option<PathBuf>,
}

impl CaEnv {
    /// Captures standard CA override variables from the current process environment.
    pub fn from_process() -> Self {
        Self {
            ssl_cert_file: non_empty_os_env("SSL_CERT_FILE").map(PathBuf::from),
            ssl_cert_dir: non_empty_os_env("SSL_CERT_DIR"),
            requests_ca_bundle: non_empty_os_env("REQUESTS_CA_BUNDLE").map(PathBuf::from),
            curl_ca_bundle: non_empty_os_env("CURL_CA_BUNDLE").map(PathBuf::from),
        }
    }
}

use horon_network_crypto::{Zeroize, Zeroizing};
use std::fmt;

/// HTTP, HTTPS, and WebSocket proxy settings captured from standard environment variables.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ProxyEnv {
    /// Proxy URL from `HTTP_PROXY` / `http_proxy`.
    pub http_proxy: Option<String>,
    /// Proxy URL from `HTTPS_PROXY` / `https_proxy`.
    pub https_proxy: Option<String>,
    /// Fallback proxy URL from `ALL_PROXY` / `all_proxy`.
    pub all_proxy: Option<String>,
    /// Comma-separated exclusion rules from `NO_PROXY` / `no_proxy`.
    pub no_proxy: Option<String>,
}

fn is_valid_rfc3986_scheme(scheme: &str) -> bool {
    let mut bytes = scheme.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    first.is_ascii_alphabetic()
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn parse_proxy_url_any_scheme(raw: &str) -> Result<reqwest::Url> {
    let trimmed = raw.trim();
    ensure!(
        !trimmed.is_empty() && !trimmed.chars().any(char::is_control) && !trimmed.contains('\\'),
        "proxy URL must not be empty or contain control characters or backslashes"
    );
    let (has_scheme, after_scheme) = if let Some((scheme_raw, rest)) = trimmed.split_once("://") {
        ensure!(is_valid_rfc3986_scheme(scheme_raw), "invalid proxy URL");
        (true, rest)
    } else {
        ensure!(!trimmed.contains(":/"), "invalid proxy URL");
        (false, trimmed)
    };
    ensure!(
        !after_scheme.is_empty()
            && !after_scheme.starts_with('/')
            && !after_scheme.contains(['?', '#'])
            && after_scheme
                .find('/')
                .is_none_or(|idx| idx + 1 == after_scheme.len()),
        "proxy URL must not contain a path, query, or fragment"
    );
    let parsed = if has_scheme {
        reqwest::Url::parse(trimmed).map_err(|_| anyhow::anyhow!("invalid proxy URL"))?
    } else {
        let with_scheme = Zeroizing::new(format!("http://{trimmed}"));
        reqwest::Url::parse(&with_scheme).map_err(|_| anyhow::anyhow!("invalid proxy URL"))?
    };
    ensure!(
        !parsed.cannot_be_a_base() && parsed.host_str().is_some_and(|h| !h.is_empty()),
        "proxy URL must include a host"
    );
    ensure!(
        matches!(parsed.path(), "" | "/")
            && parsed.query().is_none()
            && parsed.fragment().is_none(),
        "proxy URL must not contain a path, query, or fragment"
    );
    ensure!(parsed.port() != Some(0), "proxy URL must not use port 0");
    Ok(parsed)
}

fn redact_proxy_url(raw: &str) -> String {
    match parse_proxy_url_any_scheme(raw) {
        Ok(parsed) => {
            let Some(host) = parsed.host_str().filter(|h| !h.is_empty()) else {
                return "[invalid-proxy-url]".to_owned();
            };
            if parsed.scheme() == "file" {
                return "[invalid-proxy-url]".to_owned();
            }
            let auth = if !parsed.username().is_empty() || parsed.password().is_some() {
                "REDACTED@"
            } else {
                ""
            };
            match parsed.port() {
                Some(port) => format!("{}://{auth}{host}:{port}", parsed.scheme()),
                None => format!("{}://{auth}{host}", parsed.scheme()),
            }
        }
        Err(_) => "[invalid-proxy-url]".to_owned(),
    }
}

impl fmt::Debug for ProxyEnv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyEnv")
            .field(
                "http_proxy",
                &self.http_proxy.as_deref().map(redact_proxy_url),
            )
            .field(
                "https_proxy",
                &self.https_proxy.as_deref().map(redact_proxy_url),
            )
            .field(
                "all_proxy",
                &self.all_proxy.as_deref().map(redact_proxy_url),
            )
            .field("no_proxy", &self.no_proxy)
            .finish()
    }
}

impl ProxyEnv {
    /// Captures standard proxy variables from the current process environment.
    pub fn from_process() -> Self {
        Self {
            http_proxy: first_non_empty_env(&["HTTP_PROXY", "http_proxy"]),
            https_proxy: first_non_empty_env(&["HTTPS_PROXY", "https_proxy"]),
            all_proxy: first_non_empty_env(&["ALL_PROXY", "all_proxy"]),
            no_proxy: first_non_empty_env(&["NO_PROXY", "no_proxy"]),
        }
    }

    /// Scrubs any embedded proxy credentials from memory in place.
    pub fn zeroize_secrets(&mut self) {
        if let Some(ref mut v) = self.http_proxy {
            v.zeroize();
        }
        if let Some(ref mut v) = self.https_proxy {
            v.zeroize();
        }
        if let Some(ref mut v) = self.all_proxy {
            v.zeroize();
        }
    }
}

impl Drop for ProxyEnv {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

/// Underlying transport stream for a WebSocket connection.
pub enum TunnelStream {
    /// Plain TCP connection (either direct or through an `http://` proxy).
    Plain(TcpStream),
    /// TLS-encrypted connection to an `https://` proxy prior to `CONNECT` tunneling.
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for TunnelStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for TunnelStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

/// WebSocket stream over either a direct TCP socket or a proxied `CONNECT` tunnel.
pub type WsStream = WebSocketStream<MaybeTlsStream<TunnelStream>>;

fn non_empty_os_env(name: &str) -> Option<OsString> {
    let val = std::env::var_os(name)?;
    non_empty_os(Some(val.as_os_str())).map(OsStr::to_os_string)
}

fn non_empty_os(val: Option<&OsStr>) -> Option<&OsStr> {
    let val = val?;
    if val.is_empty() || val.to_str().is_some_and(|s| s.trim().is_empty()) {
        return None;
    }
    Some(val)
}

fn non_empty_path(path: Option<&Path>) -> Option<&Path> {
    let path = path?;
    non_empty_os(Some(path.as_os_str())).map(|_| path)
}

fn trim_non_empty(val: Option<&str>) -> Option<&str> {
    val.map(str::trim).filter(|s| !s.is_empty())
}

fn first_non_empty_env(names: &[&str]) -> Option<String> {
    for &name in names {
        if let Ok(val) = std::env::var(name) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

fn read_bounded_ca_file(path: &Path, label: &str, max_bytes: usize) -> Result<Vec<u8>> {
    let meta = fs::metadata(path)
        .with_context(|| format!("cannot access {label} at {}", path.display()))?;
    ensure!(
        meta.is_file(),
        "{label} must point to a regular file: {}",
        path.display()
    );
    ensure!(
        meta.len() <= max_bytes as u64,
        "{label} exceeds maximum size of {max_bytes} bytes: {}",
        path.display()
    );
    let mut bytes = Vec::with_capacity((meta.len() as usize).min(max_bytes));
    File::open(path)
        .with_context(|| format!("cannot open {label} at {}", path.display()))?
        .take(max_bytes as u64 + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("cannot read {label} at {}", path.display()))?;
    ensure!(
        bytes.len() <= max_bytes,
        "{label} exceeds maximum size of {max_bytes} bytes: {}",
        path.display()
    );
    Ok(bytes)
}

fn load_explicit_ca_file(roots: &mut RootCertStore, path: &Path, label: &str) -> Result<()> {
    let bytes = read_bounded_ca_file(path, label, MAX_CA_FILE_BYTES)?;
    let pem = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&bytes);
    let mut parsed = Vec::new();
    for item in CertificateDer::pem_slice_iter(pem) {
        let cert = item
            .with_context(|| format!("invalid PEM certificate in {label} ({})", path.display()))?;
        parsed.push(cert);
    }
    let (added, _ignored) = roots.add_parsable_certificates(parsed);
    ensure!(
        added > 0,
        "{label} contains no valid PEM certificates: {}",
        path.display()
    );
    Ok(())
}

fn load_explicit_ca_dirs(roots: &mut RootCertStore, raw_dirs: &OsStr) -> Result<()> {
    let dirs: Vec<PathBuf> = std::env::split_paths(raw_dirs)
        .filter(|p| non_empty_path(Some(p.as_path())).is_some())
        .collect();
    if dirs.is_empty() {
        return Ok(());
    }

    #[cfg(unix)]
    let mut seen_inodes: HashSet<(u64, u64)> = HashSet::new();
    let mut files_read: usize = 0;
    let mut total_bytes: usize = 0;

    for dir in dirs {
        let meta = fs::metadata(&dir)
            .with_context(|| format!("cannot access SSL_CERT_DIR directory {}", dir.display()))?;
        ensure!(
            meta.is_dir(),
            "SSL_CERT_DIR entry is not a directory: {}",
            dir.display()
        );
        let mut entries: Vec<PathBuf> = fs::read_dir(&dir)
            .with_context(|| format!("cannot read SSL_CERT_DIR directory {}", dir.display()))?
            .filter_map(|entry| entry.ok().map(|e| e.path()))
            .collect();
        entries.sort();

        for path in entries {
            if files_read >= MAX_CA_DIR_FILES || total_bytes >= MAX_CA_DIR_TOTAL_BYTES {
                break;
            }
            let Ok(file_meta) = fs::metadata(&path) else {
                continue;
            };
            if !file_meta.is_file() {
                continue;
            }
            #[cfg(unix)]
            if !seen_inodes.insert((file_meta.dev(), file_meta.ino())) {
                continue;
            }
            let remaining = MAX_CA_DIR_TOTAL_BYTES.saturating_sub(total_bytes);
            let file_cap = MAX_CA_FILE_BYTES.min(remaining);
            if file_meta.len() > file_cap as u64 {
                continue;
            }
            let Ok(file) = File::open(&path) else {
                continue;
            };
            let mut bytes = Vec::with_capacity((file_meta.len() as usize).min(file_cap));
            if file
                .take(file_cap as u64 + 1)
                .read_to_end(&mut bytes)
                .is_err()
            {
                continue;
            }
            if bytes.len() > file_cap {
                continue;
            }
            files_read += 1;
            total_bytes += bytes.len();

            let pem = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&bytes);
            let mut parsed = Vec::new();
            for item in CertificateDer::pem_slice_iter(pem) {
                match item {
                    Ok(cert) => parsed.push(cert),
                    Err(_) => break,
                }
            }
            if !parsed.is_empty() {
                let _ = roots.add_parsable_certificates(parsed);
            }
        }
    }

    Ok(())
}

/// Builds a `rustls::ClientConfig` trusting `webpki-roots`, the platform OS trust store,
/// and any explicit CA files or directories in `ca_env`.
///
/// Certificate and hostname verification are always enforced.
pub fn build_tls_config(ca_env: &CaEnv) -> Result<ClientConfig> {
    let mut roots = RootCertStore::empty();

    // 1. Built-in Mozilla/WebPKI root certificates.
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    // 2. Platform OS trust store when SSL_CERT_FILE/SSL_CERT_DIR are not overriding it.
    //    `rustls-native-certs 0.8.x` reads process SSL_CERT_FILE/SSL_CERT_DIR directly
    //    without size limits and fails on empty values, so only invoke it when neither
    //    `ca_env` nor the process environment sets those overrides.
    let explicit_ssl_file = non_empty_path(ca_env.ssl_cert_file.as_deref());
    let explicit_ssl_dir = non_empty_os(ca_env.ssl_cert_dir.as_deref());
    if ca_env.ssl_cert_file.is_none()
        && ca_env.ssl_cert_dir.is_none()
        && std::env::var_os("SSL_CERT_FILE").is_none()
        && std::env::var_os("SSL_CERT_DIR").is_none()
    {
        let native = rustls_native_certs::load_native_certs();
        for cert in native.certs {
            let _ = roots.add(cert);
        }
    }

    // 3. Explicit CA bundle files.
    for (path, label) in [
        (explicit_ssl_file, "SSL_CERT_FILE"),
        (
            non_empty_path(ca_env.requests_ca_bundle.as_deref()),
            "REQUESTS_CA_BUNDLE",
        ),
        (
            non_empty_path(ca_env.curl_ca_bundle.as_deref()),
            "CURL_CA_BUNDLE",
        ),
    ] {
        if let Some(file_path) = path {
            load_explicit_ca_file(&mut roots, file_path, label)?;
        }
    }

    // 4. Explicit CA directories.
    if let Some(dir_list) = explicit_ssl_dir {
        load_explicit_ca_dirs(&mut roots, dir_list)?;
    }

    // Horon Network uses `ring` for TLS transport and applies post-quantum X-Wing + ML-DSA-65
    // encryption at the relay packet layer.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("cannot configure TLS protocol versions")?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(cfg)
}

fn strip_ipv6_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

fn format_authority(host: &str, port: u16) -> String {
    let bare = strip_ipv6_brackets(host);
    if bare.contains(':') {
        format!("[{bare}]:{port}")
    } else {
        format!("{bare}:{port}")
    }
}

fn target_ip(target: &reqwest::Url) -> Option<IpAddr> {
    let host = target.host_str()?;
    if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        inner.parse::<Ipv6Addr>().ok().map(IpAddr::V6)
    } else {
        host.parse::<Ipv4Addr>().ok().map(IpAddr::V4)
    }
}

fn match_cidr(ip_str: &str, prefix_str: &str, target: Option<IpAddr>) -> bool {
    let Ok(prefix) = prefix_str.parse::<u8>() else {
        return false;
    };
    let (Ok(net_ip), Some(dst_ip)) = (ip_str.parse::<IpAddr>(), target) else {
        return false;
    };
    match (net_ip, dst_ip) {
        (IpAddr::V4(net), IpAddr::V4(dst)) if prefix <= 32 => {
            if prefix == 0 {
                true
            } else {
                let mask = !0u32 << (32 - prefix);
                (u32::from(net) & mask) == (u32::from(dst) & mask)
            }
        }
        (IpAddr::V6(net), IpAddr::V6(dst)) if prefix <= 128 => {
            if prefix == 0 {
                true
            } else {
                let mask = !0u128 << (128 - prefix);
                (u128::from(net) & mask) == (u128::from(dst) & mask)
            }
        }
        _ => false,
    }
}

fn matches_no_proxy_entry(target: &reqwest::Url, entry: &str) -> bool {
    let entry = entry.trim();
    if entry.is_empty() {
        return false;
    }
    if entry == "*" {
        return true;
    }

    let dst_port = target.port_or_known_default();
    let dst_ip = target_ip(target);

    // Bracketed IPv6 literal with optional :port or /prefix.
    if let Some(rest) = entry.strip_prefix('[') {
        let Some(close) = rest.find(']') else {
            return false;
        };
        let inner = &rest[..close];
        let suffix = &rest[close + 1..];
        if let Some(prefix_str) = suffix.strip_prefix('/') {
            return match_cidr(inner, prefix_str, dst_ip);
        }
        let entry_port = if suffix.is_empty() {
            None
        } else if let Some(p_str) = suffix.strip_prefix(':') {
            match p_str.parse::<u16>() {
                Ok(p) => Some(p),
                Err(_) => return false,
            }
        } else {
            return false;
        };
        if entry_port.is_some() && entry_port != dst_port {
            return false;
        }
        return inner
            .parse::<Ipv6Addr>()
            .is_ok_and(|ip| dst_ip == Some(IpAddr::V6(ip)));
    }

    // IPv4 or unbracketed IPv6 CIDR.
    if let Some((ip_str, prefix_str)) = entry.split_once('/') {
        return match_cidr(ip_str, prefix_str, dst_ip);
    }

    // Bare unbracketed IPv6 literal.
    if entry.matches(':').count() > 1 {
        return entry
            .parse::<Ipv6Addr>()
            .is_ok_and(|ip| dst_ip == Some(IpAddr::V6(ip)));
    }

    // Hostname or IPv4 address with optional :port.
    let (host_part, entry_port) = match entry.rsplit_once(':') {
        Some((h, p_str)) => match p_str.parse::<u16>() {
            Ok(p) => (h, Some(p)),
            Err(_) => return false,
        },
        None => (entry, None),
    };
    if entry_port.is_some() && entry_port != dst_port {
        return false;
    }
    if let Ok(entry_ip) = host_part.parse::<IpAddr>() {
        return dst_ip == Some(entry_ip);
    }

    // Domain suffix match (`example.com` and `.example.com` match apex + subdomains;
    // `*.example.com` matches subdomains only, matching macOS/Windows/Kubernetes conventions).
    if dst_ip.is_some() {
        return false;
    }
    let Some(dst_host) = target.host_str() else {
        return false;
    };
    let (wildcard_sub, raw_pat) = if let Some(rest) = host_part.strip_prefix("*.") {
        (true, rest)
    } else {
        (false, host_part.strip_prefix('.').unwrap_or(host_part))
    };
    let pat = raw_pat.trim_end_matches('.').to_ascii_lowercase();
    if pat.is_empty() || pat.starts_with('.') || pat.contains('*') {
        return false;
    }
    let dom = dst_host.trim_end_matches('.').to_ascii_lowercase();
    let is_subdomain = dom.len() > pat.len()
        && dom.ends_with(&pat)
        && dom.as_bytes()[dom.len() - pat.len() - 1] == b'.';
    if wildcard_sub {
        is_subdomain
    } else {
        dom == pat || is_subdomain
    }
}

/// Returns `true` if `target` matches any curl-compatible rule in `no_proxy`.
pub fn matches_no_proxy(target: &reqwest::Url, no_proxy: &str) -> bool {
    no_proxy
        .split(',')
        .any(|entry| matches_no_proxy_entry(target, entry))
}

fn parse_proxy_url(raw: &str) -> Result<reqwest::Url> {
    let parsed = parse_proxy_url_any_scheme(raw)?;
    ensure!(
        matches!(parsed.scheme(), "http" | "https"),
        "unsupported proxy scheme `{}` (only http:// and https:// proxies are supported)",
        parsed.scheme()
    );
    Ok(parsed)
}

/// Resolves the proxy URL for `target` from `proxy_env`, mapping `ws` to `http` and `wss` to `https`.
///
/// Fails closed if the matched proxy uses an unsupported scheme (such as `socks5://`).
pub fn resolve_proxy(target: &reqwest::Url, proxy_env: &ProxyEnv) -> Result<Option<reqwest::Url>> {
    if let Some(no_proxy) = trim_non_empty(proxy_env.no_proxy.as_deref())
        && matches_no_proxy(target, no_proxy)
    {
        return Ok(None);
    }

    let raw = match target.scheme() {
        "http" | "ws" => trim_non_empty(proxy_env.http_proxy.as_deref())
            .or_else(|| trim_non_empty(proxy_env.all_proxy.as_deref())),
        "https" | "wss" => trim_non_empty(proxy_env.https_proxy.as_deref())
            .or_else(|| trim_non_empty(proxy_env.all_proxy.as_deref())),
        _ => None,
    };

    raw.map(parse_proxy_url).transpose()
}

/// Builds a `reqwest::ClientBuilder` configured with standard CA overrides, OS native roots,
/// gzip/deflate decompression, and standard proxy/`NO_PROXY` rules from the current process.
pub fn http_client_builder() -> Result<reqwest::ClientBuilder> {
    http_client_builder_with(&CaEnv::from_process(), &ProxyEnv::from_process())
}

/// Builds a `reqwest::ClientBuilder` configured with explicit `ca_env` and `proxy_env`.
///
/// Always overrides reqwest's implicit environment proxy lookup so `proxy_env` is authoritative
/// and unsupported proxy schemes fail closed rather than falling back to a direct connection.
pub fn http_client_builder_with(
    ca_env: &CaEnv,
    proxy_env: &ProxyEnv,
) -> Result<reqwest::ClientBuilder> {
    http_client_builder_internal(ca_env, proxy_env, false)
}

/// Builds a `reqwest::ClientBuilder` for external bot adapters that bypasses HTTP proxies for
/// plaintext loopback (`http://127.0.0.1` / `http://[::1]` / `http://localhost`) endpoints so
/// Bearer tokens and decrypted E2EE messages are never forwarded in plaintext to a remote proxy,
/// while still honoring proxy rules for `https://` endpoints (including custom-CA TLS tests).
pub fn http_client_builder_for_adapters(
    ca_env: &CaEnv,
    proxy_env: &ProxyEnv,
) -> Result<reqwest::ClientBuilder> {
    http_client_builder_internal(ca_env, proxy_env, true)
}

fn is_plaintext_loopback_http(url: &reqwest::Url) -> bool {
    if url.scheme() != "http" {
        return false;
    }
    let Some(host) = url.host_str() else {
        return false;
    };
    let bare = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    bare.eq_ignore_ascii_case("localhost")
        || bare.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn http_client_builder_internal(
    ca_env: &CaEnv,
    proxy_env: &ProxyEnv,
    bypass_plaintext_loopback: bool,
) -> Result<reqwest::ClientBuilder> {
    let tls = build_tls_config(ca_env)?;
    let wildcard_no_proxy = trim_non_empty(proxy_env.no_proxy.as_deref())
        .is_some_and(|list| list.split(',').any(|entry| entry.trim() == "*"));

    let mut has_any_proxy = false;
    if !wildcard_no_proxy {
        // Validate only reachable effective proxies (matching `resolve_proxy` precedence) so a
        // shadowed `ALL_PROXY=socks5://` does not break environments that set HTTP_PROXY+HTTPS_PROXY.
        let http_eff = trim_non_empty(proxy_env.http_proxy.as_deref())
            .or_else(|| trim_non_empty(proxy_env.all_proxy.as_deref()));
        let https_eff = trim_non_empty(proxy_env.https_proxy.as_deref())
            .or_else(|| trim_non_empty(proxy_env.all_proxy.as_deref()));
        for raw in [http_eff, https_eff].into_iter().flatten() {
            let _ = parse_proxy_url(raw)?;
            has_any_proxy = true;
        }
    }

    let mut builder = reqwest::Client::builder()
        .use_preconfigured_tls(tls)
        .no_proxy();
    if has_any_proxy {
        let env = proxy_env.clone();
        builder = builder.proxy(reqwest::Proxy::custom(move |url| {
            if bypass_plaintext_loopback && is_plaintext_loopback_http(url) {
                return None;
            }
            resolve_proxy(url, &env).ok().flatten()
        }));
    }
    Ok(builder)
}

/// Builds a `reqwest::ClientBuilder` for a single pinned endpoint whose proxy was already resolved.
pub(crate) fn http_client_builder_for_proxy(
    ca_env: &CaEnv,
    proxy: Option<reqwest::Url>,
) -> Result<reqwest::ClientBuilder> {
    let tls = build_tls_config(ca_env)?;
    let mut builder = reqwest::Client::builder()
        .use_preconfigured_tls(tls)
        .no_proxy();
    if let Some(proxy_url) = proxy {
        builder = builder.proxy(
            reqwest::Proxy::all(proxy_url)
                .map_err(|_| anyhow::anyhow!("cannot configure HTTP proxy"))?,
        );
    }
    Ok(builder)
}

/// Builds a direct `reqwest::ClientBuilder` with proxies disabled, intended ONLY for `unix:`
/// sockets and local loopback daemon control IPC.
pub fn local_http_client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .no_proxy()
        .tls_built_in_native_certs(false)
}

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode(input: &str) -> Vec<u8> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

fn proxy_basic_auth_header(proxy_url: &reqwest::Url) -> Option<Zeroizing<String>> {
    if proxy_url.username().is_empty() && proxy_url.password().is_none() {
        return None;
    }
    let mut creds = Zeroizing::new(percent_decode(proxy_url.username()));
    creds.push(b':');
    if let Some(pwd) = proxy_url.password() {
        let decoded_pwd = Zeroizing::new(percent_decode(pwd));
        creds.extend_from_slice(&decoded_pwd);
    }
    let encoded = Zeroizing::new(encode_base64(&creds));
    let mut header = Zeroizing::new(String::with_capacity(6 + encoded.len()));
    header.push_str("Basic ");
    header.push_str(&encoded);
    Some(header)
}

fn validate_target_host(host: &str) -> Result<()> {
    ensure!(
        !host.is_empty()
            && !host.chars().any(char::is_control)
            && !host.chars().any(char::is_whitespace)
            && !host.contains(['/', '\\', '@', '?', '#']),
        "invalid WebSocket target host"
    );
    Ok(())
}

async fn read_connect_response<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    while buf.len() < MAX_CONNECT_RESPONSE_BYTES {
        let n = stream
            .read(&mut byte)
            .await
            .context("proxy closed connection during CONNECT handshake")?;
        if n == 0 {
            bail!("proxy closed connection before completing CONNECT response");
        }
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            return Ok(buf);
        }
    }
    bail!("proxy CONNECT response exceeded {MAX_CONNECT_RESPONSE_BYTES} bytes");
}

fn verify_connect_status(response: &[u8]) -> Result<()> {
    let line_end = response
        .windows(2)
        .position(|w| w == b"\r\n")
        .context("malformed proxy CONNECT response")?;
    let status_line = std::str::from_utf8(&response[..line_end])
        .map_err(|_| anyhow::anyhow!("malformed proxy CONNECT status line"))?;
    let rest = status_line
        .strip_prefix("HTTP/1.1 ")
        .or_else(|| status_line.strip_prefix("HTTP/1.0 "))
        .ok_or_else(|| anyhow::anyhow!("unexpected proxy CONNECT response protocol"))?;
    let code_str = rest
        .split_ascii_whitespace()
        .next()
        .ok_or_else(|| anyhow::anyhow!("missing proxy CONNECT status code"))?;
    ensure!(
        code_str.len() == 3 && code_str.bytes().all(|b| b.is_ascii_digit()),
        "invalid proxy CONNECT status code"
    );
    let code: u16 = code_str
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid proxy CONNECT status code"))?;
    if code != 200 {
        bail!("proxy rejected CONNECT tunnel with HTTP status {code}");
    }
    Ok(())
}

async fn establish_connect_tunnel(
    proxy_url: &reqwest::Url,
    target_authority: &str,
    tls_config: Option<Arc<ClientConfig>>,
) -> Result<TunnelStream> {
    let proxy_host = proxy_url.host_str().context("proxy URL missing host")?;
    let proxy_port = proxy_url
        .port_or_known_default()
        .context("proxy URL missing port")?;
    let proxy_addr_label = format_authority(proxy_host, proxy_port);

    let tcp = TcpStream::connect((strip_ipv6_brackets(proxy_host), proxy_port))
        .await
        .with_context(|| format!("failed to connect to proxy {proxy_addr_label}"))?;
    let _ = tcp.set_nodelay(true);

    let mut stream = if proxy_url.scheme() == "https" {
        let tls = tls_config.context("TLS configuration required for https:// proxy")?;
        let server_name = ServerName::try_from(strip_ipv6_brackets(proxy_host).to_owned())
            .map_err(|_| anyhow::anyhow!("invalid TLS server name for proxy"))?;
        let tls_stream = TlsConnector::from(tls)
            .connect(server_name, tcp)
            .await
            .with_context(|| format!("TLS handshake to proxy {proxy_addr_label} failed"))?;
        TunnelStream::Tls(Box::new(tls_stream))
    } else {
        TunnelStream::Plain(tcp)
    };

    let auth = proxy_basic_auth_header(proxy_url);
    let auth_extra = auth.as_ref().map_or(0, |a| 23 + a.len());
    let mut req_bytes = Zeroizing::new(Vec::with_capacity(
        32 + target_authority.len() * 2 + auth_extra,
    ));
    req_bytes.extend_from_slice(b"CONNECT ");
    req_bytes.extend_from_slice(target_authority.as_bytes());
    req_bytes.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    req_bytes.extend_from_slice(target_authority.as_bytes());
    req_bytes.extend_from_slice(b"\r\n");
    if let Some(ref auth) = auth {
        req_bytes.extend_from_slice(b"Proxy-Authorization: ");
        req_bytes.extend_from_slice(auth.as_bytes());
        req_bytes.extend_from_slice(b"\r\n");
    }
    req_bytes.extend_from_slice(b"\r\n");
    let write_res = async {
        stream.write_all(&req_bytes).await?;
        stream.flush().await?;
        Ok::<(), io::Error>(())
    }
    .await;
    drop(req_bytes);
    write_res.context("failed to write proxy CONNECT request")?;

    let response = read_connect_response(&mut stream).await?;
    verify_connect_status(&response)?;
    Ok(stream)
}

/// Connects a `ws://` or `wss://` WebSocket using the unified CA trust store and proxy rules.
pub async fn connect_websocket(
    ws_url: &str,
    config: WebSocketConfig,
    ca_env: &CaEnv,
    proxy_env: &ProxyEnv,
    connect_timeout: Duration,
) -> Result<WsStream> {
    ensure!(
        !ws_url.chars().any(char::is_control),
        "WebSocket URL must not contain control characters"
    );
    let parsed = reqwest::Url::parse(ws_url).context("invalid WebSocket URL")?;
    ensure!(
        matches!(parsed.scheme(), "ws" | "wss"),
        "WebSocket URL must use ws:// or wss://"
    );
    let proxy = resolve_proxy(&parsed, proxy_env)?;
    let tls_config = Arc::new(build_tls_config(ca_env)?);
    connect_websocket_with_parts(
        ws_url,
        config,
        Some(tls_config),
        proxy.as_ref(),
        connect_timeout,
    )
    .await
}

pub(crate) async fn connect_websocket_with_parts(
    ws_url: &str,
    config: WebSocketConfig,
    tls_config: Option<Arc<ClientConfig>>,
    proxy: Option<&reqwest::Url>,
    connect_timeout: Duration,
) -> Result<WsStream> {
    ensure!(
        !ws_url.chars().any(char::is_control),
        "WebSocket URL must not contain control characters"
    );
    let parsed = reqwest::Url::parse(ws_url).context("invalid WebSocket URL")?;
    ensure!(
        matches!(parsed.scheme(), "ws" | "wss"),
        "WebSocket URL must use ws:// or wss://"
    );
    let target_host = parsed.host_str().context("WebSocket URL missing host")?;
    validate_target_host(target_host)?;
    let target_port = parsed
        .port_or_known_default()
        .context("WebSocket URL missing port")?;
    ensure!(target_port != 0, "WebSocket target port must be non-zero");

    let stream = if let Some(proxy_url) = proxy {
        let authority = format_authority(target_host, target_port);
        timeout(
            connect_timeout,
            establish_connect_tunnel(proxy_url, &authority, tls_config.clone()),
        )
        .await
        .context("timed out establishing proxy CONNECT tunnel")??
    } else {
        let tcp = timeout(
            connect_timeout,
            TcpStream::connect((strip_ipv6_brackets(target_host), target_port)),
        )
        .await
        .context("timed out connecting to WebSocket relay")?
        .context("failed to connect to WebSocket relay")?;
        let _ = tcp.set_nodelay(true);
        TunnelStream::Plain(tcp)
    };

    let connector = match (parsed.scheme(), tls_config) {
        ("wss", Some(tls)) => Connector::Rustls(tls),
        ("wss", None) => bail!("TLS configuration required for wss://"),
        _ => Connector::Plain,
    };

    use tokio_tungstenite::tungstenite::{
        client::IntoClientRequest,
        http::{HeaderValue, header},
    };
    let mut ws_req = parsed
        .as_str()
        .into_client_request()
        .context("invalid WebSocket handshake request")?;
    let default_port = match parsed.scheme() {
        "wss" => Some(443),
        "ws" => Some(80),
        _ => None,
    };
    let clean_host = match parsed.port() {
        Some(port) if Some(port) != default_port => format_authority(target_host, port),
        _ => target_host.to_owned(),
    };
    if let Ok(host_val) = HeaderValue::from_str(&clean_host) {
        ws_req.headers_mut().insert(header::HOST, host_val);
    }
    ws_req
        .headers_mut()
        .insert(header::USER_AGENT, HeaderValue::from_static(USER_AGENT));

    let (ws, _) = timeout(
        connect_timeout,
        client_async_tls_with_config(ws_req, stream, Some(config), Some(connector)),
    )
    .await
    .context("timed out completing WebSocket handshake")??;
    Ok(ws)
}
