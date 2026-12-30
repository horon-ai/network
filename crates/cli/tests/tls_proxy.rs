#![forbid(unsafe_code)]

use flate2::{Compression, write::GzEncoder};
use horon_network_sdk::{
    Action, Client, Endpoint, Identity, Public, Store,
    net::{self, MAX_CA_FILE_BYTES},
    serve,
};
use horon_network_setup::{
    ArtifactEntry, ProtocolRange, ReleaseManifest, SignedReleaseManifest, current_target,
};
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    net::{Ipv4Addr, SocketAddr, TcpListener as StdTcpListener},
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
};
use tokio_rustls::TlsAcceptor;

const BIN: &str = env!("CARGO_BIN_EXE_horon-network");

// ============================================================================
// Pure-Rust ephemeral Ed25519 X.509 v3 certificate builder (no static keys).
// ============================================================================

fn der_tag(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + 4 + content.len());
    out.push(tag);
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    } else {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
    out.extend_from_slice(content);
    out
}

fn der_seq(parts: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tag(0x30, &body)
}

fn der_set(parts: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tag(0x31, &body)
}

fn der_oid(oid_bytes: &[u8]) -> Vec<u8> {
    der_tag(0x06, oid_bytes)
}

fn der_int_u64(val: u64) -> Vec<u8> {
    let raw = val.to_be_bytes();
    let first = raw.iter().position(|&b| b != 0).unwrap_or(raw.len() - 1);
    let mut body = Vec::new();
    if raw[first] & 0x80 != 0 {
        body.push(0x00);
    }
    body.extend_from_slice(&raw[first..]);
    der_tag(0x02, &body)
}

fn der_bit_string(unused_bits: u8, bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + bytes.len());
    body.push(unused_bits);
    body.extend_from_slice(bytes);
    der_tag(0x03, &body)
}

fn der_octet_string(bytes: &[u8]) -> Vec<u8> {
    der_tag(0x04, bytes)
}

fn der_bool(val: bool) -> Vec<u8> {
    der_tag(0x01, &[if val { 0xff } else { 0x00 }])
}

fn der_ed25519_alg_id() -> Vec<u8> {
    let oid = der_oid(&[0x2b, 0x65, 0x70]);
    der_seq(&[&oid])
}

fn der_cn_name(cn: &str) -> Vec<u8> {
    let oid = der_oid(&[0x55, 0x04, 0x03]);
    let val = der_tag(0x0c, cn.as_bytes());
    let atv = der_seq(&[&oid, &val]);
    let rdn = der_set(&[&atv]);
    der_seq(&[&rdn])
}

fn der_validity() -> Vec<u8> {
    let not_before = der_tag(0x17, b"240101000000Z");
    let not_after = der_tag(0x17, b"350101000000Z");
    der_seq(&[&not_before, &not_after])
}

fn der_spki_ed25519(pubkey: &[u8]) -> Vec<u8> {
    let alg = der_ed25519_alg_id();
    let bits = der_bit_string(0, pubkey);
    der_seq(&[&alg, &bits])
}

fn der_extension(oid_bytes: &[u8], critical: bool, value_der: &[u8]) -> Vec<u8> {
    let oid = der_oid(oid_bytes);
    let oct = der_octet_string(value_der);
    if critical {
        let crit = der_bool(true);
        der_seq(&[&oid, &crit, &oct])
    } else {
        der_seq(&[&oid, &oct])
    }
}

fn build_x509_cert(
    serial: u64,
    issuer_cn: &str,
    subject_cn: &str,
    subject_pubkey: &[u8],
    issuer_key: &Ed25519KeyPair,
    extensions: &[Vec<u8>],
) -> Vec<u8> {
    let v3_int = der_int_u64(2);
    let version = der_tag(0xa0, &v3_int);
    let serial_der = der_int_u64(serial);
    let alg = der_ed25519_alg_id();
    let issuer = der_cn_name(issuer_cn);
    let validity = der_validity();
    let subject = der_cn_name(subject_cn);
    let spki = der_spki_ed25519(subject_pubkey);
    let ext_refs: Vec<&[u8]> = extensions.iter().map(Vec::as_slice).collect();
    let ext_seq = der_seq(&ext_refs);
    let ext_tagged = der_tag(0xa3, &ext_seq);

    let tbs = der_seq(&[
        &version,
        &serial_der,
        &alg,
        &issuer,
        &validity,
        &subject,
        &spki,
        &ext_tagged,
    ]);
    let sig = issuer_key.sign(&tbs);
    let sig_bits = der_bit_string(0, sig.as_ref());
    der_seq(&[&tbs, &alg, &sig_bits])
}

fn pem_encode_cert(der: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::with_capacity(der.len().div_ceil(3) * 4);
    for chunk in der.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        b64.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        b64.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        b64.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        b64.push(if chunk.len() > 2 {
            TABLE[(n & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(line).unwrap());
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    pem
}

struct EphemeralPki {
    ca_pem: String,
    leaf_der: Vec<u8>,
    leaf_pkcs8: Vec<u8>,
    wrong_host_der: Vec<u8>,
    wrong_host_pkcs8: Vec<u8>,
}

impl EphemeralPki {
    fn generate() -> Self {
        let rng = SystemRandom::new();
        let ca_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let ca_key = Ed25519KeyPair::from_pkcs8(ca_pkcs8.as_ref()).unwrap();

        let ca_bc = der_seq(&[&der_bool(true)]);
        let ca_ku = der_bit_string(1, &[0x06]); // keyCertSign | cRLSign
        let ca_exts = vec![
            der_extension(&[0x55, 0x1d, 0x13], true, &ca_bc),
            der_extension(&[0x55, 0x1d, 0x0f], true, &ca_ku),
        ];
        let ca_der = build_x509_cert(
            1,
            "Horon CLI Ephemeral Test CA",
            "Horon CLI Ephemeral Test CA",
            ca_key.public_key().as_ref(),
            &ca_key,
            &ca_exts,
        );

        let (leaf_der, leaf_pkcs8) = Self::issue_leaf(
            &rng,
            &ca_key,
            2,
            "localhost",
            &["localhost"],
            &[Ipv4Addr::LOCALHOST],
        );
        let (wrong_host_der, wrong_host_pkcs8) =
            Self::issue_leaf(&rng, &ca_key, 3, "wrong.invalid", &["wrong.invalid"], &[]);

        Self {
            ca_pem: pem_encode_cert(&ca_der),
            leaf_der,
            leaf_pkcs8,
            wrong_host_der,
            wrong_host_pkcs8,
        }
    }

    fn issue_leaf(
        rng: &SystemRandom,
        ca_key: &Ed25519KeyPair,
        serial: u64,
        cn: &str,
        dns_names: &[&str],
        ips: &[Ipv4Addr],
    ) -> (Vec<u8>, Vec<u8>) {
        let leaf_pkcs8 = Ed25519KeyPair::generate_pkcs8(rng).unwrap();
        let leaf_key = Ed25519KeyPair::from_pkcs8(leaf_pkcs8.as_ref()).unwrap();

        let leaf_bc = der_seq(&[]);
        let leaf_ku = der_bit_string(7, &[0x80]); // digitalSignature
        let server_auth_oid = der_oid(&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]);
        let eku = der_seq(&[&server_auth_oid]);

        let mut san_items = Vec::new();
        for dns in dns_names {
            san_items.push(der_tag(0x82, dns.as_bytes()));
        }
        for ip in ips {
            san_items.push(der_tag(0x87, &ip.octets()));
        }
        let san_refs: Vec<&[u8]> = san_items.iter().map(Vec::as_slice).collect();
        let san = der_seq(&san_refs);

        let exts = vec![
            der_extension(&[0x55, 0x1d, 0x13], true, &leaf_bc),
            der_extension(&[0x55, 0x1d, 0x0f], true, &leaf_ku),
            der_extension(&[0x55, 0x1d, 0x25], false, &eku),
            der_extension(&[0x55, 0x1d, 0x11], false, &san),
        ];
        let der = build_x509_cert(
            serial,
            "Horon CLI Ephemeral Test CA",
            cn,
            leaf_key.public_key().as_ref(),
            ca_key,
            &exts,
        );
        (der, leaf_pkcs8.as_ref().to_vec())
    }

    fn server_acceptor(cert_der: &[u8], pkcs8: &[u8]) -> TlsAcceptor {
        let cert = CertificateDer::from(cert_der.to_vec());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8.to_vec()));
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        TlsAcceptor::from(Arc::new(cfg))
    }
}

// ============================================================================
// Process-isolated CLI command helpers & test harnesses (clean on drop).
// ============================================================================

fn cli_cmd(home: &Path) -> Command {
    let mut cmd = Command::new(BIN);
    cmd.arg("--home").arg(home).arg("--json");
    for key in [
        "HORON_NETWORK_HOME",
        "HORON_NETWORK_ACTOR",
        "HORON_NETWORK_URL",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
        "NO_PROXY",
        "no_proxy",
    ] {
        cmd.env_remove(key);
    }
    cmd
}

async fn run_cmd(mut cmd: Command) -> Output {
    tokio::task::spawn_blocking(move || cmd.output())
        .await
        .expect("CLI subprocess task panicked")
        .expect("failed to execute horon-network binary")
}

async fn run_ok(cmd: Command) -> Value {
    let out = run_cmd(cmd).await;
    assert!(
        out.status.success(),
        "expected CLI success, got {:?}\nstdout: {}\nstderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("CLI stdout must be valid JSON")
}

async fn run_err(cmd: Command) -> Value {
    let out = run_cmd(cmd).await;
    assert!(
        !out.status.success(),
        "expected CLI failure, but succeeded with stdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let err: Value =
        serde_json::from_slice(&out.stderr).expect("CLI stderr must be valid JSON error object");
    assert!(
        err["error"].is_string(),
        "expected error string in stderr JSON, got {err}"
    );
    err
}

struct LocalRelay {
    _dir: tempfile::TempDir,
    plain_addr: SocketAddr,
    relay_pub: Public,
    admin_id: Option<Identity>,
    relay_task: Option<JoinHandle<anyhow::Result<()>>>,
}

impl LocalRelay {
    async fn start(socket: Option<PathBuf>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let relay_id = Identity::generate();
        let relay_pub = relay_id.public();
        let admin_id = Identity::generate();
        let store = Store::init(
            &dir.path().join("relay.db"),
            [73; 32],
            &admin_id.public().fingerprint(),
        )
        .unwrap();
        let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
        let plain_addr = listener.local_addr().unwrap();
        drop(listener);

        let relay_task =
            tokio::spawn(
                async move { serve(store, relay_id, plain_addr, socket.as_deref()).await },
            );
        let probe = net::local_http_client_builder().build().unwrap();
        let mut ready = false;
        for _ in 0..100 {
            if let Ok(resp) = probe
                .get(format!("http://{plain_addr}/health"))
                .send()
                .await
                && resp.status().is_success()
            {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(ready, "ephemeral local relay did not become ready");

        Self {
            _dir: dir,
            plain_addr,
            relay_pub,
            admin_id: Some(admin_id),
            relay_task: Some(relay_task),
        }
    }

    fn write_client_home(&self, url: &str) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        }
        let admin_path = dir.path().join("actor-admin.key");
        fs::write(
            &admin_path,
            serde_json::to_vec(self.admin_id.as_ref().unwrap()).unwrap(),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&admin_path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let ep = Endpoint {
            url: url.to_owned(),
            relay: self.relay_pub.clone(),
        };
        fs::write(
            dir.path().join("endpoint.json"),
            serde_json::to_vec(&ep).unwrap(),
        )
        .unwrap();
        dir
    }

    async fn shutdown(mut self) {
        if let Some(admin_id) = self.admin_id.take() {
            let ctrl = Client::new_direct(
                Endpoint {
                    url: format!("http://{}", self.plain_addr),
                    relay: self.relay_pub.clone(),
                },
                "admin".into(),
                admin_id,
            )
            .unwrap();
            let _ = ctrl.call(Action::Shutdown).await;
        }
        if let Some(task) = self.relay_task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for LocalRelay {
    fn drop(&mut self) {
        if let Some(task) = self.relay_task.take() {
            task.abort();
        }
    }
}

struct TlsFrontend {
    addr: SocketAddr,
    task: JoinHandle<()>,
}

impl TlsFrontend {
    async fn start(backend: SocketAddr, acceptor: TlsAcceptor) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(mut tls_stream) = acceptor.accept(tcp).await
                        && let Ok(mut upstream) = TcpStream::connect(backend).await
                    {
                        let _ = tokio::io::copy_bidirectional(&mut tls_stream, &mut upstream).await;
                    }
                });
            }
        });
        Self { addr, task }
    }
}

impl Drop for TlsFrontend {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct LocalProxy {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl LocalProxy {
    async fn start(required_auth_header: Option<String>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);
        let task = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let hits = Arc::clone(&hits_bg);
                let required_auth = required_auth_header.clone();
                tokio::spawn(async move {
                    let _ = handle_proxy_conn(tcp, required_auth, hits).await;
                });
            }
        });
        Self { addr, hits, task }
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

impl Drop for LocalProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn handle_proxy_conn<S: AsyncRead + AsyncWrite + Unpin>(
    mut client: S,
    required_auth_header: Option<String>,
    hits: Arc<AtomicUsize>,
) -> std::io::Result<()> {
    let mut head = Vec::with_capacity(512);
    let mut b = [0u8; 1];
    while head.len() < 16 * 1024 {
        let n = client.read(&mut b).await?;
        if n == 0 {
            return Ok(());
        }
        head.push(b[0]);
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    hits.fetch_add(1, Ordering::SeqCst);

    let req_text = String::from_utf8_lossy(&head);
    let mut lines = req_text.split("\r\n");
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_ascii_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");

    if let Some(expected) = required_auth_header {
        let expected_lower = expected.to_ascii_lowercase();
        let authed = lines.any(|line| {
            line.split_once(':').is_some_and(|(k, v)| {
                k.eq_ignore_ascii_case("proxy-authorization")
                    && v.trim().to_ascii_lowercase() == expected_lower
            })
        });
        if !authed {
            client
                .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                .await?;
            client.flush().await?;
            return Ok(());
        }
    }

    if method == "CONNECT" {
        let mut upstream = TcpStream::connect(target).await?;
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        client.flush().await?;
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    } else {
        client
            .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
            .await?;
        client.flush().await?;
    }
    Ok(())
}

struct StaticHttpServer {
    addr: SocketAddr,
    task: JoinHandle<()>,
}

impl StaticHttpServer {
    async fn start(extra_headers: &'static str, body: Vec<u8>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let body = Arc::new(body);
        let task = tokio::spawn(async move {
            while let Ok((mut tcp, _)) = listener.accept().await {
                let body = Arc::clone(&body);
                tokio::spawn(async move {
                    let mut req = Vec::with_capacity(512);
                    let mut b = [0u8; 1];
                    while req.len() < 16 * 1024 {
                        match tcp.read(&mut b).await {
                            Ok(0) | Err(_) => return,
                            Ok(_) => {
                                req.push(b[0]);
                                if req.ends_with(b"\r\n\r\n") {
                                    break;
                                }
                            }
                        }
                    }
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = tcp.write_all(header.as_bytes()).await;
                    let _ = tcp.write_all(&body).await;
                    let _ = tcp.flush().await;
                    let _ = tcp.shutdown().await;
                });
            }
        });
        Self { addr, task }
    }
}

impl Drop for StaticHttpServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct SignedManifestFixture {
    _dir: tempfile::TempDir,
    signer_pub_path: PathBuf,
    manifest_bytes: Vec<u8>,
}

impl SignedManifestFixture {
    fn generate() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let signer = Identity::generate();
        let mut artifacts = BTreeMap::new();
        artifacts.insert(
            current_target().to_owned(),
            ArtifactEntry {
                url: "https://github.com/horon-ai/network/releases/download/v9.9.9/horon-network"
                    .to_owned(),
                sha256: "a".repeat(64),
                size: 1024,
            },
        );
        let unsigned = ReleaseManifest {
            schema_version: 1,
            version: "9.9.9".to_owned(),
            protocol: ProtocolRange::current(),
            min_schema_version: 1,
            published_at: "2026-12-30T00:00:00Z".to_owned(),
            notes_url: Some("https://github.com/horon-ai/network/releases/tag/v9.9.9".to_owned()),
            artifacts,
        };
        let signed = SignedReleaseManifest::sign(unsigned, &signer).unwrap();
        let signer_pub_path = dir.path().join("release-signer.pub.json");
        fs::write(
            &signer_pub_path,
            serde_json::to_vec_pretty(&signed.signer).unwrap(),
        )
        .unwrap();
        let manifest_bytes = serde_json::to_vec(&signed).unwrap();
        Self {
            _dir: dir,
            signer_pub_path,
            manifest_bytes,
        }
    }
}

struct DaemonGuard {
    home: PathBuf,
    stopped: bool,
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        if !self.stopped {
            let _ = cli_cmd(&self.home).arg("shutdown").output();
        }
    }
}

// ============================================================================
// Happy-path CLI E2E tests
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn happy_custom_ca_env_vars_and_http_connect_proxy_full_cli_workflow() {
    let pki = EphemeralPki::generate();
    let relay = LocalRelay::start(None).await;
    let relay_tls = TlsFrontend::start(
        relay.plain_addr,
        EphemeralPki::server_acceptor(&pki.leaf_der, &pki.leaf_pkcs8),
    )
    .await;

    let manifest_fixture = SignedManifestFixture::generate();
    let manifest_http = StaticHttpServer::start("", manifest_fixture.manifest_bytes.clone()).await;
    let manifest_tls = TlsFrontend::start(
        manifest_http.addr,
        EphemeralPki::server_acceptor(&pki.leaf_der, &pki.leaf_pkcs8),
    )
    .await;

    // Require Basic auth (`proxyuser:s%3Aecret` -> `proxyuser:s:ecret`).
    let proxy = LocalProxy::start(Some("Basic cHJveHl1c2VyOnM6ZWNyZXQ=".to_owned())).await;
    let proxy_url = format!("http://proxyuser:s%3Aecret@{}", proxy.addr);

    let https_url = format!("https://127.0.0.1:{}", relay_tls.addr.port());
    let wss_url = format!("wss://127.0.0.1:{}", relay_tls.addr.port());
    let manifest_url = format!(
        "https://127.0.0.1:{}/manifest.json",
        manifest_tls.addr.port()
    );

    let client_home = relay.write_client_home(&https_url);
    let ca_dir = tempfile::tempdir().unwrap();
    let ca_file = ca_dir.path().join("custom-ca.pem");
    fs::write(&ca_file, &pki.ca_pem).unwrap();

    let cert_dir = tempfile::tempdir().unwrap();
    let cert_dir_file = cert_dir.path().join("root.pem");
    fs::write(&cert_dir_file, &pki.ca_pem).unwrap();

    // 1. Full workflow via SSL_CERT_FILE + HTTPS_PROXY (HTTPS RPC: health, status, create, send, history).
    let before = proxy.hits();
    let mut cmd = cli_cmd(client_home.path());
    cmd.env("SSL_CERT_FILE", &ca_file)
        .env("HTTPS_PROXY", &proxy_url)
        .arg("health");
    let health = run_ok(cmd).await;
    assert_eq!(health["ok"], true);
    assert!(
        proxy.hits() > before,
        "expected CLI health to traverse HTTPS_PROXY"
    );

    let before = proxy.hits();
    let mut cmd = cli_cmd(client_home.path());
    cmd.env("SSL_CERT_FILE", &ca_file)
        .env("HTTPS_PROXY", &proxy_url)
        .arg("status");
    let status = run_ok(cmd).await;
    assert_eq!(status["actor"], "admin");
    assert!(
        proxy.hits() > before,
        "expected CLI HTTPS status to traverse HTTPS_PROXY"
    );

    let before = proxy.hits();
    let mut cmd = cli_cmd(client_home.path());
    cmd.env("SSL_CERT_FILE", &ca_file)
        .env("HTTPS_PROXY", &proxy_url)
        .args(["create", "proxy-room"]);
    let created = run_ok(cmd).await;
    assert_eq!(created["ok"], true);
    assert!(
        proxy.hits() > before,
        "expected CLI HTTPS create to traverse HTTPS_PROXY"
    );

    let before = proxy.hits();
    let mut cmd = cli_cmd(client_home.path());
    cmd.env("SSL_CERT_FILE", &ca_file)
        .env("HTTPS_PROXY", &proxy_url)
        .args(["send", "proxy-room", "hello via custom ca and proxy"]);
    let sent = run_ok(cmd).await;
    assert!(
        sent["queued"].is_null(),
        "send fell back to local outbox queue instead of delivering: {sent}"
    );
    assert!(
        sent["seq"].as_i64().is_some_and(|s| s >= 1),
        "expected positive message sequence, got {sent}"
    );
    assert!(
        proxy.hits() > before,
        "expected CLI HTTPS send to traverse HTTPS_PROXY"
    );

    let before = proxy.hits();
    let mut cmd = cli_cmd(client_home.path());
    cmd.env("SSL_CERT_FILE", &ca_file)
        .env("HTTPS_PROXY", &proxy_url)
        .args(["history", "proxy-room"]);
    let history = run_ok(cmd).await;
    let rows = history.as_array().expect("history must be a JSON array");
    assert!(
        rows.iter().any(|row| {
            row["actor"] == "admin" && row["untrusted"]["text"] == "hello via custom ca and proxy"
        }),
        "saved message missing from HTTPS history: {history}"
    );
    assert!(
        proxy.hits() > before,
        "expected CLI HTTPS history to traverse HTTPS_PROXY"
    );

    // 2. WSS workflow via SSL_CERT_FILE + HTTPS_PROXY (status, history).
    let before = proxy.hits();
    let mut cmd = cli_cmd(client_home.path());
    cmd.env("HORON_NETWORK_URL", &wss_url)
        .env("SSL_CERT_FILE", &ca_file)
        .env("HTTPS_PROXY", &proxy_url)
        .arg("status");
    let wss_status = run_ok(cmd).await;
    assert_eq!(wss_status["actor"], "admin");
    assert!(
        proxy.hits() > before,
        "expected CLI WSS status to traverse HTTPS_PROXY"
    );

    let before = proxy.hits();
    let mut cmd = cli_cmd(client_home.path());
    cmd.env("HORON_NETWORK_URL", &wss_url)
        .env("SSL_CERT_FILE", &ca_file)
        .env("HTTPS_PROXY", &proxy_url)
        .args(["history", "proxy-room"]);
    let wss_history = run_ok(cmd).await;
    let wss_rows = wss_history
        .as_array()
        .expect("WSS history must be a JSON array");
    assert!(
        wss_rows.iter().any(|row| {
            row["actor"] == "admin" && row["untrusted"]["text"] == "hello via custom ca and proxy"
        }),
        "saved message missing from WSS history: {wss_history}"
    );
    assert!(
        proxy.hits() > before,
        "expected CLI WSS history to traverse HTTPS_PROXY"
    );

    // 3. update-check over HTTPS manifest via SSL_CERT_FILE + HTTPS_PROXY.
    let before = proxy.hits();
    let mut cmd = cli_cmd(client_home.path());
    cmd.env("SSL_CERT_FILE", &ca_file)
        .env("HTTPS_PROXY", &proxy_url)
        .args(["update-check", "--manifest", &manifest_url, "--signer"])
        .arg(&manifest_fixture.signer_pub_path);
    let check = run_ok(cmd).await;
    assert_eq!(check["eligible"], true);
    assert_eq!(check["status"], "update_available");
    assert_eq!(check["target_version"], "9.9.9");
    assert!(
        proxy.hits() > before,
        "expected CLI update-check to traverse HTTPS_PROXY"
    );

    // 4. SSL_CERT_DIR, REQUESTS_CA_BUNDLE, and CURL_CA_BUNDLE each trust the custom CA independently.
    for (env_name, env_val) in [
        ("SSL_CERT_DIR", cert_dir.path().as_os_str()),
        ("REQUESTS_CA_BUNDLE", ca_file.as_os_str()),
        ("CURL_CA_BUNDLE", ca_file.as_os_str()),
    ] {
        let mut cmd = cli_cmd(client_home.path());
        cmd.env(env_name, env_val).arg("health");
        assert_eq!(
            run_ok(cmd).await["ok"],
            true,
            "{env_name} should trust custom CA for health"
        );

        let mut cmd = cli_cmd(client_home.path());
        cmd.env(env_name, env_val).arg("status");
        assert_eq!(
            run_ok(cmd).await["actor"],
            "admin",
            "{env_name} should trust custom CA for HTTPS status"
        );

        let mut cmd = cli_cmd(client_home.path());
        cmd.env("HORON_NETWORK_URL", &wss_url)
            .env(env_name, env_val)
            .arg("status");
        assert_eq!(
            run_ok(cmd).await["actor"],
            "admin",
            "{env_name} should trust custom CA for WSS status"
        );
    }

    // 5. NO_PROXY bypasses HTTPS_PROXY (zero proxy hits) while direct custom-CA HTTPS & WSS succeed.
    let hits_before_bypass = proxy.hits();

    let mut cmd = cli_cmd(client_home.path());
    cmd.env("SSL_CERT_FILE", &ca_file)
        .env("HTTPS_PROXY", &proxy_url)
        .env("NO_PROXY", "127.0.0.1")
        .arg("health");
    assert_eq!(run_ok(cmd).await["ok"], true);

    let mut cmd = cli_cmd(client_home.path());
    cmd.env("SSL_CERT_FILE", &ca_file)
        .env("HTTPS_PROXY", &proxy_url)
        .env("NO_PROXY", "127.0.0.1")
        .arg("status");
    assert_eq!(run_ok(cmd).await["actor"], "admin");

    let mut cmd = cli_cmd(client_home.path());
    cmd.env("HORON_NETWORK_URL", &wss_url)
        .env("SSL_CERT_FILE", &ca_file)
        .env("HTTPS_PROXY", &proxy_url)
        .env("NO_PROXY", "127.0.0.1")
        .arg("status");
    assert_eq!(run_ok(cmd).await["actor"], "admin");

    let mut cmd = cli_cmd(client_home.path());
    cmd.env("SSL_CERT_FILE", &ca_file)
        .env("HTTPS_PROXY", &proxy_url)
        .env("NO_PROXY", "127.0.0.1")
        .args(["update-check", "--manifest", &manifest_url, "--signer"])
        .arg(&manifest_fixture.signer_pub_path);
    assert_eq!(run_ok(cmd).await["target_version"], "9.9.9");

    assert_eq!(
        proxy.hits(),
        hits_before_bypass,
        "NO_PROXY=127.0.0.1 must bypass HTTPS_PROXY completely"
    );

    drop(manifest_tls);
    drop(manifest_http);
    drop(relay_tls);
    drop(proxy);
    relay.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn happy_health_decompresses_gzip_response() {
    let payload = br#"{"ok":true,"draining":false,"version":"0.1.1"}"#;
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(payload).unwrap();
    let compressed = encoder.finish().unwrap();

    let server = StaticHttpServer::start("Content-Encoding: gzip\r\n", compressed).await;
    let home = tempfile::tempdir().unwrap();

    let mut cmd = cli_cmd(home.path());
    cmd.args(["health", "--url", &format!("http://{}", server.addr)]);
    let body = run_ok(cmd).await;
    assert_eq!(body["ok"], true);
    assert_eq!(body["draining"], false);
    assert_eq!(body["version"], "0.1.1");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn happy_local_daemon_ipc_bypasses_http_proxy() {
    let proxy = LocalProxy::start(None).await;
    let proxy_url = format!("http://{}", proxy.addr);

    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("daemon-home");
    let free_addr = StdTcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .to_string();

    let mut setup_cmd = cli_cmd(&home);
    setup_cmd.args(["setup", "--no-start", "--bind", &free_addr]);
    let setup = run_ok(setup_cmd).await;
    assert_eq!(setup["ready"], false);

    let mut guard = DaemonGuard {
        home: home.clone(),
        stopped: false,
    };

    // Start local daemon with HTTP_PROXY/HTTPS_PROXY/ALL_PROXY set and NO_PROXY unset.
    let mut start_cmd = cli_cmd(&home);
    start_cmd
        .env("HTTP_PROXY", &proxy_url)
        .env("HTTPS_PROXY", &proxy_url)
        .env("ALL_PROXY", &proxy_url)
        .arg("start");
    let started = run_ok(start_cmd).await;
    assert_eq!(started["actor"], "admin");
    assert_eq!(
        proxy.hits(),
        0,
        "local daemon start IPC must never route through HTTP_PROXY"
    );

    // `uninstall` calls `home::stop_if_running` over local direct IPC before removing home launchers.
    let mut uninstall_cmd = cli_cmd(&home);
    uninstall_cmd
        .env("HTTP_PROXY", &proxy_url)
        .env("HTTPS_PROXY", &proxy_url)
        .env("ALL_PROXY", &proxy_url)
        .arg("uninstall");
    let _ = run_ok(uninstall_cmd).await;
    guard.stopped = true;
    assert_eq!(
        proxy.hits(),
        0,
        "local daemon stop_if_running IPC must never route through HTTP_PROXY"
    );

    #[cfg(unix)]
    {
        let sock_dir = tempfile::tempdir().unwrap();
        let socket_path = sock_dir.path().join("relay.sock");
        let relay = LocalRelay::start(Some(socket_path.clone())).await;

        let mut health_cmd = cli_cmd(sock_dir.path());
        health_cmd
            .env("HTTP_PROXY", &proxy_url)
            .env("SSL_CERT_FILE", sock_dir.path().join("does-not-exist.pem"))
            .args([
                "health",
                "--url",
                &format!("unix:{}", socket_path.display()),
            ]);
        let health = run_ok(health_cmd).await;
        assert_eq!(health["ok"], true);
        assert_eq!(
            proxy.hits(),
            0,
            "unix socket health probe must bypass proxy and CA env overrides"
        );

        relay.shutdown().await;
    }
}

// ============================================================================
// Security & fail-closed regression tests
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failure_untrusted_ca_rejected_across_cli_transports() {
    let pki = EphemeralPki::generate();
    let relay = LocalRelay::start(None).await;
    let relay_tls = TlsFrontend::start(
        relay.plain_addr,
        EphemeralPki::server_acceptor(&pki.leaf_der, &pki.leaf_pkcs8),
    )
    .await;

    let manifest_fixture = SignedManifestFixture::generate();
    let manifest_http = StaticHttpServer::start("", manifest_fixture.manifest_bytes.clone()).await;
    let manifest_tls = TlsFrontend::start(
        manifest_http.addr,
        EphemeralPki::server_acceptor(&pki.leaf_der, &pki.leaf_pkcs8),
    )
    .await;

    let https_url = format!("https://127.0.0.1:{}", relay_tls.addr.port());
    let wss_url = format!("wss://127.0.0.1:{}", relay_tls.addr.port());
    let manifest_url = format!(
        "https://127.0.0.1:{}/manifest.json",
        manifest_tls.addr.port()
    );
    let client_home = relay.write_client_home(&https_url);

    let mut cmd = cli_cmd(client_home.path());
    cmd.arg("health");
    let _ = run_err(cmd).await;

    let mut cmd = cli_cmd(client_home.path());
    cmd.arg("status");
    let _ = run_err(cmd).await;

    let mut cmd = cli_cmd(client_home.path());
    cmd.env("HORON_NETWORK_URL", &wss_url).arg("status");
    let _ = run_err(cmd).await;

    let mut cmd = cli_cmd(client_home.path());
    cmd.args(["update-check", "--manifest", &manifest_url, "--signer"])
        .arg(&manifest_fixture.signer_pub_path);
    let _ = run_err(cmd).await;

    drop(manifest_tls);
    drop(manifest_http);
    drop(relay_tls);
    relay.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failure_wrong_hostname_leaf_rejected_even_when_ca_trusted() {
    let pki = EphemeralPki::generate();
    let relay = LocalRelay::start(None).await;
    let wrong_relay_tls = TlsFrontend::start(
        relay.plain_addr,
        EphemeralPki::server_acceptor(&pki.wrong_host_der, &pki.wrong_host_pkcs8),
    )
    .await;

    let manifest_fixture = SignedManifestFixture::generate();
    let manifest_http = StaticHttpServer::start("", manifest_fixture.manifest_bytes.clone()).await;
    let wrong_manifest_tls = TlsFrontend::start(
        manifest_http.addr,
        EphemeralPki::server_acceptor(&pki.wrong_host_der, &pki.wrong_host_pkcs8),
    )
    .await;

    let https_url = format!("https://127.0.0.1:{}", wrong_relay_tls.addr.port());
    let wss_url = format!("wss://127.0.0.1:{}", wrong_relay_tls.addr.port());
    let manifest_url = format!(
        "https://127.0.0.1:{}/manifest.json",
        wrong_manifest_tls.addr.port()
    );
    let client_home = relay.write_client_home(&https_url);

    let ca_dir = tempfile::tempdir().unwrap();
    let ca_file = ca_dir.path().join("custom-ca.pem");
    fs::write(&ca_file, &pki.ca_pem).unwrap();

    let mut cmd = cli_cmd(client_home.path());
    cmd.env("SSL_CERT_FILE", &ca_file).arg("health");
    let _ = run_err(cmd).await;

    let mut cmd = cli_cmd(client_home.path());
    cmd.env("SSL_CERT_FILE", &ca_file).arg("status");
    let _ = run_err(cmd).await;

    let mut cmd = cli_cmd(client_home.path());
    cmd.env("HORON_NETWORK_URL", &wss_url)
        .env("SSL_CERT_FILE", &ca_file)
        .arg("status");
    let _ = run_err(cmd).await;

    let mut cmd = cli_cmd(client_home.path());
    cmd.env("SSL_CERT_FILE", &ca_file)
        .args(["update-check", "--manifest", &manifest_url, "--signer"])
        .arg(&manifest_fixture.signer_pub_path);
    let _ = run_err(cmd).await;

    drop(wrong_manifest_tls);
    drop(manifest_http);
    drop(wrong_relay_tls);
    relay.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failure_malformed_and_oversized_ca_file_rejected() {
    let pki = EphemeralPki::generate();
    let relay = LocalRelay::start(None).await;
    let relay_tls = TlsFrontend::start(
        relay.plain_addr,
        EphemeralPki::server_acceptor(&pki.leaf_der, &pki.leaf_pkcs8),
    )
    .await;

    let manifest_fixture = SignedManifestFixture::generate();
    let manifest_http = StaticHttpServer::start("", manifest_fixture.manifest_bytes.clone()).await;
    let manifest_tls = TlsFrontend::start(
        manifest_http.addr,
        EphemeralPki::server_acceptor(&pki.leaf_der, &pki.leaf_pkcs8),
    )
    .await;

    let https_url = format!("https://127.0.0.1:{}", relay_tls.addr.port());
    let wss_url = format!("wss://127.0.0.1:{}", relay_tls.addr.port());
    let manifest_url = format!(
        "https://127.0.0.1:{}/manifest.json",
        manifest_tls.addr.port()
    );
    let client_home = relay.write_client_home(&https_url);

    let ca_dir = tempfile::tempdir().unwrap();
    let oversized_ca = ca_dir.path().join("oversized.pem");
    fs::write(&oversized_ca, vec![b'A'; MAX_CA_FILE_BYTES + 1]).unwrap();

    let malformed_ca = ca_dir.path().join("malformed.pem");
    fs::write(&malformed_ca, b"this is not a valid PEM certificate").unwrap();

    // Oversized SSL_CERT_FILE (>4 MiB) fails closed everywhere.
    let mut cmd = cli_cmd(client_home.path());
    cmd.env("SSL_CERT_FILE", &oversized_ca).arg("health");
    let _ = run_err(cmd).await;

    let mut cmd = cli_cmd(client_home.path());
    cmd.env("SSL_CERT_FILE", &oversized_ca).arg("status");
    let _ = run_err(cmd).await;

    let mut cmd = cli_cmd(client_home.path());
    cmd.env("HORON_NETWORK_URL", &wss_url)
        .env("SSL_CERT_FILE", &oversized_ca)
        .arg("status");
    let _ = run_err(cmd).await;

    let mut cmd = cli_cmd(client_home.path());
    cmd.env("SSL_CERT_FILE", &oversized_ca)
        .args(["update-check", "--manifest", &manifest_url, "--signer"])
        .arg(&manifest_fixture.signer_pub_path);
    let _ = run_err(cmd).await;

    // Malformed non-PEM SSL_CERT_FILE fails closed.
    let mut cmd = cli_cmd(client_home.path());
    cmd.env("SSL_CERT_FILE", &malformed_ca).arg("health");
    let _ = run_err(cmd).await;

    let mut cmd = cli_cmd(client_home.path());
    cmd.env("SSL_CERT_FILE", &malformed_ca).arg("status");
    let _ = run_err(cmd).await;

    // Unsupported proxy scheme fails closed instead of falling back to direct connections.
    let ca_file = ca_dir.path().join("valid-ca.pem");
    fs::write(&ca_file, &pki.ca_pem).unwrap();

    let mut cmd = cli_cmd(client_home.path());
    cmd.env("SSL_CERT_FILE", &ca_file)
        .env("HTTPS_PROXY", "socks5://127.0.0.1:1080")
        .arg("health");
    let _ = run_err(cmd).await;

    let mut cmd = cli_cmd(client_home.path());
    cmd.env("SSL_CERT_FILE", &ca_file)
        .env("HTTPS_PROXY", "socks5://127.0.0.1:1080")
        .args(["update-check", "--manifest", &manifest_url, "--signer"])
        .arg(&manifest_fixture.signer_pub_path);
    let _ = run_err(cmd).await;

    drop(manifest_tls);
    drop(manifest_http);
    drop(relay_tls);
    relay.shutdown().await;
}
