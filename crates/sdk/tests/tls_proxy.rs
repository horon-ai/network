use horon_network_sdk::{
    Action, Client, Endpoint, Identity, Public, Store,
    net::{self, CaEnv, ProxyEnv},
    serve,
};
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::{
    net::{Ipv4Addr, SocketAddr, TcpListener as StdTcpListener},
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
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;

fn clone_identity(id: &Identity) -> Identity {
    serde_json::from_slice(&serde_json::to_vec(id).unwrap()).unwrap()
}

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
    // OID 1.3.101.112 (id-Ed25519), no parameters per RFC 8410.
    let oid = der_oid(&[0x2b, 0x65, 0x70]);
    der_seq(&[&oid])
}

fn der_cn_name(cn: &str) -> Vec<u8> {
    let oid = der_oid(&[0x55, 0x04, 0x03]); // commonName
    let val = der_tag(0x0c, cn.as_bytes()); // UTF8String
    let atv = der_seq(&[&oid, &val]);
    let rdn = der_set(&[&atv]);
    der_seq(&[&rdn])
}

fn der_validity() -> Vec<u8> {
    // RFC 5280 UTCTime valid across 2024..2035.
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
            "Horon Ephemeral Test CA",
            "Horon Ephemeral Test CA",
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
            "Horon Ephemeral Test CA",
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
// Ephemeral local relay, TLS frontend, proxy, and gzip helpers (cleaned on drop).
// ============================================================================

struct LocalRelay {
    _dir: tempfile::TempDir,
    plain_addr: SocketAddr,
    relay_pub: Public,
    admin_id: Identity,
    relay_task: JoinHandle<anyhow::Result<()>>,
}

impl LocalRelay {
    async fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let relay_id = Identity::generate();
        let relay_pub = relay_id.public();
        let admin_id = Identity::generate();
        let store = Store::init(
            &dir.path().join("relay.db"),
            [42; 32],
            &admin_id.public().fingerprint(),
        )
        .unwrap();
        let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
        let plain_addr = listener.local_addr().unwrap();
        drop(listener);

        let relay_task =
            tokio::spawn(async move { serve(store, relay_id, plain_addr, None).await });
        let probe = net::local_http_client_builder().build().unwrap();
        for _ in 0..100 {
            if probe
                .get(format!("http://{plain_addr}/health"))
                .send()
                .await
                .is_ok()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        Self {
            _dir: dir,
            plain_addr,
            relay_pub,
            admin_id,
            relay_task,
        }
    }

    async fn shutdown(self) {
        let ctrl = Client::new_direct(
            Endpoint {
                url: format!("http://{}", self.plain_addr),
                relay: self.relay_pub,
            },
            "admin".into(),
            self.admin_id,
        )
        .unwrap();
        let _ = ctrl.call(Action::Shutdown).await;
        let _ = self.relay_task.await;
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

#[derive(Clone)]
enum ProxyBehavior {
    Tunnel {
        required_auth_header: Option<String>,
    },
    RejectRawResponse(String),
}

struct LocalProxy {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl LocalProxy {
    async fn start(behavior: ProxyBehavior, tls_acceptor: Option<TlsAcceptor>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);
        let task = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let behavior = behavior.clone();
                let hits = Arc::clone(&hits_bg);
                let tls_acceptor = tls_acceptor.clone();
                tokio::spawn(async move {
                    if let Some(acceptor) = tls_acceptor {
                        if let Ok(tls) = acceptor.accept(tcp).await {
                            let _ = handle_proxy_conn(tls, behavior, hits).await;
                        }
                    } else {
                        let _ = handle_proxy_conn(tcp, behavior, hits).await;
                    }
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
    behavior: ProxyBehavior,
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

    match behavior {
        ProxyBehavior::RejectRawResponse(raw) => {
            client.write_all(raw.as_bytes()).await?;
            client.flush().await?;
            Ok(())
        }
        ProxyBehavior::Tunnel {
            required_auth_header,
        } => {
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
    }
}

fn gzip_stored(payload: &[u8]) -> Vec<u8> {
    // Valid RFC 1952 gzip wrapping a single uncompressed DEFLATE stored block (BTYPE=00).
    let mut crc: u32 = 0xffff_ffff;
    for &byte in payload {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    crc = !crc;

    let len = u16::try_from(payload.len()).expect("small test payload");
    let nlen = !len;
    let mut out = Vec::with_capacity(10 + 5 + payload.len() + 8);
    out.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0xff]);
    out.push(0x01); // BFINAL=1, BTYPE=00 (stored)
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&nlen.to_le_bytes());
    out.extend_from_slice(payload);
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out
}

// ============================================================================
// Happy-path tests
// ============================================================================

#[tokio::test]
async fn custom_ca_env_vars_trust_https_rpc_and_wss() {
    let pki = EphemeralPki::generate();
    let relay = LocalRelay::start().await;
    let tls = TlsFrontend::start(
        relay.plain_addr,
        EphemeralPki::server_acceptor(&pki.leaf_der, &pki.leaf_pkcs8),
    )
    .await;

    let ca_dir = tempfile::tempdir().unwrap();
    let ca_file = ca_dir.path().join("custom-ca.pem");
    std::fs::write(&ca_file, &pki.ca_pem).unwrap();

    let cert_dir = tempfile::tempdir().unwrap();
    let dir_ca_file = cert_dir.path().join("root.pem");
    std::fs::write(&dir_ca_file, &pki.ca_pem).unwrap();
    #[cfg(unix)]
    {
        // Include a symlink to the same cert so (dev, ino) deduplication is exercised.
        std::os::unix::fs::symlink(&dir_ca_file, cert_dir.path().join("root-link.0")).unwrap();
    }

    let cases = [
        (
            "ssl_cert_file",
            CaEnv {
                ssl_cert_file: Some(ca_file.clone()),
                ..CaEnv::default()
            },
        ),
        (
            "ssl_cert_dir",
            CaEnv {
                ssl_cert_dir: Some(cert_dir.path().as_os_str().to_os_string()),
                ..CaEnv::default()
            },
        ),
        (
            "requests_ca_bundle",
            CaEnv {
                requests_ca_bundle: Some(ca_file.clone()),
                ..CaEnv::default()
            },
        ),
        (
            "curl_ca_bundle",
            CaEnv {
                curl_ca_bundle: Some(ca_file.clone()),
                ..CaEnv::default()
            },
        ),
    ];

    for (label, ca_env) in cases {
        for scheme in ["https", "wss"] {
            let client = Client::new_with_env(
                Endpoint {
                    url: format!("{scheme}://127.0.0.1:{}", tls.addr.port()),
                    relay: relay.relay_pub.clone(),
                },
                "admin".into(),
                clone_identity(&relay.admin_id),
                ca_env.clone(),
                ProxyEnv::default(),
            )
            .unwrap_or_else(|e| panic!("{label}/{scheme} client init failed: {e:#}"));

            let status = client
                .call(Action::Status { room: None })
                .await
                .unwrap_or_else(|e| panic!("{label}/{scheme} Status call failed: {e:#}"));
            assert!(
                status.is_object(),
                "{label}/{scheme} expected JSON object from Status, got {status}"
            );
        }
    }

    drop(tls);
    relay.shutdown().await;
}

#[tokio::test]
async fn http_connect_proxy_routes_https_and_wss_and_no_proxy_bypasses() {
    let pki = EphemeralPki::generate();
    let relay = LocalRelay::start().await;
    let tls = TlsFrontend::start(
        relay.plain_addr,
        EphemeralPki::server_acceptor(&pki.leaf_der, &pki.leaf_pkcs8),
    )
    .await;

    // Require Basic auth (`proxyuser:s%3Aecret` -> `proxyuser:s:ecret` -> `cHJveHl1c2VyOnM6ZWNyZXQ=`).
    let proxy = LocalProxy::start(
        ProxyBehavior::Tunnel {
            required_auth_header: Some("Basic cHJveHl1c2VyOnM6ZWNyZXQ=".into()),
        },
        None,
    )
    .await;

    let ca_dir = tempfile::tempdir().unwrap();
    let ca_file = ca_dir.path().join("ca.pem");
    std::fs::write(&ca_file, &pki.ca_pem).unwrap();
    let ca_env = CaEnv {
        ssl_cert_file: Some(ca_file),
        ..CaEnv::default()
    };

    let proxy_url = format!("http://proxyuser:s%3Aecret@{}", proxy.addr);
    let proxied_env = ProxyEnv {
        http_proxy: None,
        https_proxy: Some(proxy_url.clone()),
        all_proxy: None,
        no_proxy: None,
    };

    // 1. HTTPS RPC routes through proxy and increments proxy hit counter.
    let https_client = Client::new_with_env(
        Endpoint {
            url: format!("https://127.0.0.1:{}", tls.addr.port()),
            relay: relay.relay_pub.clone(),
        },
        "admin".into(),
        clone_identity(&relay.admin_id),
        ca_env.clone(),
        proxied_env.clone(),
    )
    .unwrap();
    assert!(
        https_client
            .call(Action::Status { room: None })
            .await
            .unwrap()
            .is_object()
    );
    let hits_after_https = proxy.hits();
    assert!(
        hits_after_https >= 1,
        "expected HTTPS RPC to hit proxy, hits={hits_after_https}"
    );

    // 2. WSS routes through proxy and increments proxy hit counter further.
    let wss_client = Client::new_with_env(
        Endpoint {
            url: format!("wss://127.0.0.1:{}", tls.addr.port()),
            relay: relay.relay_pub.clone(),
        },
        "admin".into(),
        clone_identity(&relay.admin_id),
        ca_env.clone(),
        proxied_env.clone(),
    )
    .unwrap();
    assert!(
        wss_client
            .call(Action::Status { room: None })
            .await
            .unwrap()
            .is_object()
    );
    let hits_after_wss = proxy.hits();
    assert!(
        hits_after_wss > hits_after_https,
        "expected WSS to hit proxy, before={hits_after_https} after={hits_after_wss}"
    );

    // 2b. `http_client_builder_with` routes HTTPS /health through proxy (Proxy::custom path),
    // and plain `ws://` maps to `HTTP_PROXY`.
    let health_client = net::http_client_builder_with(&ca_env, &proxied_env)
        .unwrap()
        .build()
        .unwrap();
    let health_bytes = health_client
        .get(format!("https://127.0.0.1:{}/health", tls.addr.port()))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let health_json: serde_json::Value = serde_json::from_slice(&health_bytes).unwrap();
    assert_eq!(health_json["ok"], true);
    let hits_after_health = proxy.hits();
    assert!(
        hits_after_health > hits_after_wss,
        "expected http_client_builder_with to hit proxy, before={hits_after_wss} after={hits_after_health}"
    );

    let ws_http_proxy_env = ProxyEnv {
        http_proxy: Some(proxy_url.clone()),
        https_proxy: None,
        all_proxy: None,
        no_proxy: None,
    };
    let ws_client = Client::new_with_env(
        Endpoint {
            url: format!("ws://{}", relay.plain_addr),
            relay: relay.relay_pub.clone(),
        },
        "admin".into(),
        clone_identity(&relay.admin_id),
        ca_env.clone(),
        ws_http_proxy_env,
    )
    .unwrap();
    assert!(
        ws_client
            .call(Action::Status { room: None })
            .await
            .unwrap()
            .is_object()
    );
    assert!(
        proxy.hits() > hits_after_health,
        "expected ws:// to map to HTTP_PROXY"
    );

    // 3. NO_PROXY bypasses proxy for BOTH HTTPS and WSS (zero additional proxy hits).
    for no_proxy_rule in [
        "127.0.0.1".to_owned(),
        "127.0.0.0/8".to_owned(),
        format!("127.0.0.1:{}", tls.addr.port()),
    ] {
        let bypass_env = ProxyEnv {
            http_proxy: None,
            https_proxy: Some(proxy_url.clone()),
            all_proxy: None,
            no_proxy: Some(no_proxy_rule.clone()),
        };
        let before = proxy.hits();
        for scheme in ["https", "wss"] {
            let direct = Client::new_with_env(
                Endpoint {
                    url: format!("{scheme}://127.0.0.1:{}", tls.addr.port()),
                    relay: relay.relay_pub.clone(),
                },
                "admin".into(),
                clone_identity(&relay.admin_id),
                ca_env.clone(),
                bypass_env.clone(),
            )
            .unwrap();
            assert!(
                direct
                    .call(Action::Status { room: None })
                    .await
                    .unwrap()
                    .is_object()
            );
        }
        let direct_health = net::http_client_builder_with(&ca_env, &bypass_env)
            .unwrap()
            .build()
            .unwrap()
            .get(format!("https://127.0.0.1:{}/health", tls.addr.port()))
            .send()
            .await
            .unwrap();
        assert_eq!(direct_health.status(), 200);
        assert_eq!(
            proxy.hits(),
            before,
            "NO_PROXY={no_proxy_rule} must bypass proxy completely"
        );
    }

    // 4. HTTPS-scheme proxy (`https://127.0.0.1:...`) also tunnels WSS using the custom CA.
    let tls_proxy = LocalProxy::start(
        ProxyBehavior::Tunnel {
            required_auth_header: None,
        },
        Some(EphemeralPki::server_acceptor(
            &pki.leaf_der,
            &pki.leaf_pkcs8,
        )),
    )
    .await;
    let tls_proxy_env = ProxyEnv {
        http_proxy: None,
        https_proxy: None,
        all_proxy: Some(format!("https://127.0.0.1:{}", tls_proxy.addr.port())),
        no_proxy: None,
    };
    let wss_via_tls_proxy = Client::new_with_env(
        Endpoint {
            url: format!("wss://127.0.0.1:{}", tls.addr.port()),
            relay: relay.relay_pub.clone(),
        },
        "admin".into(),
        clone_identity(&relay.admin_id),
        ca_env,
        tls_proxy_env,
    )
    .unwrap();
    assert!(
        wss_via_tls_proxy
            .call(Action::Status { room: None })
            .await
            .unwrap()
            .is_object()
    );
    assert!(tls_proxy.hits() >= 1);

    // 5. Verify curl-compatible NO_PROXY matching across domains, ports, IPv6, CIDRs, and `*`.
    let cases = [
        ("https://example.com/v1", "example.com", true),
        ("https://api.example.com/v1", "example.com", true),
        ("https://example.com/v1", ".example.com", true),
        ("https://api.example.com/v1", ".example.com", true),
        ("https://notexample.com/v1", "example.com", false),
        ("https://api.example.com:8443/v1", "example.com:8443", true),
        ("https://api.example.com:9443/v1", "example.com:8443", false),
        ("https://[::1]:8443/v1", "[::1]:8443", true),
        ("https://[::1]:9443/v1", "[::1]:8443", false),
        ("https://[::1]:8443/v1", "::1", true),
        ("https://[fd12::1]:8443/v1", "fd00::/8", true),
        ("https://[fe80::1]:8443/v1", "fd00::/8", false),
        ("https://any.host.invalid/v1", "*", true),
    ];
    for (url_str, rule, expected) in cases {
        let u = reqwest::Url::parse(url_str).unwrap();
        assert_eq!(
            net::matches_no_proxy(&u, rule),
            expected,
            "matches_no_proxy({url_str}, {rule})"
        );
    }

    drop(tls_proxy);
    drop(proxy);
    drop(tls);
    relay.shutdown().await;
}

#[tokio::test]
async fn client_new_direct_bypasses_proxy_without_no_proxy() {
    // Subprocess pattern avoids any `unsafe { std::env::set_var }` while proving `Client::new_direct`
    // truly ignores live HTTP_PROXY/HTTPS_PROXY/ALL_PROXY process variables when NO_PROXY is unset.
    if let (Ok(http_url), Ok(ws_url), Ok(relay_pub_json), Ok(admin_id_json)) = (
        std::env::var("__HORON_TEST_DIRECT_HTTP"),
        std::env::var("__HORON_TEST_DIRECT_WS"),
        std::env::var("__HORON_TEST_DIRECT_PUB"),
        std::env::var("__HORON_TEST_DIRECT_ID"),
    ) {
        let relay_pub: Public = serde_json::from_str(&relay_pub_json).unwrap();
        let admin_id: Identity = serde_json::from_str(&admin_id_json).unwrap();

        let http_client = Client::new_direct(
            Endpoint {
                url: http_url,
                relay: relay_pub.clone(),
            },
            "admin".into(),
            clone_identity(&admin_id),
        )
        .unwrap();
        assert!(
            http_client
                .call(Action::Status { room: None })
                .await
                .unwrap()
                .is_object()
        );

        let ws_client = Client::new_direct(
            Endpoint {
                url: ws_url,
                relay: relay_pub,
            },
            "admin".into(),
            admin_id,
        )
        .unwrap();
        assert!(
            ws_client
                .call(Action::Status { room: None })
                .await
                .unwrap()
                .is_object()
        );
        return;
    }

    let relay = LocalRelay::start().await;
    let proxy = LocalProxy::start(
        ProxyBehavior::RejectRawResponse("HTTP/1.1 502 Bad Gateway\r\n\r\n".into()),
        None,
    )
    .await;

    let exe = std::env::current_exe().unwrap();
    let proxy_url = format!("http://{}", proxy.addr);
    let http_url = format!("http://{}", relay.plain_addr);
    let ws_url = format!("ws://{}", relay.plain_addr);
    let relay_pub_json = serde_json::to_string(&relay.relay_pub).unwrap();
    let admin_id_json = serde_json::to_string(&relay.admin_id).unwrap();
    let output = tokio::task::spawn_blocking(move || {
        std::process::Command::new(exe)
            .args([
                "--exact",
                "client_new_direct_bypasses_proxy_without_no_proxy",
                "--nocapture",
            ])
            .env("HTTP_PROXY", &proxy_url)
            .env("http_proxy", &proxy_url)
            .env("HTTPS_PROXY", &proxy_url)
            .env("https_proxy", &proxy_url)
            .env("ALL_PROXY", &proxy_url)
            .env("all_proxy", &proxy_url)
            .env_remove("NO_PROXY")
            .env_remove("no_proxy")
            .env("__HORON_TEST_DIRECT_HTTP", &http_url)
            .env("__HORON_TEST_DIRECT_WS", &ws_url)
            .env("__HORON_TEST_DIRECT_PUB", &relay_pub_json)
            .env("__HORON_TEST_DIRECT_ID", &admin_id_json)
            .output()
            .unwrap()
    })
    .await
    .unwrap();

    assert!(
        output.status.success(),
        "child process failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        proxy.hits(),
        0,
        "Client::new_direct must never contact proxy"
    );

    drop(proxy);
    relay.shutdown().await;
}

#[tokio::test]
async fn gzip_http_response_decodes_cleanly() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let gz_body = gzip_stored(br#"{"ok":true,"draining":false,"version":"0.1.2"}"#);

    let server = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut req = [0u8; 1024];
            let _ = stream.read(&mut req).await;
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                gz_body.len()
            );
            let _ = stream.write_all(header.as_bytes()).await;
            let _ = stream.write_all(&gz_body).await;
            let _ = stream.flush().await;
        }
    });

    let client = net::http_client_builder_with(&CaEnv::default(), &ProxyEnv::default())
        .unwrap()
        .build()
        .unwrap();
    let body = client
        .get(format!("http://{addr}/health"))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["draining"], false);
    assert_eq!(parsed["version"], "0.1.2");

    let _ = server.await;
}

// ============================================================================
// Security & adversarial failure tests
// ============================================================================

#[tokio::test]
async fn security_untrusted_ca_fails_closed_for_https_and_wss() {
    let pki = EphemeralPki::generate();
    let relay = LocalRelay::start().await;
    let tls = TlsFrontend::start(
        relay.plain_addr,
        EphemeralPki::server_acceptor(&pki.leaf_der, &pki.leaf_pkcs8),
    )
    .await;

    for scheme in ["https", "wss"] {
        let client = Client::new_with_env(
            Endpoint {
                url: format!("{scheme}://127.0.0.1:{}", tls.addr.port()),
                relay: relay.relay_pub.clone(),
            },
            "admin".into(),
            clone_identity(&relay.admin_id),
            CaEnv::default(),
            ProxyEnv::default(),
        )
        .unwrap();
        let err = client
            .call(Action::Status { room: None })
            .await
            .expect_err("untrusted custom CA must be rejected");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("UnknownIssuer") || msg.contains("invalid peer certificate"),
            "{scheme} untrusted CA error should indicate certificate rejection, got: {msg}"
        );
    }

    drop(tls);
    relay.shutdown().await;
}

#[tokio::test]
async fn security_wrong_hostname_leaf_cert_fails_closed_for_https_and_wss() {
    let pki = EphemeralPki::generate();
    let relay = LocalRelay::start().await;
    let tls = TlsFrontend::start(
        relay.plain_addr,
        EphemeralPki::server_acceptor(&pki.wrong_host_der, &pki.wrong_host_pkcs8),
    )
    .await;

    let ca_dir = tempfile::tempdir().unwrap();
    let ca_file = ca_dir.path().join("ca.pem");
    std::fs::write(&ca_file, &pki.ca_pem).unwrap();
    let ca_env = CaEnv {
        ssl_cert_file: Some(ca_file),
        ..CaEnv::default()
    };

    for scheme in ["https", "wss"] {
        let client = Client::new_with_env(
            Endpoint {
                url: format!("{scheme}://127.0.0.1:{}", tls.addr.port()),
                relay: relay.relay_pub.clone(),
            },
            "admin".into(),
            clone_identity(&relay.admin_id),
            ca_env.clone(),
            ProxyEnv::default(),
        )
        .unwrap();
        let err = client
            .call(Action::Status { room: None })
            .await
            .expect_err("trusted CA with wrong-hostname leaf cert must be rejected");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("NotValidForName") || msg.contains("invalid peer certificate"),
            "{scheme} wrong hostname error should indicate hostname mismatch, got: {msg}"
        );
    }

    drop(tls);
    relay.shutdown().await;
}

#[test]
fn security_malformed_and_oversized_ca_configs_fail_closed() {
    let dir = tempfile::tempdir().unwrap();

    // Nonexistent explicit CA file.
    let missing_file = dir.path().join("does-not-exist.pem");
    let err = net::http_client_builder_with(
        &CaEnv {
            ssl_cert_file: Some(missing_file),
            ..CaEnv::default()
        },
        &ProxyEnv::default(),
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains("SSL_CERT_FILE"));

    // Oversized explicit CA file (> 4 MiB).
    let huge_file = dir.path().join("oversized.pem");
    std::fs::write(&huge_file, vec![b'A'; net::MAX_CA_FILE_BYTES + 1]).unwrap();
    let err = net::http_client_builder_with(
        &CaEnv {
            ssl_cert_file: Some(huge_file),
            ..CaEnv::default()
        },
        &ProxyEnv::default(),
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains("exceeds maximum size"));

    // Empty / non-PEM explicit CA file yields 0 valid PEM certs.
    let empty_pem = dir.path().join("not-a-cert.pem");
    std::fs::write(&empty_pem, b"not a pem certificate\n").unwrap();
    let err = net::http_client_builder_with(
        &CaEnv {
            requests_ca_bundle: Some(empty_pem.clone()),
            ..CaEnv::default()
        },
        &ProxyEnv::default(),
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains("no valid PEM certificates"));

    // Directory passed as explicit CA file fails closed.
    let err = net::http_client_builder_with(
        &CaEnv {
            curl_ca_bundle: Some(dir.path().to_path_buf()),
            ..CaEnv::default()
        },
        &ProxyEnv::default(),
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains("regular file"));

    // Nonexistent SSL_CERT_DIR and file passed as SSL_CERT_DIR fail closed.
    let err = net::http_client_builder_with(
        &CaEnv {
            ssl_cert_dir: Some(dir.path().join("missing-dir").into_os_string()),
            ..CaEnv::default()
        },
        &ProxyEnv::default(),
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains("SSL_CERT_DIR"));

    let err = net::http_client_builder_with(
        &CaEnv {
            ssl_cert_dir: Some(empty_pem.into_os_string()),
            ..CaEnv::default()
        },
        &ProxyEnv::default(),
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains("not a directory"));
}

#[tokio::test]
async fn security_unsupported_proxy_scheme_fails_closed_without_direct_fallback() {
    let relay = LocalRelay::start().await;
    let secret_pass = "TOP_SECRET_SOCKS_PASS_7788";
    let socks_url = format!("socks5://user:{secret_pass}@127.0.0.1:1080");
    let proxy_env = ProxyEnv {
        http_proxy: Some(socks_url.clone()),
        https_proxy: Some(socks_url),
        all_proxy: None,
        no_proxy: None,
    };

    let builder_err = net::http_client_builder_with(&CaEnv::default(), &proxy_env).unwrap_err();
    let builder_msg = format!("{builder_err:#}");
    assert!(builder_msg.contains("unsupported proxy scheme"));
    assert!(
        !builder_msg.contains(secret_pass),
        "proxy scheme error leaked password: {builder_msg}"
    );

    // Must fail closed on both HTTP and WS instead of falling back directly to the live relay.
    for scheme in ["http", "ws"] {
        let err = Client::new_with_env(
            Endpoint {
                url: format!("{scheme}://{}", relay.plain_addr),
                relay: relay.relay_pub.clone(),
            },
            "admin".into(),
            clone_identity(&relay.admin_id),
            CaEnv::default(),
            proxy_env.clone(),
        )
        .err()
        .expect("socks5 proxy must fail closed without falling back to direct");
        let msg = format!("{err:#}");
        assert!(msg.contains("unsupported proxy scheme"));
        assert!(
            !msg.contains(secret_pass),
            "client init error leaked proxy password: {msg}"
        );
    }

    relay.shutdown().await;
}

#[tokio::test]
async fn security_proxy_connect_407_and_502_fail_closed_without_leaking_secrets() {
    let pki = EphemeralPki::generate();
    let relay = LocalRelay::start().await;
    let tls = TlsFrontend::start(
        relay.plain_addr,
        EphemeralPki::server_acceptor(&pki.leaf_der, &pki.leaf_pkcs8),
    )
    .await;

    let ca_dir = tempfile::tempdir().unwrap();
    let ca_file = ca_dir.path().join("ca.pem");
    std::fs::write(&ca_file, &pki.ca_pem).unwrap();
    let ca_env = CaEnv {
        ssl_cert_file: Some(ca_file),
        ..CaEnv::default()
    };

    let secret_pwd = "SUPER_SECRET_PROXY_PWD_991";
    let scenarios = [
        (
            407u16,
            "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"CORP-SECRET-REALM\"\r\nX-Leak-Header: DO-NOT-LEAK-407\r\n\r\nSECRET-407-BODY",
            &["CORP-SECRET-REALM", "DO-NOT-LEAK-407", "SECRET-407-BODY"][..],
        ),
        (
            502u16,
            "HTTP/1.1 502 Bad Gateway\r\nX-Internal-Node: DO-NOT-LEAK-502\r\n\r\nSECRET-502-BODY",
            &["DO-NOT-LEAK-502", "SECRET-502-BODY"][..],
        ),
    ];

    for (code, raw_resp, forbidden_tokens) in scenarios {
        let proxy =
            LocalProxy::start(ProxyBehavior::RejectRawResponse(raw_resp.into()), None).await;
        let proxy_env = ProxyEnv {
            http_proxy: None,
            https_proxy: Some(format!("http://alice:{secret_pwd}@{}", proxy.addr)),
            all_proxy: None,
            no_proxy: None,
        };

        // Check WSS CONNECT path.
        let wss = Client::new_with_env(
            Endpoint {
                url: format!("wss://127.0.0.1:{}", tls.addr.port()),
                relay: relay.relay_pub.clone(),
            },
            "admin".into(),
            clone_identity(&relay.admin_id),
            ca_env.clone(),
            proxy_env.clone(),
        )
        .unwrap();
        let wss_err = format!(
            "{:#}",
            wss.call(Action::Status { room: None })
                .await
                .expect_err("WSS proxy rejection must fail closed")
        );
        assert!(
            wss_err.contains(&code.to_string()),
            "WSS error should report status {code}, got: {wss_err}"
        );
        assert!(
            !wss_err.contains(secret_pwd),
            "WSS error leaked proxy password: {wss_err}"
        );
        for tok in forbidden_tokens {
            assert!(
                !wss_err.contains(tok),
                "WSS error leaked forbidden response token `{tok}`: {wss_err}"
            );
        }

        // Check HTTPS CONNECT path.
        let https = Client::new_with_env(
            Endpoint {
                url: format!("https://127.0.0.1:{}", tls.addr.port()),
                relay: relay.relay_pub.clone(),
            },
            "admin".into(),
            clone_identity(&relay.admin_id),
            ca_env.clone(),
            proxy_env,
        )
        .unwrap();
        let https_err = format!(
            "{:#}",
            https
                .call(Action::Status { room: None })
                .await
                .expect_err("HTTPS proxy rejection must fail closed")
        );
        assert!(
            !https_err.contains(secret_pwd),
            "HTTPS error leaked proxy password: {https_err}"
        );
        for tok in forbidden_tokens {
            assert!(
                !https_err.contains(tok),
                "HTTPS error leaked forbidden response token `{tok}`: {https_err}"
            );
        }

        assert!(proxy.hits() >= 2);
        drop(proxy);
    }

    drop(tls);
    relay.shutdown().await;
}

#[tokio::test]
async fn security_websocket_connect_rejects_crlf_host() {
    let err = net::connect_websocket(
        "ws://evil.example\r\nX-Injected: 1:80/v1/ws",
        WebSocketConfig::default(),
        &CaEnv::default(),
        &ProxyEnv {
            http_proxy: Some("http://127.0.0.1:1".into()),
            https_proxy: None,
            all_proxy: None,
            no_proxy: None,
        },
        Duration::from_secs(2),
    )
    .await
    .err()
    .expect("CRLF in WebSocket URL must be rejected");
    assert!(format!("{err:#}").contains("control characters"));
}

#[test]
fn round9_ca_pem_utf8_bom_and_no_proxy_wildcard_subdomains() {
    let pki = EphemeralPki::generate();
    let dir = tempfile::tempdir().unwrap();

    // R9B-4: Windows PowerShell/Notepad PEM files often start with a UTF-8 BOM (`\xEF\xBB\xBF`).
    // Both SSL_CERT_FILE and SSL_CERT_DIR must strip the BOM and load the first certificate.
    let mut bom_pem = b"\xEF\xBB\xBF".to_vec();
    bom_pem.extend_from_slice(pki.ca_pem.as_bytes());
    let bom_file = dir.path().join("bom-ca.pem");
    std::fs::write(&bom_file, &bom_pem).unwrap();
    let _ = net::http_client_builder_with(
        &CaEnv {
            ssl_cert_file: Some(bom_file),
            ..CaEnv::default()
        },
        &ProxyEnv::default(),
    )
    .expect("SSL_CERT_FILE with leading UTF-8 BOM must parse the first PEM certificate");

    let bom_dir = dir.path().join("ca-dir");
    std::fs::create_dir(&bom_dir).unwrap();
    std::fs::write(bom_dir.join("01-bom.pem"), &bom_pem).unwrap();
    let tls_cfg = net::build_tls_config(&CaEnv {
        ssl_cert_dir: Some(bom_dir.into_os_string()),
        ..CaEnv::default()
    })
    .expect("SSL_CERT_DIR with UTF-8 BOM PEM file must succeed");
    let _ = tls_cfg;

    // R9B-6: NO_PROXY `*.example.com` matches subdomains (and respects optional port) without
    // matching apex or unrelated suffix-colliding domains.
    let sub = reqwest::Url::parse("https://relay.corp.local/v1/rpc").unwrap();
    let deep = reqwest::Url::parse("wss://a.b.corp.local:8443/v1/events").unwrap();
    let apex = reqwest::Url::parse("https://corp.local/v1/rpc").unwrap();
    let spoof = reqwest::Url::parse("https://evilcorp.local/v1/rpc").unwrap();

    assert!(net::matches_no_proxy(&sub, "*.corp.local"));
    assert!(net::matches_no_proxy(&deep, "*.corp.local"));
    assert!(!net::matches_no_proxy(&apex, "*.corp.local"));
    assert!(!net::matches_no_proxy(&spoof, "*.corp.local"));
    assert!(net::matches_no_proxy(&deep, "*.corp.local:8443"));
    assert!(!net::matches_no_proxy(&sub, "*.corp.local:8443"));
}
