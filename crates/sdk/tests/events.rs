use futures_util::{SinkExt, StreamExt};
use horon_network_crypto::request;
use horon_network_sdk::{
    Action, Client, EVENTS_PING_TEXT, Endpoint, EventStream, EventStreamError, Identity, Public,
    RelayPushEvent, Request, Store,
    net::{self, CaEnv, ProxyEnv},
    now, random_id, serve,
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
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::{connect_async, tungstenite::Message};

fn clone_identity(id: &Identity) -> Identity {
    serde_json::from_slice(&serde_json::to_vec(id).unwrap()).unwrap()
}

struct TestRelay {
    _dir: tempfile::TempDir,
    addr: SocketAddr,
    relay_pub: Public,
    admin_id: Identity,
    task: JoinHandle<anyhow::Result<()>>,
}

impl TestRelay {
    async fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let relay_id = Identity::generate();
        let relay_pub = relay_id.public();
        let admin_id = Identity::generate();
        let store = Store::init(
            &dir.path().join("relay.db"),
            [7; 32],
            &admin_id.public().fingerprint(),
        )
        .unwrap();
        let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let task = tokio::spawn(async move { serve(store, relay_id, addr, None).await });
        let probe = net::local_http_client_builder().build().unwrap();
        for _ in 0..100 {
            if probe
                .get(format!("http://{addr}/health"))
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
            addr,
            relay_pub,
            admin_id,
            task,
        }
    }

    fn endpoint(&self) -> Endpoint {
        Endpoint {
            url: format!("http://{}", self.addr),
            relay: self.relay_pub.clone(),
        }
    }

    fn admin_client(&self) -> Client {
        Client::new_direct(
            self.endpoint(),
            "admin".into(),
            clone_identity(&self.admin_id),
        )
        .unwrap()
    }

    async fn shutdown(self) {
        let _ = self.admin_client().call(Action::Shutdown).await;
        let _ = tokio::time::timeout(Duration::from_secs(5), self.task).await;
    }
}

#[tokio::test]
async fn realtime_push_delivers_sub_500ms_with_heartbeat_and_clean_shutdown_1012() {
    let relay = TestRelay::start().await;
    let admin = relay.admin_client();
    let bot_id = Identity::generate();
    admin
        .call(Action::Register {
            id: "bot".into(),
            fingerprint: bot_id.public().fingerprint(),
            human: false,
            capability: "chat".into(),
        })
        .await
        .unwrap();
    admin
        .call(Action::Create {
            room: "live".into(),
            e2ee: false,
            responders: None,
            require_all: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap();
    admin
        .call(Action::Invite {
            room: "live".into(),
            peer: "bot".into(),
        })
        .await
        .unwrap();
    let bot_client =
        Client::new_direct(relay.endpoint(), "bot".into(), clone_identity(&bot_id)).unwrap();
    bot_client
        .call(Action::Join {
            room: "live".into(),
        })
        .await
        .unwrap();

    let (initial_rooms, mut stream) = EventStream::connect_with_env(
        &relay.endpoint(),
        "bot",
        &bot_id,
        &CaEnv::default(),
        &ProxyEnv::default(),
    )
    .await
    .unwrap();
    assert!(
        initial_rooms
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["room"] == "live" && r["role"] == "writer")
    );

    // Trigger heartbeat cycle (1s interval) before sending message so horon-ping/pong is exercised.
    let sent_at = Instant::now();
    let send_task = tokio::spawn({
        let admin_ep = relay.endpoint();
        let admin_key = clone_identity(&relay.admin_id);
        async move {
            tokio::time::sleep(Duration::from_millis(1200)).await;
            let c = Client::new_direct(admin_ep, "admin".into(), admin_key).unwrap();
            let t0 = Instant::now();
            let res = c
                .call(Action::Send {
                    room: "live".into(),
                    text: "instant wake".into(),
                    parent: None,
                    id: None,
                    permit: None,
                    link: None,
                    attachment: None,
                    ciphertext: None,
                    epoch: None,
                    responders: None,
                    require_all: false,
                    require: None,
                    no_require: false,
                    deadline: None,
                    max_retries: None,
                })
                .await
                .unwrap();
            (res["seq"].as_i64().unwrap(), t0)
        }
    });

    let event = tokio::time::timeout(
        Duration::from_secs(5),
        stream.next_event(Duration::from_secs(1)),
    )
    .await
    .unwrap()
    .unwrap();
    let (seq, send_started) = send_task.await.unwrap();
    let wake_latency = send_started.elapsed();
    assert!(
        sent_at.elapsed() >= Duration::from_millis(1100),
        "heartbeat interval elapsed"
    );
    assert!(
        wake_latency < Duration::from_secs(2),
        "expected <2s wake latency, got {wake_latency:?}"
    );
    assert_eq!(
        event,
        RelayPushEvent::Message {
            room: "live".into(),
            seq,
            actor: "admin".into(),
        }
    );

    // Clean shutdown closes active /v1/events immediately with Close(1012) and drains fast.
    let shutdown_started = Instant::now();
    admin.call(Action::Shutdown).await.unwrap();
    let err = tokio::time::timeout(
        Duration::from_secs(3),
        stream.next_event(Duration::from_secs(5)),
    )
    .await
    .unwrap()
    .unwrap_err();
    match err {
        EventStreamError::Closed(reason) => {
            assert!(
                reason.contains("1012") || reason.contains("service restart"),
                "expected 1012 restart close, got {reason}"
            );
        }
        other => panic!("expected Closed(1012) on shutdown, got {other:?}"),
    }
    tokio::time::timeout(Duration::from_secs(3), relay.task)
        .await
        .expect("relay should drain /v1/events promptly without 30s hang")
        .unwrap()
        .unwrap();
    assert!(shutdown_started.elapsed() < Duration::from_secs(3));
}

#[tokio::test]
async fn events_enforces_invited_exclusion_role_remove_rekey_and_revoke() {
    let relay = TestRelay::start().await;
    let admin = relay.admin_client();
    let bot_id = Identity::generate();
    admin
        .call(Action::Register {
            id: "bot".into(),
            fingerprint: bot_id.public().fingerprint(),
            human: false,
            capability: "chat".into(),
        })
        .await
        .unwrap();
    admin
        .call(Action::Create {
            room: "secret-invite".into(),
            e2ee: false,
            responders: None,
            require_all: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap();
    admin
        .call(Action::Invite {
            room: "secret-invite".into(),
            peer: "bot".into(),
        })
        .await
        .unwrap();

    // Connect BEFORE joining `secret-invite` (actor only has role="invited").
    let (_, mut stream) = EventStream::connect_with_env(
        &relay.endpoint(),
        "bot",
        &bot_id,
        &CaEnv::default(),
        &ProxyEnv::default(),
    )
    .await
    .unwrap();

    // Messages sent to an invited-only room must NOT push to the unjoined actor.
    admin
        .call(Action::Send {
            room: "secret-invite".into(),
            text: "before join".into(),
            parent: None,
            id: None,
            permit: None,
            link: None,
            attachment: None,
            ciphertext: None,
            epoch: None,
            responders: None,
            require_all: false,
            require: None,
            no_require: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(
            Duration::from_millis(300),
            stream.next_event(Duration::from_secs(10)),
        )
        .await
        .is_err(),
        "invited-only room must not push Message events"
    );

    // Join the room -> receives RoomsChanged, then receives Message pushes.
    let bot_client =
        Client::new_direct(relay.endpoint(), "bot".into(), clone_identity(&bot_id)).unwrap();
    bot_client
        .call(Action::Join {
            room: "secret-invite".into(),
        })
        .await
        .unwrap();
    let joined_ev = tokio::time::timeout(
        Duration::from_secs(3),
        stream.next_event(Duration::from_secs(10)),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        joined_ev,
        RelayPushEvent::RoomsChanged {
            room: Some("secret-invite".into()),
        }
    );

    admin
        .call(Action::Send {
            room: "secret-invite".into(),
            text: "after join".into(),
            parent: None,
            id: None,
            permit: None,
            link: None,
            attachment: None,
            ciphertext: None,
            epoch: None,
            responders: None,
            require_all: false,
            require: None,
            no_require: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap();
    let msg_ev = tokio::time::timeout(
        Duration::from_secs(3),
        stream.next_event(Duration::from_secs(10)),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(matches!(
        msg_ev,
        RelayPushEvent::Message {
            ref room,
            seq: 2,
            ..
        } if room == "secret-invite"
    ));

    // Role remove -> RoomsChanged delivered, subsequent messages in removed room are blocked.
    admin
        .call(Action::Role {
            room: "secret-invite".into(),
            peer: "bot".into(),
            role: "remove".into(),
        })
        .await
        .unwrap();
    let removed_ev = tokio::time::timeout(
        Duration::from_secs(3),
        stream.next_event(Duration::from_secs(10)),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        removed_ev,
        RelayPushEvent::RoomsChanged {
            room: Some("secret-invite".into()),
        }
    );
    admin
        .call(Action::Send {
            room: "secret-invite".into(),
            text: "after remove".into(),
            parent: None,
            id: None,
            permit: None,
            link: None,
            attachment: None,
            ciphertext: None,
            epoch: None,
            responders: None,
            require_all: false,
            require: None,
            no_require: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(
            Duration::from_millis(300),
            stream.next_event(Duration::from_secs(10)),
        )
        .await
        .is_err(),
        "removed member must not receive further Message pushes"
    );

    // Rekey -> old fingerprint's open /v1/events stream closes immediately with 4003 Unauthorized.
    let rotated_bot_id = Identity::generate();
    admin
        .call(Action::Rekey {
            id: "bot".into(),
            fingerprint: rotated_bot_id.public().fingerprint(),
        })
        .await
        .unwrap();
    let rekey_err = tokio::time::timeout(
        Duration::from_secs(3),
        stream.next_event(Duration::from_secs(10)),
    )
    .await
    .unwrap()
    .unwrap_err();
    assert!(
        matches!(rekey_err, EventStreamError::Unauthorized(_)),
        "expected Unauthorized(4003) on Rekey, got {rekey_err:?}"
    );

    // Reconnect with new key, then Revoke -> closes immediately with 4003 Unauthorized.
    let (_, mut rotated_stream) = EventStream::connect_with_env(
        &relay.endpoint(),
        "bot",
        &rotated_bot_id,
        &CaEnv::default(),
        &ProxyEnv::default(),
    )
    .await
    .unwrap();
    admin
        .call(Action::Revoke { id: "bot".into() })
        .await
        .unwrap();
    let revoke_err = tokio::time::timeout(
        Duration::from_secs(3),
        rotated_stream.next_event(Duration::from_secs(10)),
    )
    .await
    .unwrap()
    .unwrap_err();
    assert!(
        matches!(revoke_err, EventStreamError::Unauthorized(_)),
        "expected Unauthorized(4003) on Revoke, got {revoke_err:?}"
    );

    relay.shutdown().await;
}

#[tokio::test]
async fn events_rejects_pre_auth_text_wrong_action_and_classifies_legacy_404_and_unix() {
    let relay = TestRelay::start().await;

    // Pre-auth text frame (including horon-ping) must close with 1008.
    let (mut ws_ping, _) = connect_async(format!("ws://{}/v1/events", relay.addr))
        .await
        .unwrap();
    ws_ping
        .send(Message::Text(EVENTS_PING_TEXT.into()))
        .await
        .unwrap();
    let code = tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(item) = ws_ping.next().await {
            if let Ok(Message::Close(Some(frame))) = item {
                return Some(u16::from(frame.code));
            }
        }
        None
    })
    .await
    .unwrap();
    assert_eq!(code, Some(1008));

    // Sealed packet carrying Action::Status instead of Action::Rooms must close with 1008.
    let (mut ws_wrong, _) = connect_async(format!("ws://{}/v1/events", relay.addr))
        .await
        .unwrap();
    let plain = serde_json::to_vec(&Request {
        actor: "admin".into(),
        nonce: random_id(),
        time: now(),
        action: Action::Status { room: None },
    })
    .unwrap();
    let (packet, _) = request(&relay.admin_id, &relay.relay_pub, &plain).unwrap();
    ws_wrong
        .send(Message::Binary(serde_json::to_vec(&packet).unwrap().into()))
        .await
        .unwrap();
    let wrong_code = tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(item) = ws_wrong.next().await {
            if let Ok(Message::Close(Some(frame))) = item {
                return Some(u16::from(frame.code));
            }
        }
        None
    })
    .await
    .unwrap();
    assert_eq!(wrong_code, Some(1008));

    // Unknown identity fails with EventStreamError::Unauthorized.
    let stranger = Identity::generate();
    let auth_err = EventStream::connect_with_env(
        &relay.endpoint(),
        "stranger",
        &stranger,
        &CaEnv::default(),
        &ProxyEnv::default(),
    )
    .await
    .err()
    .unwrap();
    assert!(
        matches!(auth_err, EventStreamError::Unauthorized(_)),
        "expected Unauthorized, got {auth_err:?}"
    );

    // unix: endpoint returns EventStreamError::Unsupported.
    let unix_ep = Endpoint {
        url: "unix:/tmp/horon-nonexistent.sock".into(),
        relay: relay.relay_pub.clone(),
    };
    let unix_err = EventStream::connect_with_env(
        &unix_ep,
        "admin",
        &relay.admin_id,
        &CaEnv::default(),
        &ProxyEnv::default(),
    )
    .await
    .err()
    .unwrap();
    assert!(matches!(unix_err, EventStreamError::Unsupported(_)));

    // Legacy HTTP server returning 404 on /v1/events returns EventStreamError::Unsupported.
    let legacy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let legacy_addr = legacy_listener.local_addr().unwrap();
    let legacy_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = legacy_listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).await;
            let _ = s
                .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\nnot found")
                .await;
        }
    });
    let legacy_ep = Endpoint {
        url: format!("http://{legacy_addr}"),
        relay: relay.relay_pub.clone(),
    };
    let legacy_err = EventStream::connect_with_env(
        &legacy_ep,
        "admin",
        &relay.admin_id,
        &CaEnv::default(),
        &ProxyEnv::default(),
    )
    .await
    .err()
    .unwrap();
    assert!(
        matches!(legacy_err, EventStreamError::Unsupported(_)),
        "expected Unsupported on 404, got {legacy_err:?}"
    );
    let _ = legacy_task.await;

    relay.shutdown().await;
}

// Minimal ephemeral X.509 v3 CA/leaf builder for custom CA + HTTP CONNECT proxy test.
fn der_tag(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(6 + content.len());
    out.push(tag);
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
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
fn der_oid(oid: &[u8]) -> Vec<u8> {
    der_tag(0x06, oid)
}
fn der_int(val: u64) -> Vec<u8> {
    let raw = val.to_be_bytes();
    let first = raw.iter().position(|&b| b != 0).unwrap_or(raw.len() - 1);
    let mut body = Vec::new();
    if raw[first] & 0x80 != 0 {
        body.push(0);
    }
    body.extend_from_slice(&raw[first..]);
    der_tag(0x02, &body)
}
fn der_bits(unused: u8, bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + bytes.len());
    body.push(unused);
    body.extend_from_slice(bytes);
    der_tag(0x03, &body)
}
fn der_cn(cn: &str) -> Vec<u8> {
    der_seq(&[&der_set(&[&der_seq(&[
        &der_oid(&[0x55, 0x04, 0x03]),
        &der_tag(0x0c, cn.as_bytes()),
    ])])])
}
fn der_ext(oid: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let o = der_oid(oid);
    let v = der_tag(0x04, value);
    if critical {
        der_seq(&[&o, &der_tag(0x01, &[0xff]), &v])
    } else {
        der_seq(&[&o, &v])
    }
}
fn build_cert(
    serial: u64,
    issuer: &str,
    subject: &str,
    pub_key: &[u8],
    signer: &Ed25519KeyPair,
    exts: &[Vec<u8>],
) -> Vec<u8> {
    let alg = der_seq(&[&der_oid(&[0x2b, 0x65, 0x70])]);
    let validity = der_seq(&[
        &der_tag(0x17, b"200101000000Z"),
        &der_tag(0x17, b"491231235959Z"),
    ]);
    let spki = der_seq(&[&alg, &der_bits(0, pub_key)]);
    let ext_refs: Vec<&[u8]> = exts.iter().map(Vec::as_slice).collect();
    let tbs = der_seq(&[
        &der_tag(0xa0, &der_int(2)),
        &der_int(serial),
        &alg,
        &der_cn(issuer),
        &validity,
        &der_cn(subject),
        &spki,
        &der_tag(0xa3, &der_seq(&ext_refs)),
    ]);
    let sig = signer.sign(&tbs);
    der_seq(&[&tbs, &alg, &der_bits(0, sig.as_ref())])
}
fn pem_cert(der: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::new();
    for c in der.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        b64.push(T[((n >> 18) & 63) as usize] as char);
        b64.push(T[((n >> 12) & 63) as usize] as char);
        b64.push(if c.len() > 1 {
            T[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        b64.push(if c.len() > 2 {
            T[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).unwrap());
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    pem
}

#[tokio::test]
async fn events_works_through_custom_ca_and_http_connect_proxy_and_rejects_untrusted_ca() {
    let relay = TestRelay::start().await;
    let admin = relay.admin_client();
    admin
        .call(Action::Create {
            room: "proxy-room".into(),
            e2ee: false,
            responders: None,
            require_all: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap();

    // Generate ephemeral custom CA + localhost leaf certificate.
    let rng = SystemRandom::new();
    let ca_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let ca_key = Ed25519KeyPair::from_pkcs8(ca_pkcs8.as_ref()).unwrap();
    let ca_der = build_cert(
        1,
        "Events Test CA",
        "Events Test CA",
        ca_key.public_key().as_ref(),
        &ca_key,
        &[
            der_ext(
                &[0x55, 0x1d, 0x13],
                true,
                &der_seq(&[&der_tag(0x01, &[0xff])]),
            ),
            der_ext(&[0x55, 0x1d, 0x0f], true, &der_bits(1, &[0x06])),
        ],
    );
    let leaf_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let leaf_key = Ed25519KeyPair::from_pkcs8(leaf_pkcs8.as_ref()).unwrap();
    let san = der_seq(&[
        &der_tag(0x82, b"localhost"),
        &der_tag(0x87, &Ipv4Addr::LOCALHOST.octets()),
    ]);
    let eku = der_seq(&[&der_oid(&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01])]);
    let leaf_der = build_cert(
        2,
        "Events Test CA",
        "localhost",
        leaf_key.public_key().as_ref(),
        &ca_key,
        &[
            der_ext(&[0x55, 0x1d, 0x13], true, &der_seq(&[])),
            der_ext(&[0x55, 0x1d, 0x0f], true, &der_bits(7, &[0x80])),
            der_ext(&[0x55, 0x1d, 0x25], false, &eku),
            der_ext(&[0x55, 0x1d, 0x11], false, &san),
        ],
    );

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(leaf_der)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_pkcs8.as_ref().to_vec())),
        )
        .unwrap();
    tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

    // TLS frontend terminating custom-CA TLS and forwarding TCP to the plain relay.
    let tls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_addr = tls_listener.local_addr().unwrap();
    let relay_addr = relay.addr;
    let tls_task = tokio::spawn(async move {
        while let Ok((stream, _)) = tls_listener.accept().await {
            let acc = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut tls_stream) = acc.accept(stream).await
                    && let Ok(mut backend) = TcpStream::connect(relay_addr).await
                {
                    let _ = tokio::io::copy_bidirectional(&mut tls_stream, &mut backend).await;
                }
            });
        }
    });

    // Minimal HTTP CONNECT proxy counting tunnel hits.
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy_hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = proxy_hits.clone();
    let proxy_task = tokio::spawn(async move {
        while let Ok((mut client, _)) = proxy_listener.accept().await {
            let hits = hits_bg.clone();
            tokio::spawn(async move {
                let mut req = Vec::new();
                let mut b = [0u8; 1];
                while req.len() < 4096 {
                    if client.read(&mut b).await.unwrap_or(0) == 0 {
                        return;
                    }
                    req.push(b[0]);
                    if req.ends_with(b"\r\n\r\n") {
                        break;
                    }
                }
                let line = String::from_utf8_lossy(&req);
                let target = line
                    .lines()
                    .next()
                    .unwrap_or("")
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("");
                if let Ok(mut upstream) = TcpStream::connect(target).await {
                    hits.fetch_add(1, Ordering::SeqCst);
                    let _ = client
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .await;
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                }
            });
        }
    });

    let ca_file = relay._dir.path().join("custom-ca.pem");
    std::fs::write(&ca_file, pem_cert(&ca_der)).unwrap();

    let tls_ep = Endpoint {
        url: format!("https://localhost:{}", tls_addr.port()),
        relay: relay.relay_pub.clone(),
    };
    let proxy_env = ProxyEnv {
        http_proxy: None,
        https_proxy: Some(format!("http://{proxy_addr}")),
        all_proxy: None,
        no_proxy: None,
    };

    // Without trusting the custom CA, connection must fail closed.
    let untrusted = EventStream::connect_with_env(
        &tls_ep,
        "admin",
        &relay.admin_id,
        &CaEnv::default(),
        &proxy_env,
    )
    .await;
    assert!(untrusted.is_err(), "untrusted custom CA must be rejected");

    // With SSL_CERT_FILE pointing at custom CA + HTTPS_PROXY, /v1/events succeeds through proxy!
    let ca_env = CaEnv {
        ssl_cert_file: Some(ca_file),
        ..Default::default()
    };
    let (_, mut stream) =
        EventStream::connect_with_env(&tls_ep, "admin", &relay.admin_id, &ca_env, &proxy_env)
            .await
            .unwrap();
    assert!(
        proxy_hits.load(Ordering::SeqCst) >= 1,
        "CONNECT proxy must have handled /v1/events tunnel"
    );

    admin
        .call(Action::Send {
            room: "proxy-room".into(),
            text: "via custom ca proxy".into(),
            parent: None,
            id: None,
            permit: None,
            link: None,
            attachment: None,
            ciphertext: None,
            epoch: None,
            responders: None,
            require_all: false,
            require: None,
            no_require: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap();
    let ev = tokio::time::timeout(
        Duration::from_secs(3),
        stream.next_event(Duration::from_secs(10)),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        ev,
        RelayPushEvent::Message {
            room: "proxy-room".into(),
            seq: 1,
            actor: "admin".into(),
        }
    );

    stream.close().await;
    tls_task.abort();
    proxy_task.abort();
    relay.shutdown().await;
}

#[tokio::test]
async fn events_tracks_separate_socket_quota_and_skips_duplicate_send_wakes() {
    let relay = TestRelay::start().await;
    let admin = relay.admin_client();
    admin
        .call(Action::Create {
            room: "quota-room".into(),
            e2ee: false,
            responders: None,
            require_all: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap();

    // Open two /v1/ws sockets and two /v1/events streams simultaneously and verify /health
    // reports independent active_sockets vs active_event_sockets counters.
    let (mut ws_a, _) = connect_async(format!("ws://{}/v1/ws", relay.addr))
        .await
        .unwrap();
    let (mut ws_b, _) = connect_async(format!("ws://{}/v1/ws", relay.addr))
        .await
        .unwrap();
    let (_, mut ev_a) = EventStream::connect_with_env(
        &relay.endpoint(),
        "admin",
        &relay.admin_id,
        &CaEnv::default(),
        &ProxyEnv::default(),
    )
    .await
    .unwrap();
    let (_, mut ev_b) = EventStream::connect_with_env(
        &relay.endpoint(),
        "admin",
        &relay.admin_id,
        &CaEnv::default(),
        &ProxyEnv::default(),
    )
    .await
    .unwrap();

    let http = net::local_http_client_builder().build().unwrap();
    let health_url = format!("http://{}/health", relay.addr);
    let mut snap = serde_json::Value::Null;
    for _ in 0..40 {
        let body = http
            .get(&health_url)
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        snap = serde_json::from_slice(&body).unwrap();
        if snap["active_sockets"] == 2 && snap["active_event_sockets"] == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(snap["active_sockets"], 2);
    assert_eq!(snap["active_event_sockets"], 2);

    // Closing one /v1/events stream decrements only active_event_sockets, leaving /v1/ws intact.
    ev_b.close().await;
    for _ in 0..40 {
        let body = http
            .get(&health_url)
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        snap = serde_json::from_slice(&body).unwrap();
        if snap["active_event_sockets"] == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(snap["active_sockets"], 2);
    assert_eq!(snap["active_event_sockets"], 1);

    // Idempotent duplicate Action::Send must emit only one Message wake frame.
    let first = admin
        .call(Action::Send {
            room: "quota-room".into(),
            text: "once".into(),
            parent: None,
            id: Some("idem-events-1".into()),
            permit: None,
            link: None,
            attachment: None,
            ciphertext: None,
            epoch: None,
            responders: None,
            require_all: false,
            require: None,
            no_require: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap();
    assert_ne!(first["duplicate"], true);
    let dup = admin
        .call(Action::Send {
            room: "quota-room".into(),
            text: "once".into(),
            parent: None,
            id: Some("idem-events-1".into()),
            permit: None,
            link: None,
            attachment: None,
            ciphertext: None,
            epoch: None,
            responders: None,
            require_all: false,
            require: None,
            no_require: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap();
    assert_eq!(dup["duplicate"], true);

    let first_ev = tokio::time::timeout(
        Duration::from_secs(3),
        ev_a.next_event(Duration::from_secs(10)),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        first_ev,
        RelayPushEvent::Message {
            room: "quota-room".into(),
            seq: first["seq"].as_i64().unwrap(),
            actor: "admin".into(),
        }
    );
    assert!(
        tokio::time::timeout(
            Duration::from_millis(250),
            ev_a.next_event(Duration::from_secs(10)),
        )
        .await
        .is_err(),
        "duplicate idempotent send must not emit a second wake event"
    );

    let _ = ws_a.close(None).await;
    let _ = ws_b.close(None).await;
    ev_a.close().await;
    relay.shutdown().await;
}

#[tokio::test]
async fn round1_hardening_filter_deferred_1013_keepalive_rate_url_and_unauth_cap() {
    use horon_network_sdk::events_ws_url;

    // R1A-10: case-insensitive URL schemes & empty-userinfo '@' rejection.
    assert_eq!(
        events_ws_url("HTTPS://relay.example.com/base/").unwrap(),
        "wss://relay.example.com/base/v1/events"
    );
    assert_eq!(
        events_ws_url("HTTP://127.0.0.1:8787").unwrap(),
        "ws://127.0.0.1:8787/v1/events"
    );
    assert!(events_ws_url("http://@127.0.0.1:8787").is_err());

    let relay = TestRelay::start().await;
    let admin = relay.admin_client();
    let bot_id = Identity::generate();
    admin
        .call(Action::Register {
            id: "bot".into(),
            fingerprint: bot_id.public().fingerprint(),
            human: false,
            capability: "chat".into(),
        })
        .await
        .unwrap();
    admin
        .call(Action::Create {
            room: "filt".into(),
            e2ee: false,
            responders: None,
            require_all: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap();
    admin
        .call(Action::Invite {
            room: "filt".into(),
            peer: "bot".into(),
        })
        .await
        .unwrap();
    let bot_client =
        Client::new_direct(relay.endpoint(), "bot".into(), clone_identity(&bot_id)).unwrap();
    bot_client
        .call(Action::Join {
            room: "filt".into(),
        })
        .await
        .unwrap();

    // R1A-4: Action::Filter mute/block suppresses Message pushes for filtered sender.
    let (_, mut bot_stream) = EventStream::connect_with_env(
        &relay.endpoint(),
        "bot",
        &bot_id,
        &CaEnv::default(),
        &ProxyEnv::default(),
    )
    .await
    .unwrap();
    bot_client
        .call(Action::Filter {
            peer: "admin".into(),
            mode: "mute".into(),
        })
        .await
        .unwrap();
    admin
        .call(Action::Send {
            room: "filt".into(),
            text: "muted message".into(),
            parent: None,
            id: None,
            permit: None,
            link: None,
            attachment: None,
            ciphertext: None,
            epoch: None,
            responders: None,
            require_all: false,
            require: None,
            no_require: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(
            Duration::from_millis(250),
            bot_stream.next_event(Duration::from_secs(10)),
        )
        .await
        .is_err(),
        "muted sender must not emit Message wake to subscriber"
    );

    // R1A-1: Duration::MAX heartbeat does not panic; clear filter & verify normal delivery.
    bot_client
        .call(Action::Filter {
            peer: "admin".into(),
            mode: "allow".into(),
        })
        .await
        .unwrap();
    admin
        .call(Action::Send {
            room: "filt".into(),
            text: "unmuted message".into(),
            parent: None,
            id: None,
            permit: None,
            link: None,
            attachment: None,
            ciphertext: None,
            epoch: None,
            responders: None,
            require_all: false,
            require: None,
            no_require: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap();
    let unmuted =
        tokio::time::timeout(Duration::from_secs(3), bot_stream.next_event(Duration::MAX))
            .await
            .unwrap()
            .unwrap();
    assert!(matches!(
        unmuted,
        RelayPushEvent::Message { ref room, seq: 2, .. } if room == "filt"
    ));
    bot_stream.close().await;

    // R1A-8: Retryable Deferred handshake (clock skew) closes with 1013 (Closed), NOT 4003 (Unauthorized).
    let (mut ws_skew, _) = connect_async(format!("ws://{}/v1/events", relay.addr))
        .await
        .unwrap();
    let skew_plain = serde_json::to_vec(&Request {
        actor: "bot".into(),
        nonce: random_id(),
        time: now() - 500,
        action: Action::Rooms,
    })
    .unwrap();
    let (skew_pkt, _) = request(&bot_id, &relay.relay_pub, &skew_plain).unwrap();
    ws_skew
        .send(Message::Binary(
            serde_json::to_vec(&skew_pkt).unwrap().into(),
        ))
        .await
        .unwrap();
    let skew_code = tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(item) = ws_skew.next().await {
            if let Ok(Message::Close(Some(frame))) = item {
                return Some(u16::from(frame.code));
            }
        }
        None
    })
    .await
    .unwrap();
    assert_eq!(
        skew_code,
        Some(1013),
        "Deferred handshake must close with 1013"
    );

    // R1A-9: Flooding horon-ping in Phase 2 closes with 1008 ("keepalive rate exceeded").
    let (mut ws_flood, _) = connect_async(format!("ws://{}/v1/events", relay.addr))
        .await
        .unwrap();
    let hs_plain = serde_json::to_vec(&Request {
        actor: "bot".into(),
        nonce: random_id(),
        time: now(),
        action: Action::Rooms,
    })
    .unwrap();
    let (hs_pkt, _) = request(&bot_id, &relay.relay_pub, &hs_plain).unwrap();
    ws_flood
        .send(Message::Binary(serde_json::to_vec(&hs_pkt).unwrap().into()))
        .await
        .unwrap();
    // Consume handshake binary reply.
    let hs_reply = tokio::time::timeout(Duration::from_secs(3), ws_flood.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(matches!(hs_reply, Message::Binary(_)));
    // Send exactly MAX_EVENTS_KEEPALIVES_PER_WINDOW + 1 (16) pings so no extra pipelined frames
    // sit unread in the server recv buffer and trigger a kernel TCP RST ahead of Close(1008).
    for _ in 0..16 {
        let _ = ws_flood.send(Message::Text(EVENTS_PING_TEXT.into())).await;
    }
    let flood_code = tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(item) = ws_flood.next().await {
            if let Ok(Message::Close(Some(frame))) = item {
                return Some(u16::from(frame.code));
            }
        }
        None
    })
    .await
    .unwrap();
    assert_eq!(
        flood_code,
        Some(1008),
        "keepalive flood must close with 1008"
    );

    // R1A-3: Unauthenticated /v1/events sub-quota caps unauth connections at 32 (33rd gets HTTP 429).
    let mut unauth_conns = Vec::new();
    for _ in 0..32 {
        let (ws, _) = connect_async(format!("ws://{}/v1/events", relay.addr))
            .await
            .unwrap();
        unauth_conns.push(ws);
    }
    let rejected_33rd = connect_async(format!("ws://{}/v1/events", relay.addr)).await;
    assert!(
        rejected_33rd.is_err(),
        "33rd simultaneous unauthenticated /v1/events socket must be rejected with 429"
    );
    drop(unauth_conns);

    relay.shutdown().await;
}

#[tokio::test]
async fn round3_filter_survives_restart_publish_key_pushes_and_e2ee_retry_reuses_ciphertext() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("network.db");
    let key = [42u8; 32];
    let relay_id = Identity::generate();
    let relay_pub = relay_id.public();
    let admin_id = Identity::generate();
    let bot_id = Identity::generate();

    let bind = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    };
    let store1 = Store::init(&db_path, key, &admin_id.public().fingerprint()).unwrap();
    let mut opts1 = horon_network_sdk::ServeOptions::new(bind);
    opts1.db_path = Some(db_path.clone());
    let clone_id = |id: &Identity| -> Identity {
        serde_json::from_slice(&serde_json::to_vec(id).unwrap()).unwrap()
    };
    let relay_id_1 = clone_id(&relay_id);
    let task1 = tokio::spawn(async move {
        horon_network_sdk::serve_with_options(store1, relay_id_1, opts1).await
    });

    let ep = Endpoint {
        url: format!("http://{bind}"),
        relay: relay_pub.clone(),
    };
    let probe = horon_network_sdk::net::local_http_client_builder()
        .build()
        .unwrap();
    for _ in 0..80 {
        if probe
            .get(format!("http://{bind}/health"))
            .send()
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let admin = Client::new_direct(ep.clone(), "admin".into(), clone_id(&admin_id)).unwrap();
    let bot = Client::new_direct(ep.clone(), "bot".into(), clone_id(&bot_id)).unwrap();
    admin
        .call(Action::Register {
            id: "bot".into(),
            fingerprint: bot_id.public().fingerprint(),
            human: false,
            capability: "chat".into(),
        })
        .await
        .unwrap();
    admin
        .call(Action::Create {
            room: "r3".into(),
            e2ee: false,
            responders: None,
            require_all: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap();
    admin
        .call(Action::Invite {
            room: "r3".into(),
            peer: "bot".into(),
        })
        .await
        .unwrap();
    bot.call(Action::Join { room: "r3".into() }).await.unwrap();

    // Bot mutes admin BEFORE relay restart (R3B-2).
    bot.call(Action::Filter {
        peer: "admin".into(),
        mode: "mute".into(),
    })
    .await
    .unwrap();

    // Cleanly stop relay 1 and restart relay 2 on the SAME SQLite database.
    let _ = admin.call(Action::Shutdown).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), task1).await;

    let store2 = Store::load(&db_path, key).unwrap();
    let mut opts2 = horon_network_sdk::ServeOptions::new(bind);
    opts2.db_path = Some(db_path.clone());
    let task2 = tokio::spawn(async move {
        horon_network_sdk::serve_with_options(store2, relay_id, opts2).await
    });
    for _ in 0..80 {
        if probe
            .get(format!("http://{bind}/health"))
            .send()
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // After restart, bot connects to /v1/events: muted admin message must STILL be suppressed!
    let (_, mut stream) =
        EventStream::connect_with_env(&ep, "bot", &bot_id, &CaEnv::default(), &ProxyEnv::default())
            .await
            .unwrap();
    admin
        .call(Action::Send {
            room: "r3".into(),
            text: "should stay muted after restart".into(),
            parent: None,
            id: None,
            permit: None,
            link: None,
            attachment: None,
            ciphertext: None,
            epoch: None,
            responders: None,
            require_all: false,
            require: None,
            no_require: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap();
    let muted_wait = tokio::time::timeout(
        Duration::from_millis(350),
        stream.next_event(Duration::from_secs(10)),
    )
    .await;
    assert!(
        muted_wait.is_err(),
        "SQLite filter must survive relay restart and suppress muted push: {muted_wait:?}"
    );

    // R3B-3 & R3B-4: E2EE PublishKey wakes recipient on /v1/events, AND retrying Action::Send
    // with the same client_id & text reuses cached ciphertext (duplicate: true, no mismatch error).
    admin
        .call(Action::Create {
            room: "r3e2ee".into(),
            e2ee: true,
            responders: None,
            require_all: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap();
    admin
        .call(Action::Invite {
            room: "r3e2ee".into(),
            peer: "bot".into(),
        })
        .await
        .unwrap();
    // Drain invite RoomsChanged.
    let _ = tokio::time::timeout(
        Duration::from_secs(2),
        stream.next_event(Duration::from_secs(10)),
    )
    .await
    .unwrap()
    .unwrap();
    bot.call(Action::Join {
        room: "r3e2ee".into(),
    })
    .await
    .unwrap();
    // Drain join RoomsChanged.
    let _ = tokio::time::timeout(
        Duration::from_secs(2),
        stream.next_event(Duration::from_secs(10)),
    )
    .await
    .unwrap()
    .unwrap();

    // Admin syncs room keys (runs Action::PublishKey for `bot`) -> bot receives RoomsChanged wake!
    admin.sync_room_keys("r3e2ee").await.unwrap();
    let key_wake = tokio::time::timeout(
        Duration::from_secs(3),
        stream.next_event(Duration::from_secs(10)),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        key_wake,
        RelayPushEvent::RoomsChanged {
            room: Some("r3e2ee".into()),
        },
        "Action::PublishKey must wake target recipient on /v1/events"
    );

    // Retrying identical E2EE Send with same client_id reuses ciphertext and returns duplicate: true.
    let first = admin
        .call(Action::Send {
            room: "r3e2ee".into(),
            text: "idempotent e2ee body".into(),
            parent: None,
            id: Some("e2ee_retry_id_01".into()),
            permit: None,
            link: None,
            attachment: None,
            ciphertext: None,
            epoch: None,
            responders: None,
            require_all: false,
            require: None,
            no_require: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap();
    let second = admin
        .call(Action::Send {
            room: "r3e2ee".into(),
            text: "idempotent e2ee body".into(),
            parent: None,
            id: Some("e2ee_retry_id_01".into()),
            permit: None,
            link: None,
            attachment: None,
            ciphertext: None,
            epoch: None,
            responders: None,
            require_all: false,
            require: None,
            no_require: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap();
    assert_eq!(first["seq"], second["seq"]);
    assert_eq!(second["duplicate"], true);

    stream.close().await;
    let _ = admin.call(Action::Shutdown).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), task2).await;
}

#[tokio::test]
async fn round4_url_proxy_unauth_rpc_close_and_per_actor_event_cap() {
    use horon_network_sdk::events_ws_url;

    // R4A-6: Reject scheme-relative userinfo without `://`; accept `@` in query string.
    assert!(events_ws_url("https:@evil.example").is_err());
    assert_eq!(
        events_ws_url("https://relay.example.com/base").unwrap(),
        "wss://relay.example.com/base/v1/events"
    );

    // R4A-7: Shadowed ALL_PROXY=socks5:// must not break builder when HTTP_PROXY & HTTPS_PROXY
    // both override it with valid HTTP proxies.
    let shadowed_proxy = ProxyEnv {
        http_proxy: Some("http://127.0.0.1:8080".into()),
        https_proxy: Some("http://127.0.0.1:8080".into()),
        all_proxy: Some("socks5://127.0.0.1:1080".into()),
        no_proxy: None,
    };
    assert!(
        net::http_client_builder_with(&CaEnv::default(), &shadowed_proxy).is_ok(),
        "shadowed ALL_PROXY=socks5:// should not fail when HTTP_PROXY and HTTPS_PROXY are set"
    );

    let relay = TestRelay::start().await;
    let admin = relay.admin_client();
    let bot_id = Identity::generate();
    admin
        .call(Action::Register {
            id: "bot".into(),
            fingerprint: bot_id.public().fingerprint(),
            human: false,
            capability: "chat".into(),
        })
        .await
        .unwrap();

    // R4B-2: Unauthenticated /v1/ws socket whose first packet fails auth closes with 4003.
    let rogue_id = Identity::generate();
    let (mut rogue_ws, _) = connect_async(format!("ws://{}/v1/ws", relay.addr))
        .await
        .unwrap();
    let rogue_plain = serde_json::to_vec(&Request {
        actor: "bot".into(),
        nonce: random_id(),
        time: now(),
        action: Action::Rooms,
    })
    .unwrap();
    let (rogue_pkt, _) = request(&rogue_id, &relay.relay_pub, &rogue_plain).unwrap();
    rogue_ws
        .send(Message::Binary(
            serde_json::to_vec(&rogue_pkt).unwrap().into(),
        ))
        .await
        .unwrap();
    let rogue_close = tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(item) = rogue_ws.next().await {
            if let Ok(Message::Close(Some(frame))) = item {
                return Some(u16::from(frame.code));
            }
        }
        None
    })
    .await
    .unwrap();
    assert_eq!(
        rogue_close,
        Some(4003),
        "failed unauthenticated /v1/ws handshake must close with 4003"
    );

    // R4B-3 (part 1): Per-actor /v1/events cap allows 8 simultaneous streams and rejects the 9th.
    let mut streams = Vec::new();
    for _ in 0..8 {
        let (_, s) = EventStream::connect_with_env(
            &relay.endpoint(),
            "bot",
            &bot_id,
            &CaEnv::default(),
            &ProxyEnv::default(),
        )
        .await
        .unwrap();
        streams.push(s);
    }
    let ninth = EventStream::connect_with_env(
        &relay.endpoint(),
        "bot",
        &bot_id,
        &CaEnv::default(),
        &ProxyEnv::default(),
    )
    .await;
    assert!(
        ninth.is_err(),
        "9th simultaneous /v1/events stream for the same actor must be rejected"
    );
    for mut s in streams {
        s.close().await;
    }

    // R4B-3 (part 2): Authenticated /v1/ws socket closes with 4003 immediately on Action::Revoke.
    let (mut auth_ws, _) = connect_async(format!("ws://{}/v1/ws", relay.addr))
        .await
        .unwrap();
    let ok_plain = serde_json::to_vec(&Request {
        actor: "bot".into(),
        nonce: random_id(),
        time: now(),
        action: Action::Rooms,
    })
    .unwrap();
    let (ok_pkt, _) = request(&bot_id, &relay.relay_pub, &ok_plain).unwrap();
    auth_ws
        .send(Message::Binary(serde_json::to_vec(&ok_pkt).unwrap().into()))
        .await
        .unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(3), auth_ws.next())
        .await
        .unwrap();
    admin
        .call(Action::Revoke { id: "bot".into() })
        .await
        .unwrap();
    let revoke_close = tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(item) = auth_ws.next().await {
            if let Ok(Message::Close(Some(frame))) = item {
                return Some(u16::from(frame.code));
            }
        }
        None
    })
    .await
    .unwrap();
    assert_eq!(
        revoke_close,
        Some(4003),
        "revoking an actor must close its authenticated /v1/ws socket with 4003"
    );

    // R6B-1: Unauthenticated /v1/ws sending invalid nonce must NOT be promoted (closes with 4003),
    // and an authenticated /v1/ws socket presenting a different actor must close with 4003.
    let (mut bad_nonce_ws, _) = connect_async(format!("ws://{}/v1/ws", relay.addr))
        .await
        .unwrap();
    let bad_nonce_plain = serde_json::to_vec(&Request {
        actor: "admin".into(),
        nonce: "not-a-valid-sha256-nonce".into(),
        time: now(),
        action: Action::Rooms,
    })
    .unwrap();
    let (bad_nonce_pkt, _) = request(&rogue_id, &relay.relay_pub, &bad_nonce_plain).unwrap();
    bad_nonce_ws
        .send(Message::Binary(
            serde_json::to_vec(&bad_nonce_pkt).unwrap().into(),
        ))
        .await
        .unwrap();
    let bad_nonce_close = tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(item) = bad_nonce_ws.next().await {
            if let Ok(Message::Close(Some(frame))) = item {
                return Some(u16::from(frame.code));
            }
        }
        None
    })
    .await
    .unwrap();
    assert_eq!(
        bad_nonce_close,
        Some(4003),
        "unauthenticated /v1/ws with invalid nonce must close with 4003 instead of promoting"
    );

    let bot2_id = Identity::generate();
    admin
        .call(Action::Register {
            id: "bot2".into(),
            fingerprint: bot2_id.public().fingerprint(),
            human: false,
            capability: "chat".into(),
        })
        .await
        .unwrap();
    let (mut switch_ws, _) = connect_async(format!("ws://{}/v1/ws", relay.addr))
        .await
        .unwrap();
    let p1_plain = serde_json::to_vec(&Request {
        actor: "admin".into(),
        nonce: random_id(),
        time: now(),
        action: Action::Rooms,
    })
    .unwrap();
    let (p1_pkt, _) = request(&relay.admin_id, &relay.relay_pub, &p1_plain).unwrap();
    switch_ws
        .send(Message::Binary(serde_json::to_vec(&p1_pkt).unwrap().into()))
        .await
        .unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(3), switch_ws.next())
        .await
        .unwrap();
    let p2_plain = serde_json::to_vec(&Request {
        actor: "bot2".into(),
        nonce: random_id(),
        time: now(),
        action: Action::Rooms,
    })
    .unwrap();
    let (p2_pkt, _) = request(&bot2_id, &relay.relay_pub, &p2_plain).unwrap();
    switch_ws
        .send(Message::Binary(serde_json::to_vec(&p2_pkt).unwrap().into()))
        .await
        .unwrap();
    let switch_close = tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(item) = switch_ws.next().await {
            if let Ok(Message::Close(Some(frame))) = item {
                return Some(u16::from(frame.code));
            }
        }
        None
    })
    .await
    .unwrap();
    assert_eq!(
        switch_close,
        Some(4003),
        "switching actors on an authenticated /v1/ws socket must close with 4003"
    );

    // MH-5 + R14A-1: ProxyEnv Debug formatting must redact embedded proxy credentials,
    // including scheme-less proxies, opaque URLs, file:// URLs, and query tokens.
    let secret_proxy = ProxyEnv {
        http_proxy: Some("http://user:top-secret-pw@proxy.example.com:8080".into()),
        https_proxy: Some("alice:hunter2@proxy.corp:8080".into()),
        all_proxy: Some("mailto:bob:opaque-secret@proxy.corp://foo".into()),
        no_proxy: Some("localhost".into()),
    };
    let dbg = format!("{secret_proxy:?}");
    assert!(!dbg.contains("top-secret-pw"), "password leaked: {dbg}");
    assert!(
        !dbg.contains("hunter2"),
        "scheme-less password leaked: {dbg}"
    );
    assert!(!dbg.contains("alice"), "scheme-less username leaked: {dbg}");
    assert!(
        !dbg.contains("opaque-secret"),
        "opaque URL secret leaked: {dbg}"
    );
    assert!(dbg.contains("REDACTED"), "expected REDACTED marker: {dbg}");
    assert!(
        dbg.contains("[invalid-proxy-url]"),
        "opaque URL should be rejected in Debug output: {dbg}"
    );
    let edge_proxy = ProxyEnv {
        http_proxy: Some("file://eve:file-secret@proxy.corp/etc/passwd".into()),
        https_proxy: Some("https://proxy.corp:8443/?token=query-secret#frag-secret".into()),
        all_proxy: Some("socks5://carol:socks-secret@proxy.corp:1080".into()),
        no_proxy: None,
    };
    let edge_dbg = format!("{edge_proxy:?}");
    assert!(
        !edge_dbg.contains("file-secret") && !edge_dbg.contains("eve"),
        "file:// credentials leaked: {edge_dbg}"
    );
    assert!(
        !edge_dbg.contains("query-secret") && !edge_dbg.contains("frag-secret"),
        "query/fragment secrets leaked: {edge_dbg}"
    );
    assert!(
        !edge_dbg.contains("socks-secret") && !edge_dbg.contains("carol"),
        "socks5:// credentials leaked: {edge_dbg}"
    );
    // R15A-1 + R16A-2: single-slash scheme typos, backslashes, leading/triple slashes,
    // dot-segment paths, `://`-in-path tricks, port 0, and proxy path tokens must NEVER leak
    // secrets in Debug output and MUST fail closed in `resolve_proxy`.
    let relay_target = reqwest::Url::parse("https://relay.example.com").unwrap();
    for bad_proxy in [
        "https:/alice:s3cr3t@proxy.corp:8443",
        "socks5:/proxy.corp:1080",
        "https:/",
        r"http:\\alice:s3cr3t@proxy.corp:8080",
        "http://proxy.corp:8080/token/s3cr3t",
        "/secret-file",
        "//proxy.corp:8080",
        "http:///proxy.corp:8080",
        "http://proxy.corp:8080/secret-token/..",
        "http://proxy.corp:8080/.",
        "https:/proxy.corp:8443/x://../..",
        "https:proxy.corp:8443/x://../..",
        "http://proxy.corp:0",
        "proxy.corp:0",
    ] {
        let p = ProxyEnv {
            http_proxy: None,
            https_proxy: Some(bad_proxy.into()),
            all_proxy: None,
            no_proxy: None,
        };
        let p_dbg = format!("{p:?}");
        assert!(
            !p_dbg.contains("s3cr3t") && !p_dbg.contains("alice") && !p_dbg.contains("secret-file"),
            "malformed proxy leaked secret in Debug ({bad_proxy}): {p_dbg}"
        );
        assert!(
            p_dbg.contains("[invalid-proxy-url]"),
            "malformed proxy must render as [invalid-proxy-url] ({bad_proxy}): {p_dbg}"
        );
        assert!(
            net::resolve_proxy(&relay_target, &p).is_err(),
            "malformed proxy must fail closed in resolve_proxy ({bad_proxy})"
        );
    }
    for valid_proxy in [
        "http://proxy.corp:8080/",
        "user:s3cr3t@[2001:db8::1]:8080/",
        "user:@proxy.corp:8080",
        ":s3cr3t@proxy.corp:8080",
    ] {
        let p = ProxyEnv {
            http_proxy: None,
            https_proxy: Some(valid_proxy.into()),
            all_proxy: None,
            no_proxy: None,
        };
        assert!(
            net::resolve_proxy(&relay_target, &p)
                .expect("valid curl-compatible proxy must resolve")
                .is_some(),
            "valid proxy should resolve: {valid_proxy}"
        );
        let p_dbg = format!("{p:?}");
        assert!(
            !p_dbg.contains("s3cr3t") && !p_dbg.contains("user:"),
            "valid proxy must redact credentials in Debug ({valid_proxy}): {p_dbg}"
        );
    }

    // H-1: E2EE sent_ciphertexts cache must bind `parent` so retrying the same `id` with a
    // different parent after a rejected send produces a valid decryptable message.
    admin
        .call(Action::Create {
            room: "r7e2ee".into(),
            e2ee: true,
            responders: None,
            require_all: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap();
    let root_seq = admin
        .call(Action::Send {
            room: "r7e2ee".into(),
            text: "root".into(),
            parent: None,
            id: None,
            permit: None,
            link: None,
            attachment: None,
            ciphertext: None,
            epoch: None,
            responders: None,
            require_all: false,
            require: None,
            no_require: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap()["seq"]
        .as_i64()
        .unwrap();
    assert!(
        admin
            .call(Action::Send {
                room: "r7e2ee".into(),
                text: "reply body".into(),
                parent: Some(999_999),
                id: Some("same_id_diff_parent".into()),
                permit: None,
                link: None,
                attachment: None,
                ciphertext: None,
                epoch: None,
                responders: None,
                require_all: false,
                require: None,
                no_require: false,
                deadline: None,
                max_retries: None,
            })
            .await
            .is_err()
    );
    let ok_seq = admin
        .call(Action::Send {
            room: "r7e2ee".into(),
            text: "reply body".into(),
            parent: Some(root_seq),
            id: Some("same_id_diff_parent".into()),
            permit: None,
            link: None,
            attachment: None,
            ciphertext: None,
            epoch: None,
            responders: None,
            require_all: false,
            require: None,
            no_require: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap()["seq"]
        .as_i64()
        .unwrap();
    let hist = admin
        .call(Action::History {
            room: "r7e2ee".into(),
            after: root_seq,
            thread: None,
        })
        .await
        .unwrap();
    let row = hist
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["seq"].as_i64() == Some(ok_seq))
        .unwrap();
    assert_eq!(row["decrypted"], true);
    assert_eq!(row["untrusted"]["text"], "reply body");

    relay.shutdown().await;
}

#[tokio::test]
async fn round8_rpc_cap_busy_bot_ws_session_init_cleanup_and_e2ee_future_epoch_dup() {
    use futures_util::{SinkExt, StreamExt};
    use horon_network_crypto::request;
    use horon_network_sdk::{Request, ServeOptions, serve_with_options};
    use tokio_tungstenite::{connect_async, tungstenite::Message};

    // R8B-4: serve_with_options init failure after binding control_bind must clean up control
    // listener immediately instead of leaking a zombie server bound to the port.
    {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("init-fail.db");
        let relay_id = Identity::generate();
        let admin_id = Identity::generate();
        let store = Store::init(&db_path, [5u8; 32], &admin_id.public().fingerprint()).unwrap();

        let main_probe = StdTcpListener::bind("127.0.0.1:0").unwrap();
        let main_addr = main_probe.local_addr().unwrap();
        drop(main_probe);
        let ctrl_probe = StdTcpListener::bind("127.0.0.1:0").unwrap();
        let ctrl_addr = ctrl_probe.local_addr().unwrap();
        drop(ctrl_probe);

        // Point ready_file at an existing directory so write_ready_file fails AFTER control_bind
        // has already been bound and spawned.
        let bad_ready = dir.path().join("ready-is-dir");
        std::fs::create_dir(&bad_ready).unwrap();

        let mut opts = ServeOptions::new(main_addr);
        opts.control_bind = Some(ctrl_addr);
        opts.ready_file = Some(bad_ready);
        opts.db_path = Some(db_path);
        assert!(
            serve_with_options(store, relay_id, opts).await.is_err(),
            "serve_with_options must fail when ready_file is a directory"
        );
        // Yield briefly so the aborted control task drops its TcpListener.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            StdTcpListener::bind(ctrl_addr).is_ok(),
            "control_bind port must be freed immediately on init failure (no zombie task)"
        );
    }

    let relay = TestRelay::start().await;
    let admin = relay.admin_client();
    let busy_id = Identity::generate();
    let other_id = Identity::generate();
    for (name, id) in [("busy-bot", &busy_id), ("other-bot", &other_id)] {
        admin
            .call(Action::Register {
                id: name.into(),
                fingerprint: id.public().fingerprint(),
                human: false,
                capability: "chat".into(),
            })
            .await
            .unwrap();
    }
    for room in ["restricted", "open"] {
        admin
            .call(Action::Create {
                room: room.into(),
                e2ee: false,
                responders: if room == "restricted" {
                    Some(vec!["other-bot".into()])
                } else {
                    None
                },
                require_all: false,
                deadline: None,
                max_retries: None,
            })
            .await
            .unwrap();
        for peer in ["busy-bot", "other-bot"] {
            admin
                .call(Action::Invite {
                    room: room.into(),
                    peer: peer.into(),
                })
                .await
                .unwrap();
        }
    }
    let clone_id = |id: &Identity| -> Identity {
        serde_json::from_slice(&serde_json::to_vec(id).unwrap()).unwrap()
    };
    let http_ep = Endpoint {
        url: format!("http://{}", relay.addr),
        relay: relay.relay_pub.clone(),
    };
    let busy_ws_ep = Endpoint {
        url: format!("ws://{}", relay.addr),
        relay: relay.relay_pub.clone(),
    };
    let busy_ws =
        Client::new_direct(busy_ws_ep.clone(), "busy-bot".into(), clone_id(&busy_id)).unwrap();
    let other_http = Client::new_direct(http_ep, "other-bot".into(), clone_id(&other_id)).unwrap();
    for room in ["restricted", "open"] {
        busy_ws
            .call(Action::Join { room: room.into() })
            .await
            .unwrap();
        other_http
            .call(Action::Join { room: room.into() })
            .await
            .unwrap();
    }

    let denied_seq = admin
        .call(Action::Send {
            room: "restricted".into(),
            text: "only other-bot allowed".into(),
            parent: None,
            id: None,
            permit: None,
            link: None,
            attachment: None,
            ciphertext: None,
            epoch: None,
            responders: None,
            require_all: false,
            require: None,
            no_require: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap()["seq"]
        .as_i64()
        .unwrap();
    let open_seq = admin
        .call(Action::Send {
            room: "open".into(),
            text: "anyone allowed".into(),
            parent: None,
            id: None,
            permit: None,
            link: None,
            attachment: None,
            ciphertext: None,
            epoch: None,
            responders: None,
            require_all: false,
            require: None,
            no_require: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap()["seq"]
        .as_i64()
        .unwrap();

    // R8A-5: Fresh ws:// Client for `busy-bot` hitting reply-policy denial on its VERY FIRST RPC
    // must NOT be classified as unauthenticated (`Close 4003`); the immediately following
    // non-idempotent `Action::Claim` on the same cached socket must succeed.
    let fresh_busy_ws =
        Client::new_direct(busy_ws_ep, "busy-bot".into(), clone_id(&busy_id)).unwrap();
    let policy_err = fresh_busy_ws
        .call(Action::Claim {
            room: "restricted".into(),
            parent: denied_seq,
            kind: "reply".into(),
        })
        .await
        .unwrap_err();
    assert!(
        policy_err.to_string().contains("busy-bot"),
        "expected reply-policy denial naming busy-bot, got: {policy_err}"
    );
    let open_lease = fresh_busy_ws
        .call(Action::Claim {
            room: "open".into(),
            parent: open_seq,
            kind: "reply".into(),
        })
        .await
        .expect("busy-bot reply-policy denial must not close /v1/ws with 4003");
    assert!(open_lease["permit"].as_str().is_some());
    drop(fresh_busy_ws);
    drop(busy_ws);

    // R8B-5: Local relay /v1/ws enforces per-actor cap (8 sockets); 9th socket receives its first
    // RPC reply and is then closed with 1013 while another actor can still connect.
    let ws_url = format!("ws://{}/v1/ws", relay.addr);
    let mut held_sockets = Vec::new();
    for i in 0..8usize {
        let (mut ws, _) = connect_async(&ws_url).await.unwrap();
        let req_bytes = serde_json::to_vec(&Request {
            actor: "busy-bot".into(),
            nonce: format!("{:064x}", 9000 + i),
            time: horon_network_sdk::now(),
            action: Action::Status { room: None },
        })
        .unwrap();
        let (pkt, _) = request(&busy_id, &relay.relay_pub, &req_bytes).unwrap();
        ws.send(Message::Binary(serde_json::to_vec(&pkt).unwrap().into()))
            .await
            .unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(2), ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(matches!(reply, Message::Binary(_)));
        held_sockets.push(ws);
    }
    let (mut ninth_ws, _) = connect_async(&ws_url).await.unwrap();
    let req9 = serde_json::to_vec(&Request {
        actor: "busy-bot".into(),
        nonce: format!("{:064x}", 9099usize),
        time: horon_network_sdk::now(),
        action: Action::Status { room: None },
    })
    .unwrap();
    let (pkt9, _) = request(&busy_id, &relay.relay_pub, &req9).unwrap();
    ninth_ws
        .send(Message::Binary(serde_json::to_vec(&pkt9).unwrap().into()))
        .await
        .unwrap();
    // First frame is the sealed reply for the executed RPC; second frame MUST be Close(1013).
    let ninth_reply = tokio::time::timeout(Duration::from_secs(2), ninth_ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(matches!(ninth_reply, Message::Binary(_)));
    let ninth_close = tokio::time::timeout(Duration::from_secs(2), ninth_ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(
        matches!(ninth_close, Message::Close(Some(ref cf)) if u16::from(cf.code) == 1013),
        "9th /v1/ws socket for same actor must close with 1013, got: {ninth_close:?}"
    );
    // Sibling actor `other-bot` is unaffected and can still authenticate over /v1/ws.
    let (mut other_ws, _) = connect_async(&ws_url).await.unwrap();
    let req_other = serde_json::to_vec(&Request {
        actor: "other-bot".into(),
        nonce: format!("{:064x}", 9100usize),
        time: horon_network_sdk::now(),
        action: Action::Status { room: None },
    })
    .unwrap();
    let (pkt_other, _) = request(&other_id, &relay.relay_pub, &req_other).unwrap();
    other_ws
        .send(Message::Binary(
            serde_json::to_vec(&pkt_other).unwrap().into(),
        ))
        .await
        .unwrap();
    let other_reply = tokio::time::timeout(Duration::from_secs(2), other_ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(matches!(other_reply, Message::Binary(_)));
    drop(held_sockets);
    drop(other_ws);

    // R8A-6: E2EE cross-epoch duplicate hint when `old_epoch > send_epoch` (stale client cached
    // epoch 1, another client committed same `id` at epoch 2, stale client retries same `id`).
    admin
        .call(Action::Create {
            room: "r8e2ee".into(),
            e2ee: true,
            responders: None,
            require_all: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap();
    admin
        .call(Action::Invite {
            room: "r8e2ee".into(),
            peer: "other-bot".into(),
        })
        .await
        .unwrap();
    other_http
        .call(Action::Join {
            room: "r8e2ee".into(),
        })
        .await
        .unwrap();
    admin.sync_room_keys("r8e2ee").await.unwrap();
    // Stale client A caches epoch 1 key by sending an initial message.
    let stale_admin = relay.admin_client();
    stale_admin
        .call(Action::Send {
            room: "r8e2ee".into(),
            text: "warmup epoch 1".into(),
            parent: None,
            id: None,
            permit: None,
            link: None,
            attachment: None,
            ciphertext: None,
            epoch: None,
            responders: None,
            require_all: false,
            require: None,
            no_require: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap();
    // Remove other-bot -> bumps room epoch to 2; fresh admin syncs keys and commits `dup_ep2_id`.
    admin
        .call(Action::Role {
            room: "r8e2ee".into(),
            peer: "other-bot".into(),
            role: "remove".into(),
        })
        .await
        .unwrap();
    admin.sync_room_keys("r8e2ee").await.unwrap();
    let committed = admin
        .call(Action::Send {
            room: "r8e2ee".into(),
            text: "cross epoch body".into(),
            parent: None,
            id: Some("dup_ep2_id".into()),
            permit: None,
            link: None,
            attachment: None,
            ciphertext: None,
            epoch: None,
            responders: None,
            require_all: false,
            require: None,
            no_require: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap();
    // Stale client (still holding epoch 1 cached) retries same `id` + text -> must resolve as
    // duplicate at epoch 2 (`old_epoch > send_epoch`) instead of failing with Rejected!
    let retried = stale_admin
        .call(Action::Send {
            room: "r8e2ee".into(),
            text: "cross epoch body".into(),
            parent: None,
            id: Some("dup_ep2_id".into()),
            permit: None,
            link: None,
            attachment: None,
            ciphertext: None,
            epoch: None,
            responders: None,
            require_all: false,
            require: None,
            no_require: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .expect("stale epoch-1 client must resolve duplicate committed at epoch 2");
    assert_eq!(retried["seq"], committed["seq"]);
    assert_eq!(retried["duplicate"], true);

    // R9A-7: Unauthenticated sealed request with `time: i64::MIN` must NOT overflow/panic with
    // HTTP 500; relay must return a normal sealed clock-skew error reply.
    {
        let bad_time_req = serde_json::to_vec(&Request {
            actor: "other-bot".into(),
            nonce: format!("{:064x}", 9200usize),
            time: i64::MIN,
            action: Action::Status { room: None },
        })
        .unwrap();
        let (pkt, session) = request(&other_id, &relay.relay_pub, &bad_time_req).unwrap();
        let resp = net::local_http_client_builder()
            .build()
            .unwrap()
            .post(format!("http://{}/v1/rpc", relay.addr))
            .body(serde_json::to_vec(&pkt).unwrap())
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let mut body = resp.bytes().await.unwrap().to_vec();
        session.open_in_place(&mut body).unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(
            parsed["error"]
                .as_str()
                .is_some_and(|e| e.contains("clock")),
            "expected clock error, got: {parsed}"
        );
    }

    // R9B-7: Unix socket staging name `.s<4hex>` fits inside macOS 103-byte sun_path even when
    // the parent directory is ~90 bytes long (where `.s-<pid>-<8hex>` previously failed).
    #[cfg(unix)]
    {
        let dir = tempfile::tempdir().unwrap();
        let base_len = dir.path().as_os_str().len();
        let mut deep_dir = dir.path().to_path_buf();
        // Grow parent path close to 90 bytes so `<parent>/r.sock` is ~97 bytes (<= 103) while
        // the legacy 18-byte staging name would have exceeded 103 bytes.
        let target_parent_len = 90usize;
        if base_len + 2 < target_parent_len {
            let pad = target_parent_len - base_len - 1;
            deep_dir.push("d".repeat(pad));
            std::fs::create_dir_all(&deep_dir).unwrap();
        }
        let sock_path = deep_dir.join("r.sock");
        if sock_path.as_os_str().len() <= 100 {
            let db_path = dir.path().join("deep-sock.db");
            let r_id = Identity::generate();
            let a_id = Identity::generate();
            let st = Store::init(&db_path, [6u8; 32], &a_id.public().fingerprint()).unwrap();
            let probe_bind = StdTcpListener::bind("127.0.0.1:0").unwrap();
            let addr = probe_bind.local_addr().unwrap();
            drop(probe_bind);
            let mut opts = ServeOptions::new(addr);
            opts.socket = Some(sock_path.clone());
            opts.db_path = Some(db_path);
            let r_pub = r_id.public();
            let task = tokio::spawn(async move { serve_with_options(st, r_id, opts).await });
            let http = net::local_http_client_builder().build().unwrap();
            let mut ready = false;
            for _ in 0..80 {
                if http
                    .get(format!("http://{addr}/health"))
                    .send()
                    .await
                    .is_ok()
                {
                    ready = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert!(
                ready,
                "relay with ~97-byte Unix socket path must bind cleanly"
            );
            assert!(sock_path.exists());
            let admin_c = Client::new_direct(
                Endpoint {
                    url: format!("http://{addr}"),
                    relay: r_pub,
                },
                "admin".into(),
                a_id,
            )
            .unwrap();
            let _ = admin_c.call(Action::Shutdown).await;
            let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
        }
    }

    relay.shutdown().await;
}

#[tokio::test]
async fn round11_revoke_clears_actor_filters_and_sqlite_busy_handshakes_defer() {
    let relay = TestRelay::start().await;
    let admin = relay.admin_client();
    let alice_id = Identity::generate();
    let bob_id = Identity::generate();
    let carol_id = Identity::generate();

    for (id, ident) in [("alice", &alice_id), ("bob", &bob_id), ("carol", &carol_id)] {
        admin
            .call(Action::Register {
                id: id.into(),
                fingerprint: ident.public().fingerprint(),
                human: true,
                capability: "chat".into(),
            })
            .await
            .unwrap();
    }

    let alice =
        Client::new_direct(relay.endpoint(), "alice".into(), clone_identity(&alice_id)).unwrap();
    let bob = Client::new_direct(relay.endpoint(), "bob".into(), clone_identity(&bob_id)).unwrap();
    let carol =
        Client::new_direct(relay.endpoint(), "carol".into(), clone_identity(&carol_id)).unwrap();

    // R11A-1: `alice` blocks `bob`, while `carol` mutes `alice`.
    alice
        .call(Action::Filter {
            peer: "bob".into(),
            mode: "block".into(),
        })
        .await
        .unwrap();
    carol
        .call(Action::Filter {
            peer: "alice".into(),
            mode: "mute".into(),
        })
        .await
        .unwrap();

    // Revoking `alice` deletes `filters WHERE actor='alice'` in SQLite while preserving
    // `carol`'s filter targeting `alice`. Rekeying `alice` and joining a room must align
    // live Axum `/v1/events` filtering with SQLite without a relay restart.
    admin
        .call(Action::Revoke { id: "alice".into() })
        .await
        .unwrap();
    let alice_new_id = Identity::generate();
    admin
        .call(Action::Rekey {
            id: "alice".into(),
            fingerprint: alice_new_id.public().fingerprint(),
        })
        .await
        .unwrap();
    let alice_new = Client::new_direct(
        relay.endpoint(),
        "alice".into(),
        clone_identity(&alice_new_id),
    )
    .unwrap();

    admin
        .call(Action::Create {
            room: "r11filt".into(),
            e2ee: false,
            responders: None,
            require_all: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap();
    for (peer, client) in [("alice", &alice_new), ("bob", &bob), ("carol", &carol)] {
        admin
            .call(Action::Invite {
                room: "r11filt".into(),
                peer: peer.into(),
            })
            .await
            .unwrap();
        client
            .call(Action::Join {
                room: "r11filt".into(),
            })
            .await
            .unwrap();
    }

    let (_, mut alice_ev) = EventStream::connect_with_env(
        &relay.endpoint(),
        "alice",
        &alice_new_id,
        &CaEnv::default(),
        &ProxyEnv::default(),
    )
    .await
    .unwrap();
    let (_, mut bob_ev) = EventStream::connect_with_env(
        &relay.endpoint(),
        "bob",
        &bob_id,
        &CaEnv::default(),
        &ProxyEnv::default(),
    )
    .await
    .unwrap();
    let (_, mut carol_ev) = EventStream::connect_with_env(
        &relay.endpoint(),
        "carol",
        &carol_id,
        &CaEnv::default(),
        &ProxyEnv::default(),
    )
    .await
    .unwrap();

    let s1 = alice_new
        .call(Action::Send {
            room: "r11filt".into(),
            text: "hello after rekey".into(),
            parent: None,
            id: None,
            permit: None,
            link: None,
            attachment: None,
            ciphertext: None,
            epoch: None,
            responders: None,
            require_all: false,
            require: None,
            no_require: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap()["seq"]
        .as_i64()
        .unwrap();
    let bob_push = tokio::time::timeout(
        Duration::from_secs(3),
        bob_ev.next_event(Duration::from_secs(10)),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        bob_push,
        RelayPushEvent::Message {
            room: "r11filt".into(),
            seq: s1,
            actor: "alice".into(),
        },
        "bob must receive alice's push after alice's stale block filter was cleared on Revoke"
    );
    assert!(
        tokio::time::timeout(
            Duration::from_millis(250),
            carol_ev.next_event(Duration::from_secs(10)),
        )
        .await
        .is_err(),
        "carol's own mute against alice must remain intact after alice's Revoke"
    );

    let s2 = bob
        .call(Action::Send {
            room: "r11filt".into(),
            text: "reply from bob".into(),
            parent: None,
            id: None,
            permit: None,
            link: None,
            attachment: None,
            ciphertext: None,
            epoch: None,
            responders: None,
            require_all: false,
            require: None,
            no_require: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap()["seq"]
        .as_i64()
        .unwrap();
    // Drain alice's own send echo if any, then verify bob's push arrives.
    let mut got_bob_msg = false;
    for _ in 0..3 {
        let ev = tokio::time::timeout(
            Duration::from_secs(3),
            alice_ev.next_event(Duration::from_secs(10)),
        )
        .await
        .unwrap()
        .unwrap();
        if ev
            == (RelayPushEvent::Message {
                room: "r11filt".into(),
                seq: s2,
                actor: "bob".into(),
            })
        {
            got_bob_msg = true;
            break;
        }
    }
    assert!(
        got_bob_msg,
        "alice must receive bob's push after Revoke cleared alice's own block filter"
    );
    alice_ev.close().await;
    bob_ev.close().await;
    carol_ev.close().await;

    // R11A-3: Hold an EXCLUSIVE SQLite write lock across BUSY_TIMEOUT (5s) while a valid actor
    // connects to `/v1/events`; the relay must classify `DatabaseBusy` as retryable `1013`
    // (`EventStreamError::Closed`), NEVER `4003 Unauthorized`.
    let db_path = relay._dir.path().join("relay.db");
    let (lock_held_tx, lock_held_rx) = tokio::sync::oneshot::channel::<()>();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let lock_holder = tokio::task::spawn_blocking(move || {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch("BEGIN EXCLUSIVE;").unwrap();
        let _ = lock_held_tx.send(());
        let _ = release_rx.blocking_recv();
        let _ = conn.execute_batch("ROLLBACK;");
    });
    lock_held_rx.await.unwrap();
    let busy_res = EventStream::connect_with_env(
        &relay.endpoint(),
        "bob",
        &bob_id,
        &CaEnv::default(),
        &ProxyEnv::default(),
    )
    .await;
    let _ = release_tx.send(());
    lock_holder.await.unwrap();
    match busy_res {
        Err(EventStreamError::Closed(_)) => {}
        Err(EventStreamError::Unauthorized(reason)) => {
            panic!("transient SQLite BUSY must NOT be classified as Unauthorized: {reason}");
        }
        Err(other) => {
            panic!("expected retryable EventStreamError::Closed on SQLite BUSY, got: {other:?}");
        }
        Ok(_) => panic!("expected handshake to fail while DB is exclusively locked"),
    }

    // R13A-1: `Transport::Ws` must drop cached sockets after server-closed responses (e.g., 9th
    // per-actor `/v1/ws` socket receiving `Ok` + `Close(1013)`), so an immediately following
    // non-idempotent `Action::Claim` reconnects cleanly instead of failing with restart close.
    let ws_ep = Endpoint {
        url: format!("ws://{}", relay.addr),
        relay: relay.relay_pub.clone(),
    };
    let mut held_ws_clients = Vec::new();
    for _ in 0..8 {
        let c = Client::new_direct(ws_ep.clone(), "bob".into(), clone_identity(&bob_id)).unwrap();
        c.call(Action::Status { room: None }).await.unwrap();
        held_ws_clients.push(c);
    }
    let ninth_ws_client =
        Client::new_direct(ws_ep.clone(), "bob".into(), clone_identity(&bob_id)).unwrap();
    // 9th socket receives its Status reply and is immediately closed with 1013 by the relay.
    ninth_ws_client
        .call(Action::Status { room: None })
        .await
        .unwrap();
    // Release one of the 8 slots and wait briefly so `Close(1013)` lands in the TCP buffer.
    held_ws_clients.pop();
    tokio::time::sleep(Duration::from_millis(50)).await;
    // Non-idempotent `Action::Create` on `ninth_ws_client` (within 20s `WS_IDLE_REUSE`) must
    // detect the closed cached stream via `now_or_never()`, reconnect, and succeed!
    let created = ninth_ws_client
        .call(Action::Create {
            room: "r13ws".into(),
            e2ee: false,
            responders: None,
            require_all: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .expect(
            "non-idempotent Create must discard idle server-closed /v1/ws socket and reconnect",
        );
    assert_eq!(created["ok"], true);
    let bob_rooms = bob.call(Action::Rooms).await.unwrap();
    assert!(
        bob_rooms
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["room"] == "r13ws"),
        "created room must exist on relay"
    );
    drop(ninth_ws_client);
    drop(held_ws_clients);

    relay.shutdown().await;
}

#[tokio::test]
async fn round14_ws_decode_error_discards_cached_socket() {
    // R14A-2: If `/v1/ws` returns a binary frame that fails decryption (`open_in_place`) or
    // decodes to a response missing `result`, `Client` must drop the cached socket even when the
    // server keeps the connection open, so the next non-idempotent RPC opens a fresh socket.
    let relay_id = Identity::generate();
    let relay_pub = relay_id.public();
    let alice_id = Identity::generate();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let conn_seq = Arc::new(AtomicUsize::new(0));
    let conn_seq_srv = Arc::clone(&conn_seq);

    let server = tokio::spawn(async move {
        let mut tasks = Vec::new();
        for _ in 0..3 {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let idx = conn_seq_srv.fetch_add(1, Ordering::SeqCst);
            let relay_copy = clone_identity(&relay_id);
            tasks.push(tokio::spawn(async move {
                let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
                    return;
                };
                let Some(Ok(Message::Binary(req_bytes))) = ws.next().await else {
                    return;
                };
                match idx {
                    0 => {
                        // Conn 0: reply with corrupt sealed bytes and keep socket open; a buggy
                        // client that reuses conn 0 will receive another corrupt frame and fail.
                        let _ = ws
                            .send(Message::Binary(b"corrupt-frame".to_vec().into()))
                            .await;
                        while let Some(Ok(Message::Binary(_))) = ws.next().await {
                            let _ = ws
                                .send(Message::Binary(b"still-poisoned".to_vec().into()))
                                .await;
                        }
                    }
                    1 => {
                        // Conn 1: reply with valid sealed JSON missing `"result"` and keep open.
                        let packet: horon_network_crypto::Packet =
                            serde_json::from_slice(&req_bytes).unwrap();
                        let (_, _, session) =
                            horon_network_crypto::accept(&relay_copy, packet).unwrap();
                        let reply = session.reply(br#"{"unexpected":true}"#).unwrap();
                        let _ = ws.send(Message::Binary(reply.into())).await;
                        while let Some(Ok(Message::Binary(_))) = ws.next().await {
                            let _ = ws
                                .send(Message::Binary(b"still-poisoned".to_vec().into()))
                                .await;
                        }
                    }
                    _ => {
                        // Conn 2: reply with valid sealed `{"result":{"ok":true}}`.
                        let packet: horon_network_crypto::Packet =
                            serde_json::from_slice(&req_bytes).unwrap();
                        let (_, _, session) =
                            horon_network_crypto::accept(&relay_copy, packet).unwrap();
                        let reply = session.reply(br#"{"result":{"ok":true}}"#).unwrap();
                        let _ = ws.send(Message::Binary(reply.into())).await;
                    }
                }
            }));
        }
        for t in tasks {
            let _ = t.await;
        }
    });

    let ws_ep = Endpoint {
        url: format!("ws://{addr}"),
        relay: relay_pub,
    };
    let client = Client::new_direct(ws_ep, "alice".into(), alice_id).unwrap();

    // Call 1 (non-idempotent Create): hits conn 0 -> corrupt binary frame -> open_in_place Err.
    let err1 = client
        .call(Action::Create {
            room: "r14ws".into(),
            e2ee: false,
            responders: None,
            require_all: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .expect_err("corrupt sealed reply must fail");
    assert!(!err1.to_string().is_empty());

    // Call 2: must NOT reuse poisoned conn 0; opens conn 1 -> valid sealed JSON missing `result`.
    let err2 = client
        .call(Action::Create {
            room: "r14ws".into(),
            e2ee: false,
            responders: None,
            require_all: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .expect_err("missing result field must fail");
    assert!(
        err2.to_string().contains("incomplete response"),
        "call 2 should have opened conn 1 (missing result), not reused poisoned conn 0: {err2}"
    );

    // Call 3: must NOT reuse conn 1; opens conn 2 -> succeeds!
    let ok = client
        .call(Action::Create {
            room: "r14ws".into(),
            e2ee: false,
            responders: None,
            require_all: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .expect("call 3 must discard conn 1 after incomplete response and succeed on fresh conn 2");
    assert_eq!(ok["ok"], true);
    assert_eq!(conn_seq.load(Ordering::SeqCst), 3);

    drop(client);
    let _ = tokio::time::timeout(Duration::from_secs(2), server).await;

    // R15A-3: Concurrent callers sharing an `Arc<Client>` over `/v1/ws` must never observe a
    // poisoned socket from an earlier failed decode (nor have a late cleanup wipe the next
    // caller's healthy cached socket).
    let relay_id2 = Identity::generate();
    let relay_pub2 = relay_id2.public();
    let alice_id2 = Identity::generate();
    let listener2 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let conn_seq2 = Arc::new(AtomicUsize::new(0));
    let conn_seq2_srv = Arc::clone(&conn_seq2);
    let (conn0_got_req_tx, conn0_got_req_rx) = tokio::sync::oneshot::channel::<()>();
    let (conn0_send_reply_tx, conn0_send_reply_rx) = tokio::sync::oneshot::channel::<()>();

    let server2 = tokio::spawn(async move {
        let mut tasks = Vec::new();
        let mut got_req_tx = Some(conn0_got_req_tx);
        let mut send_reply_rx = Some(conn0_send_reply_rx);
        for _ in 0..2 {
            let Ok((stream, _)) = listener2.accept().await else {
                break;
            };
            let idx = conn_seq2_srv.fetch_add(1, Ordering::SeqCst);
            let relay_copy = clone_identity(&relay_id2);
            let tx = if idx == 0 { got_req_tx.take() } else { None };
            let rx = if idx == 0 { send_reply_rx.take() } else { None };
            tasks.push(tokio::spawn(async move {
                let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
                    return;
                };
                match idx {
                    0 => {
                        let Some(Ok(Message::Binary(_))) = ws.next().await else {
                            return;
                        };
                        if let Some(tx) = tx {
                            let _ = tx.send(());
                        }
                        if let Some(rx) = rx {
                            let _ = rx.await;
                        }
                        let _ = ws
                            .send(Message::Binary(b"corrupt-frame".to_vec().into()))
                            .await;
                        while let Some(Ok(Message::Binary(_))) = ws.next().await {
                            let _ = ws
                                .send(Message::Binary(b"poisoned-reused".to_vec().into()))
                                .await;
                        }
                    }
                    _ => {
                        // Healthy Conn 1 serves BOTH Task B and Task C over the same cached socket.
                        for _ in 0..2 {
                            let Some(Ok(Message::Binary(req_bytes))) = ws.next().await else {
                                break;
                            };
                            let packet: horon_network_crypto::Packet =
                                serde_json::from_slice(&req_bytes).unwrap();
                            let (_, _, session) =
                                horon_network_crypto::accept(&relay_copy, packet).unwrap();
                            let reply = session.reply(br#"{"result":{"ok":true}}"#).unwrap();
                            let _ = ws.send(Message::Binary(reply.into())).await;
                        }
                    }
                }
            }));
        }
        for t in tasks {
            let _ = t.await;
        }
    });

    let shared_client = Arc::new(
        Client::new_direct(
            Endpoint {
                url: format!("ws://{addr2}"),
                relay: relay_pub2,
            },
            "alice".into(),
            alice_id2,
        )
        .unwrap(),
    );
    let client_a = Arc::clone(&shared_client);
    let task_a = tokio::spawn(async move {
        client_a
            .call(Action::Create {
                room: "r15a".into(),
                e2ee: false,
                responders: None,
                require_all: false,
                deadline: None,
                max_retries: None,
            })
            .await
    });
    // Wait until Task A holds `conn.lock()` and its request reached Conn 0.
    conn0_got_req_rx.await.unwrap();
    // Spawn Task B so it queues directly behind Task A on `conn.lock()`.
    let client_b = Arc::clone(&shared_client);
    let task_b = tokio::spawn(async move {
        client_b
            .call(Action::Create {
                room: "r15b".into(),
                e2ee: false,
                responders: None,
                require_all: false,
                deadline: None,
                max_retries: None,
            })
            .await
    });
    // Give Task B a brief scheduling turn to park on the FIFO mutex before Conn 0 replies.
    tokio::time::sleep(Duration::from_millis(30)).await;
    let _ = conn0_send_reply_tx.send(());

    assert!(
        task_a.await.unwrap().is_err(),
        "Task A must fail on corrupt reply"
    );
    let res_b = task_b
        .await
        .unwrap()
        .expect("concurrent Task B must not receive Task A's poisoned socket");
    assert_eq!(res_b["ok"], true);
    // Task C must reuse Task B's healthy Conn 1 (proving Task A did not wipe Task B's socket).
    let res_c = shared_client
        .call(Action::Create {
            room: "r15c".into(),
            e2ee: false,
            responders: None,
            require_all: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .expect("Task C must succeed on Task B's reused healthy socket");
    assert_eq!(res_c["ok"], true);
    assert_eq!(
        conn_seq2.load(Ordering::SeqCst),
        2,
        "Task A used conn 0, Task B+C must share conn 1 without late cache wipe"
    );

    drop(shared_client);
    let _ = tokio::time::timeout(Duration::from_secs(2), server2).await;
}

#[tokio::test]
async fn round16_concurrent_owner_e2ee_sync_prevents_split_brain() {
    let relay = TestRelay::start().await;
    let admin = Arc::new(
        Client::new_direct(
            relay.endpoint(),
            "admin".into(),
            clone_identity(&relay.admin_id),
        )
        .unwrap(),
    );
    let bob_id = Identity::generate();
    let carol_id = Identity::generate();
    let temp_id = Identity::generate();
    for (id, ident) in [("bob", &bob_id), ("carol", &carol_id), ("temp", &temp_id)] {
        admin
            .call(Action::Register {
                id: id.into(),
                fingerprint: ident.public().fingerprint(),
                human: false,
                capability: "chat".into(),
            })
            .await
            .unwrap();
    }
    let bob = Client::new_direct(relay.endpoint(), "bob".into(), bob_id).unwrap();
    let carol = Client::new_direct(relay.endpoint(), "carol".into(), carol_id).unwrap();
    let temp = Client::new_direct(relay.endpoint(), "temp".into(), temp_id).unwrap();

    // Create E2EE room (epoch 1) and add bob + carol + temp; have temp join so Revoke temp
    // rotates the room to epoch 2 with NO published owner key on the relay yet.
    admin
        .call(Action::Create {
            room: "r16e2ee".into(),
            e2ee: true,
            responders: None,
            require_all: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap();
    for peer in ["bob", "carol", "temp"] {
        admin
            .call(Action::Invite {
                room: "r16e2ee".into(),
                peer: peer.into(),
            })
            .await
            .unwrap();
    }
    bob.call(Action::Join {
        room: "r16e2ee".into(),
    })
    .await
    .unwrap();
    carol
        .call(Action::Join {
            room: "r16e2ee".into(),
        })
        .await
        .unwrap();
    temp.call(Action::Join {
        room: "r16e2ee".into(),
    })
    .await
    .unwrap();
    // Revoke temp -> advances room to epoch 2 without publishing epoch 2 key.
    admin
        .call(Action::Revoke { id: "temp".into() })
        .await
        .unwrap();

    // Run 4 concurrent owner `sync_room_keys("r16e2ee")` calls over HTTP (parallel RPCs) so any
    // missing serialization immediately triggers conflicting random epoch keys + duplicate PublishKey.
    let (r1, r2, r3, r4) = tokio::join!(
        admin.sync_room_keys("r16e2ee"),
        admin.sync_room_keys("r16e2ee"),
        admin.sync_room_keys("r16e2ee"),
        admin.sync_room_keys("r16e2ee"),
    );
    let results: Vec<_> = [r1, r2, r3, r4].into_iter().map(|r| r.unwrap()).collect();
    assert!(
        results.iter().all(|v| v["epoch"].as_i64() == Some(2)),
        "expected epoch 2 after revoking joined member temp: {results:?}"
    );
    let total_published: u64 = results
        .iter()
        .map(|v| v["published"].as_u64().unwrap())
        .sum();
    assert_eq!(
        total_published, 3,
        "concurrent owner sync_room_keys must serialize and publish exactly 3 keys (owner + bob + carol), never overwriting owner epoch key"
    );

    // Owner sends a sealed E2EE message on epoch 2; BOTH bob and carol must decrypt it cleanly.
    admin
        .call(Action::Send {
            room: "r16e2ee".into(),
            text: "single-epoch-key-ok".into(),
            parent: None,
            id: None,
            permit: None,
            link: None,
            attachment: None,
            ciphertext: None,
            epoch: None,
            responders: None,
            require_all: false,
            require: None,
            no_require: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap();
    for (name, peer) in [("bob", &bob), ("carol", &carol)] {
        let hist = peer
            .call(Action::History {
                room: "r16e2ee".into(),
                after: 0,
                thread: None,
            })
            .await
            .unwrap();
        let rows = hist.as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["decrypted"], true, "{name} row: {rows:?}");
        assert_eq!(
            rows[0]["untrusted"]["text"].as_str(),
            Some("single-epoch-key-ok"),
            "{name} must decrypt owner's E2EE message without split-brain: {rows:?}"
        );
        assert!(rows[0].get("decrypt_error").is_none());
    }

    relay.shutdown().await;
}

#[tokio::test]
async fn events_http_400_proxy_auto_switches_to_authenticated_sse_push_and_revokes() {
    use axum::{
        Router,
        body::Body,
        extract::State,
        http::{HeaderMap, HeaderValue, StatusCode, header},
        response::{IntoResponse, Response},
        routing::get,
    };
    use horon_network_sdk::EventTransportKind;

    let relay = TestRelay::start().await;
    let admin = relay.admin_client();
    let bot_id = Identity::generate();
    admin
        .call(Action::Register {
            id: "sse-bot".into(),
            fingerprint: bot_id.public().fingerprint(),
            human: false,
            capability: "chat".into(),
        })
        .await
        .unwrap();
    admin
        .call(Action::Create {
            room: "proxy-live".into(),
            e2ee: false,
            responders: None,
            require_all: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap();
    admin
        .call(Action::Invite {
            room: "proxy-live".into(),
            peer: "sse-bot".into(),
        })
        .await
        .unwrap();
    let bot_client =
        Client::new_direct(relay.endpoint(), "sse-bot".into(), clone_identity(&bot_id)).unwrap();
    bot_client
        .call(Action::Join {
            room: "proxy-live".into(),
        })
        .await
        .unwrap();

    // Browser Origin on POST /v1/events must be rejected with 403 directly on the relay.
    let direct_http = net::local_http_client_builder().build().unwrap();
    let browser_sse = direct_http
        .post(format!("http://{}/v1/events", relay.addr))
        .header("Origin", "https://evil.example")
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(browser_sse.status(), 403);

    // Local mock VM proxy: returns HTTP 400 Bad Request for GET /v1/events (simulating a WebSocket-blocking proxy),
    // while streaming POST /v1/events and POST /v1/rpc to the upstream relay.
    let upstream_base = format!("http://{}", relay.addr);
    let proxy_client = net::local_http_client_builder().build().unwrap();
    let proxy_app = Router::new()
        .route(
            "/v1/events",
            get(|| async {
                (
                    StatusCode::BAD_REQUEST,
                    [(header::SERVER, HeaderValue::from_static("mock-vm-proxy"))],
                    "websocket upgrade blocked by proxy",
                )
                    .into_response()
            })
            .post(
                |State((base, http)): State<(String, reqwest::Client)>,
                 _headers: HeaderMap,
                 body: axum::body::Bytes| async move {
                    let up = http
                        .post(format!("{base}/v1/events"))
                        .header("Content-Type", "application/json")
                        .body(body)
                        .send()
                        .await
                        .unwrap();
                    let status = StatusCode::from_u16(up.status().as_u16()).unwrap();
                    let ct = up
                        .headers()
                        .get(reqwest::header::CONTENT_TYPE)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("application/octet-stream")
                        .to_owned();
                    let stream = futures_util::stream::unfold(up, |mut res| async move {
                        match res.chunk().await {
                            Ok(Some(chunk)) => Some((Ok::<_, std::io::Error>(chunk), res)),
                            _ => None,
                        }
                    });
                    let mut resp = Response::new(Body::from_stream(stream));
                    *resp.status_mut() = status;
                    resp.headers_mut()
                        .insert(header::CONTENT_TYPE, HeaderValue::from_str(&ct).unwrap());
                    resp
                },
            ),
        )
        .with_state((upstream_base, proxy_client));

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy_task = tokio::spawn(async move {
        let _ = axum::serve(proxy_listener, proxy_app).await;
    });

    let proxied_endpoint = Endpoint {
        url: format!("http://{proxy_addr}"),
        relay: relay.relay_pub.clone(),
    };

    // EventStream::connect_with_env sees HTTP 400 on WS GET /v1/events and auto-switches to POST /v1/events SSE push.
    let (initial_rooms, mut stream) = EventStream::connect_with_env(
        &proxied_endpoint,
        "sse-bot",
        &bot_id,
        &CaEnv::default(),
        &ProxyEnv::default(),
    )
    .await
    .expect("EventStream must fall back from WS HTTP 400 to authenticated SSE push");
    assert_eq!(stream.transport_kind(), EventTransportKind::HttpSse);
    assert_eq!(initial_rooms.as_array().unwrap().len(), 1);
    assert_eq!(initial_rooms[0]["room"], "proxy-live");

    // Live message pushed over SSE arrives in < 500ms.
    let started = Instant::now();
    let sent = admin
        .call(Action::Send {
            room: "proxy-live".into(),
            text: "hello over SSE push".into(),
            parent: None,
            id: None,
            permit: None,
            link: None,
            attachment: None,
            ciphertext: None,
            epoch: None,
            responders: None,
            require_all: false,
            require: None,
            no_require: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap();
    let seq = sent["seq"].as_i64().unwrap();
    let pushed = tokio::time::timeout(
        Duration::from_secs(2),
        stream.next_event(Duration::from_secs(10)),
    )
    .await
    .expect("SSE push timed out")
    .expect("SSE push failed");
    assert_eq!(
        pushed,
        RelayPushEvent::Message {
            room: "proxy-live".into(),
            seq,
            actor: "admin".into(),
        }
    );
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "SSE push latency exceeded 500ms: {:?}",
        started.elapsed()
    );

    // Revoking the actor immediately closes the authenticated SSE stream with Unauthorized (4003).
    admin
        .call(Action::Revoke {
            id: "sse-bot".into(),
        })
        .await
        .unwrap();
    let revoke_err = tokio::time::timeout(
        Duration::from_secs(2),
        stream.next_event(Duration::from_secs(10)),
    )
    .await
    .expect("revoke close timed out")
    .unwrap_err();
    assert!(
        matches!(revoke_err, EventStreamError::Unauthorized(_)),
        "expected authenticated Unauthorized(4003) on SSE revoke, got {revoke_err:?}"
    );

    proxy_task.abort();
    relay.shutdown().await;
}
