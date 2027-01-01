use horon_network_sdk::{Action, Client, Endpoint, Identity, Rejected, Store, serve};
use std::{net::TcpListener, time::Duration};

async fn start_relay() -> (
    tempfile::TempDir,
    std::net::SocketAddr,
    horon_network_sdk::Public,
    Identity,
    tokio::task::JoinHandle<anyhow::Result<()>>,
) {
    let dir = tempfile::tempdir().unwrap();
    let relay_id = Identity::generate();
    let relay_pub = relay_id.public();
    let admin_id = Identity::generate();
    let store = Store::init(
        &dir.path().join("relay.db"),
        [31; 32],
        &admin_id.public().fingerprint(),
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let task = tokio::spawn(async move { serve(store, relay_id, addr, None).await });

    let probe = reqwest::Client::new();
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
    (dir, addr, relay_pub, admin_id, task)
}

#[tokio::test]
async fn relay_rejects_browser_origin_and_fetch_metadata_and_sets_security_headers() {
    let (_dir, addr, relay_pub, admin_id, task) = start_relay().await;
    let http = reqwest::Client::new();

    let health = http
        .get(format!("http://{addr}/health"))
        .send()
        .await
        .unwrap();
    assert_eq!(health.status(), 200);
    assert_eq!(health.headers().get("cache-control").unwrap(), "no-store");
    assert_eq!(
        health.headers().get("x-content-type-options").unwrap(),
        "nosniff"
    );
    assert_eq!(health.headers().get("x-frame-options").unwrap(), "DENY");
    assert_eq!(
        health.headers().get("referrer-policy").unwrap(),
        "no-referrer"
    );
    assert_eq!(
        health
            .headers()
            .get("cross-origin-resource-policy")
            .unwrap(),
        "same-origin"
    );

    for (header_name, header_val) in [
        ("Origin", "https://evil.example"),
        ("Sec-Fetch-Site", "same-origin"),
        ("Sec-Fetch-Mode", "cors"),
        ("Sec-Fetch-Dest", "empty"),
    ] {
        let res = http
            .post(format!("http://{addr}/v1/rpc"))
            .header(header_name, header_val)
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(
            res.status(),
            403,
            "RPC should reject browser header {header_name}: {header_val}"
        );
    }

    // Oversized RPC bodies above MAX_PACKET are rejected with 413 Payload Too Large.
    let oversized = http
        .post(format!("http://{addr}/v1/rpc"))
        .body(vec![b'x'; horon_network_sdk::MAX_PACKET + 1])
        .send()
        .await
        .unwrap();
    assert_eq!(oversized.status(), 413);

    // WebSocket upgrades carrying a browser Origin header are rejected with 403.
    {
        use tokio_tungstenite::tungstenite::{
            Error as WsError, client::IntoClientRequest, http::HeaderValue,
        };
        let mut req = format!("ws://{addr}/v1/ws").into_client_request().unwrap();
        req.headers_mut()
            .insert("Origin", HeaderValue::from_static("https://evil.example"));
        match tokio_tungstenite::connect_async(req).await {
            Err(WsError::Http(resp)) => assert_eq!(resp.status().as_u16(), 403),
            other => panic!("expected HTTP 403 on browser WebSocket Origin, got: {other:?}"),
        }
    }

    // Non-loopback control_bind must be refused before binding any public listener.
    let bad_ctrl_dir = tempfile::tempdir().unwrap();
    let bad_ctrl_store = Store::init(
        &bad_ctrl_dir.path().join("bad-ctrl.db"),
        [33; 32],
        &admin_id.public().fingerprint(),
    )
    .unwrap();
    let mut bad_ctrl_opts = horon_network_sdk::ServeOptions::new(([127, 0, 0, 1], 0).into());
    bad_ctrl_opts.control_bind = Some(([0, 0, 0, 0], 0).into());
    assert!(
        horon_network_sdk::serve_with_options(bad_ctrl_store, Identity::generate(), bad_ctrl_opts)
            .await
            .is_err()
    );

    let client = Client::new(
        Endpoint {
            url: format!("http://{addr}"),
            relay: relay_pub,
        },
        "admin".into(),
        admin_id,
    )
    .unwrap();
    client
        .call(Action::Create {
            room: "bounds".into(),
            e2ee: false,
            responders: None,
            require_all: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap();
    assert!(
        client
            .call(Action::History {
                room: "bounds".into(),
                after: -1,
                thread: None,
            })
            .await
            .is_err()
    );
    assert!(
        client
            .call(Action::History {
                room: "bounds".into(),
                after: 0,
                thread: Some(0),
            })
            .await
            .is_err()
    );
    client.call(Action::Shutdown).await.unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn websocket_client_reuses_connection_and_recovers_after_close() {
    let (_dir, addr, relay_pub, admin_id, task) = start_relay().await;
    let ws_client = Client::new(
        Endpoint {
            url: format!("ws://{addr}"),
            relay: relay_pub,
        },
        "admin".into(),
        admin_id,
    )
    .unwrap();

    for i in 0..5 {
        let rooms = ws_client.call(Action::Rooms).await.unwrap();
        assert!(rooms.is_array(), "call {i} should return rooms");
    }
    ws_client.call(Action::Shutdown).await.unwrap();
    task.await.unwrap().unwrap();
    assert!(ws_client.call(Action::Rooms).await.is_err());
}

#[cfg(unix)]
#[tokio::test]
async fn reuseport_handover_serves_new_instance_and_drains_old_gracefully() {
    use horon_network_sdk::{ServeOptions, serve_with_options};

    let dir = tempfile::tempdir().unwrap();
    let relay_id = Identity::generate();
    let relay_pub = relay_id.public();
    let admin_id = Identity::generate();
    let admin_fp = admin_id.public().fingerprint();
    let db_path = dir.path().join("handover.db");
    let store1 = Store::init(&db_path, [37; 32], &admin_fp).unwrap();

    // Pick a free non-ephemeral loopback port.
    let port = (20000u16 + (std::process::id() as u16 % 2000)..23000)
        .find(|&p| TcpListener::bind(("127.0.0.1", p)).is_ok())
        .unwrap();
    let bind: std::net::SocketAddr = ([127, 0, 0, 1], port).into();

    let ready1 = dir.path().join("ready1.json");
    let mut opts1 = ServeOptions::new(bind);
    opts1.control_bind = Some(([127, 0, 0, 1], 0).into());
    opts1.ready_file = Some(ready1.clone());
    let relay_id_copy: Identity =
        serde_json::from_slice(&serde_json::to_vec(&relay_id).unwrap()).unwrap();
    let task1 = tokio::spawn(async move { serve_with_options(store1, relay_id, opts1).await });

    for _ in 0..100 {
        if ready1.is_file() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let meta1: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&ready1).unwrap()).unwrap();
    let ctrl1 = meta1["control_addr"].as_str().unwrap().to_owned();

    // Start second instance with handover=true on the exact same port.
    let store2 = Store::load(&db_path, [37; 32]).unwrap();
    let ready2 = dir.path().join("ready2.json");
    let mut opts2 = ServeOptions::new(bind);
    opts2.handover = true;
    opts2.control_bind = Some(([127, 0, 0, 1], 0).into());
    opts2.ready_file = Some(ready2.clone());
    let task2 = tokio::spawn(async move { serve_with_options(store2, relay_id_copy, opts2).await });

    for _ in 0..100 {
        if ready2.is_file() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let meta2: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&ready2).unwrap()).unwrap();
    let ctrl2 = meta2["control_addr"].as_str().unwrap().to_owned();
    assert_ne!(ctrl1, ctrl2);

    // Probe the new instance directly through its control listener.
    let http = reqwest::Client::new();
    let health2_bytes = http
        .get(format!("http://{ctrl2}/health"))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let health2: serde_json::Value = serde_json::from_slice(&health2_bytes).unwrap();
    assert_eq!(health2["ok"], true);
    assert_eq!(health2["protocol"]["min"], 1);

    // An unauthorized non-handover bind on the occupied address must still be refused.
    let store_conflict = Store::load(&db_path, [37; 32]).unwrap();
    let conflict_err = serve_with_options(
        store_conflict,
        Identity::generate(),
        ServeOptions::new(bind),
    )
    .await
    .unwrap_err();
    assert!(
        format!("{conflict_err:#}").contains(&bind.to_string()),
        "expected occupied address error, got: {conflict_err:#}"
    );

    let admin_bytes = serde_json::to_vec(&admin_id).unwrap();
    let ctrl1_client = Client::new(
        Endpoint {
            url: format!("http://{ctrl1}"),
            relay: relay_pub.clone(),
        },
        "admin".into(),
        serde_json::from_slice(&admin_bytes).unwrap(),
    )
    .unwrap();
    let public_client = Client::new(
        Endpoint {
            url: format!("http://{bind}"),
            relay: relay_pub.clone(),
        },
        "admin".into(),
        serde_json::from_slice(&admin_bytes).unwrap(),
    )
    .unwrap();
    let ws_client = Client::new(
        Endpoint {
            url: format!("ws://{bind}"),
            relay: relay_pub.clone(),
        },
        "admin".into(),
        serde_json::from_slice(&admin_bytes).unwrap(),
    )
    .unwrap();

    // Verify active WS + HTTP work before, during, and after draining instance 1.
    ws_client.call(Action::Rooms).await.unwrap();
    ctrl1_client.call(Action::Shutdown).await.unwrap();
    task1.await.unwrap().unwrap();

    // Instance 2 continues serving seamlessly on the same public port.
    assert!(public_client.call(Action::Rooms).await.unwrap().is_array());
    assert!(ws_client.call(Action::Rooms).await.unwrap().is_array());

    // Shut down instance 2 cleanly via its control listener.
    let ctrl2_client = Client::new(
        Endpoint {
            url: format!("http://{ctrl2}"),
            relay: relay_pub,
        },
        "admin".into(),
        admin_id,
    )
    .unwrap();
    ctrl2_client.call(Action::Shutdown).await.unwrap();
    task2.await.unwrap().unwrap();
}

#[tokio::test]
async fn e2ee_room_hides_plaintext_from_relay_operator_and_rotates_on_removal() {
    let (dir, addr, relay_pub, admin_id, task) = start_relay().await;
    let admin_fp = admin_id.public().fingerprint();
    let alice_id = Identity::generate();
    let alice_fp = alice_id.public().fingerprint();
    let endpoint = Endpoint {
        url: format!("http://{addr}"),
        relay: relay_pub,
    };
    let admin = Client::new(endpoint.clone(), "admin".into(), admin_id).unwrap();
    let alice = Client::new(endpoint, "alice".into(), alice_id).unwrap();

    // Admin creates an E2EE room, enrolls Alice, and invites her.
    admin
        .call(Action::Create {
            room: "vault".into(),
            e2ee: true,
            responders: None,
            require_all: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap();
    admin
        .call(Action::Register {
            id: "alice".into(),
            fingerprint: alice_fp,
            human: true,
            capability: "chat".into(),
        })
        .await
        .unwrap();
    admin
        .call(Action::Invite {
            room: "vault".into(),
            peer: "alice".into(),
        })
        .await
        .unwrap();
    // Joining authenticates Alice and registers her verified X-Wing/ML-DSA public key.
    alice
        .call(Action::Join {
            room: "vault".into(),
        })
        .await
        .unwrap();

    // Admin sends a secret message; SDK wraps the epoch-1 key for Alice and encrypts client-side.
    let secret_1 = "QUANTUM-E2EE-SECRET-ALPHA-9182";
    let secret_2 = "ALICE-E2EE-REPLY-BETA-7364";
    admin
        .call(Action::Send {
            room: "vault".into(),
            text: secret_1.into(),
            parent: None,
            id: Some("e2ee-1".into()),
            permit: None,
            link: Some("https://secret.horon.example/spec".into()),
            attachment: Some("blueprint.pdf".into()),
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

    // Alice transparently unwraps the epoch-1 key and decrypts the message.
    let alice_hist = alice
        .call(Action::History {
            room: "vault".into(),
            after: 0,
            thread: None,
        })
        .await
        .unwrap();
    assert_eq!(alice_hist[0]["e2ee"], true);
    assert_eq!(alice_hist[0]["decrypted"], true);
    assert_eq!(alice_hist[0]["untrusted"]["text"], secret_1);
    assert_eq!(
        alice_hist[0]["untrusted"]["link"],
        "https://secret.horon.example/spec"
    );
    assert_eq!(alice_hist[0]["untrusted"]["attachment"], "blueprint.pdf");

    // Alice replies inside the E2EE room and admin decrypts it.
    alice
        .call(Action::Send {
            room: "vault".into(),
            text: secret_2.into(),
            parent: Some(1),
            id: Some("e2ee-2".into()),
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
    let admin_hist = admin
        .call(Action::History {
            room: "vault".into(),
            after: 0,
            thread: None,
        })
        .await
        .unwrap();
    assert_eq!(admin_hist[1]["decrypted"], true);
    assert_eq!(admin_hist[1]["untrusted"]["text"], secret_2);

    // Removing Alice advances epoch to 2 and rotates the E2EE room key; Alice can no longer read.
    admin
        .call(Action::Role {
            room: "vault".into(),
            peer: "alice".into(),
            role: "remove".into(),
        })
        .await
        .unwrap();
    let secret_3 = "POST-REMOVAL-EPOCH-2-GAMMA-5519";
    admin
        .call(Action::Send {
            room: "vault".into(),
            text: secret_3.into(),
            parent: None,
            id: Some("e2ee-3".into()),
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
        alice
            .call(Action::History {
                room: "vault".into(),
                after: 0,
                thread: None,
            })
            .await
            .is_err()
    );
    let admin_post = admin
        .call(Action::History {
            room: "vault".into(),
            after: 2,
            thread: None,
        })
        .await
        .unwrap();
    assert_eq!(admin_post[0]["epoch"], 2);
    assert_eq!(admin_post[0]["decrypted"], true);
    assert_eq!(admin_post[0]["untrusted"]["text"], secret_3);

    admin.call(Action::Shutdown).await.unwrap();
    task.await.unwrap().unwrap();

    // Compromise simulation: even with full disk access AND `store.key`, the relay operator
    // sees only opaque `e2ee_v1:` ciphertext and NEVER any plaintext secret.
    let db_path = dir.path().join("relay.db");
    let raw_bytes = std::fs::read(&db_path).unwrap();
    for secret in [secret_1, secret_2, secret_3, "blueprint.pdf"] {
        assert!(
            !raw_bytes
                .windows(secret.len())
                .any(|w| w == secret.as_bytes()),
            "raw relay.db leaked E2EE secret {secret}"
        );
    }
    let mut store = Store::load(&db_path, [31; 32]).unwrap();
    let server_hist = store
        .apply(
            &admin_fp,
            horon_network_sdk::Request {
                actor: "admin".into(),
                nonce: horon_network_sdk::random_id(),
                time: horon_network_sdk::now(),
                action: Action::History {
                    room: "vault".into(),
                    after: 0,
                    thread: None,
                },
            },
            horon_network_sdk::now(),
        )
        .unwrap();
    let server_json = serde_json::to_string(&server_hist).unwrap();
    assert_eq!(server_hist.as_array().unwrap().len(), 3);
    for row in server_hist.as_array().unwrap() {
        assert_eq!(row["e2ee"], true);
        assert!(
            row["untrusted"]["ciphertext"]
                .as_str()
                .unwrap()
                .starts_with("e2ee_v1:")
        );
    }
    for secret in [secret_1, secret_2, secret_3, "blueprint.pdf"] {
        assert!(
            !server_json.contains(secret),
            "relay operator with store.key could read E2EE secret {secret}"
        );
    }
}

#[tokio::test]
async fn revoke_invalidates_lost_device_across_e2ee_rooms_and_rotates_keys() {
    let (_dir, addr, relay_pub, admin_id, task) = start_relay().await;
    let laptop_id = Identity::generate();
    let bob_id = Identity::generate();
    let laptop_fp = laptop_id.public().fingerprint();
    let bob_fp = bob_id.public().fingerprint();
    let endpoint = Endpoint {
        url: format!("http://{addr}"),
        relay: relay_pub,
    };
    let admin = Client::new(endpoint.clone(), "admin".into(), admin_id).unwrap();
    let laptop = Client::new(endpoint.clone(), "laptop".into(), laptop_id).unwrap();
    let bob = Client::new(endpoint.clone(), "bob".into(), bob_id).unwrap();

    for (name, fp) in [("laptop", laptop_fp), ("bob", bob_fp)] {
        admin
            .call(Action::Register {
                id: name.into(),
                fingerprint: fp,
                human: true,
                capability: "chat".into(),
            })
            .await
            .unwrap();
    }
    for room in ["vault-a", "vault-b"] {
        admin
            .call(Action::Create {
                room: room.into(),
                e2ee: true,
                responders: None,
                require_all: false,
                deadline: None,
                max_retries: None,
            })
            .await
            .unwrap();
        for peer in ["laptop", "bob"] {
            admin
                .call(Action::Invite {
                    room: room.into(),
                    peer: peer.into(),
                })
                .await
                .unwrap();
        }
        laptop
            .call(Action::Join { room: room.into() })
            .await
            .unwrap();
        bob.call(Action::Join { room: room.into() }).await.unwrap();
    }

    // Revoke the lost laptop across all rooms in one atomic admin call.
    let revoked = admin
        .call(Action::Revoke {
            id: "laptop".into(),
        })
        .await
        .unwrap();
    assert_eq!(revoked["revoked"], "laptop");
    assert_eq!(revoked["rooms_rotated"], 2);
    assert!(laptop.call(Action::Rooms).await.is_err());

    // Remaining member Bob transparently receives the newly rotated epoch-2 key on send.
    admin
        .call(Action::Send {
            room: "vault-a".into(),
            text: "post-revoke-secret".into(),
            parent: None,
            id: Some("after-revoke-1".into()),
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
    let bob_hist = bob
        .call(Action::History {
            room: "vault-a".into(),
            after: 0,
            thread: None,
        })
        .await
        .unwrap();
    assert_eq!(bob_hist[0]["epoch"], 2);
    assert_eq!(bob_hist[0]["decrypted"], true);
    assert_eq!(bob_hist[0]["untrusted"]["text"], "post-revoke-secret");

    // Rotating Bob's identity purges stale wrapped keys so Bob's new keypair cleanly
    // receives epoch-3 keys without choking on epoch-2 keys wrapped to his old X-Wing key.
    let bob_new_id = Identity::generate();
    admin
        .call(Action::Rekey {
            id: "bob".into(),
            fingerprint: bob_new_id.public().fingerprint(),
        })
        .await
        .unwrap();
    assert!(bob.call(Action::Rooms).await.is_err());
    let bob_new = Client::new(endpoint, "bob".into(), bob_new_id).unwrap();
    bob_new.call(Action::Rooms).await.unwrap();
    admin
        .call(Action::Send {
            room: "vault-a".into(),
            text: "post-rekey-secret".into(),
            parent: None,
            id: Some("after-rekey-1".into()),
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
    let bob_new_hist = bob_new
        .call(Action::History {
            room: "vault-a".into(),
            after: 0,
            thread: None,
        })
        .await
        .unwrap();
    assert_eq!(bob_new_hist[0]["decrypted"], false);
    assert_eq!(bob_new_hist[1]["epoch"], 3);
    assert_eq!(bob_new_hist[1]["decrypted"], true);
    assert_eq!(bob_new_hist[1]["untrusted"]["text"], "post-rekey-secret");

    admin.call(Action::Shutdown).await.unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn unauthenticated_websocket_ping_flood_is_disconnected_without_exhausting_slots() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::{connect_async, tungstenite::Message};

    let (_dir, addr, relay_pub, admin_id, task) = start_relay().await;
    let (mut ws, _) = connect_async(format!("ws://{addr}/v1/ws")).await.unwrap();

    // Exceeding the unauthenticated Ping cap forces the relay to close the socket.
    for i in 0..4u8 {
        if ws.send(Message::Ping(vec![i].into())).await.is_err() {
            break;
        }
    }
    let closed = tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(item) = ws.next().await {
            match item {
                Ok(Message::Close(_)) | Err(_) => return true,
                Ok(_) => continue,
            }
        }
        true
    })
    .await
    .unwrap_or(false);
    assert!(
        closed,
        "relay should promptly disconnect unauthenticated WebSocket ping floods"
    );

    // Text frames on /v1/ws violate the binary-sealed protocol and are closed with 1008.
    let (mut ws_text, _) = connect_async(format!("ws://{addr}/v1/ws")).await.unwrap();
    ws_text
        .send(Message::Text("plaintext".into()))
        .await
        .unwrap();
    let text_close_code = tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(item) = ws_text.next().await {
            if let Ok(Message::Close(Some(frame))) = item {
                return Some(u16::from(frame.code));
            }
        }
        None
    })
    .await
    .unwrap();
    assert_eq!(text_close_code, Some(1008));

    // Legitimate authenticated WebSocket client still works and reuses its slot cleanly.
    let ws_client = Client::new(
        Endpoint {
            url: format!("ws://{addr}"),
            relay: relay_pub,
        },
        "admin".into(),
        admin_id,
    )
    .unwrap();
    assert!(ws_client.call(Action::Rooms).await.unwrap().is_array());

    // Open an active WebSocket before Shutdown and verify it receives RFC 6455 Close 1012.
    let (mut ws_restart, _) = connect_async(format!("ws://{addr}/v1/ws")).await.unwrap();
    ws_client.call(Action::Shutdown).await.unwrap();
    let close_code = tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(item) = ws_restart.next().await {
            if let Ok(Message::Close(Some(frame))) = item {
                return Some(u16::from(frame.code));
            }
        }
        None
    })
    .await
    .unwrap();
    assert_eq!(
        close_code,
        Some(1012),
        "relay shutdown should send WebSocket close code 1012 (service restart)"
    );
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn e2ee_direct_message_hides_plaintext_and_rejects_downgrade() {
    let (dir, addr, relay_pub, admin_id, task) = start_relay().await;
    let alice_id = Identity::generate();
    let alice_bytes = serde_json::to_vec(&alice_id).unwrap();
    let alice_fp = alice_id.public().fingerprint();
    let bob_id = Identity::generate();
    let bob_fp = bob_id.public().fingerprint();
    let endpoint = Endpoint {
        url: format!("http://{addr}"),
        relay: relay_pub,
    };
    let admin = Client::new(endpoint.clone(), "admin".into(), admin_id).unwrap();
    let alice = Client::new(endpoint.clone(), "alice".into(), alice_id).unwrap();

    for (id, fp) in [("alice", alice_fp), ("bob", bob_fp)] {
        admin
            .call(Action::Register {
                id: id.into(),
                fingerprint: fp,
                human: true,
                capability: "chat".into(),
            })
            .await
            .unwrap();
    }
    // Alice authenticates once so her verified X-Wing + ML-DSA public key is available.
    alice.call(Action::Rooms).await.unwrap();

    let dm = admin
        .call(Action::Dm {
            peer: "alice".into(),
            e2ee: true,
        })
        .await
        .unwrap();
    let room = dm["room"].as_str().unwrap().to_owned();
    assert_eq!(room, "dm:admin:alice");
    assert_eq!(dm["e2ee"], true);

    let dm_secret_1 = "E2EE-DM-SECRET-ONE-6612";
    let dm_secret_2 = "E2EE-DM-REPLY-TWO-8834";
    admin
        .call(Action::Send {
            room: room.clone(),
            text: dm_secret_1.into(),
            parent: None,
            id: Some("dm-e2ee-1".into()),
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
    let alice_hist = alice
        .call(Action::History {
            room: room.clone(),
            after: 0,
            thread: None,
        })
        .await
        .unwrap();
    assert_eq!(alice_hist[0]["e2ee"], true);
    assert_eq!(alice_hist[0]["decrypted"], true);
    assert_eq!(alice_hist[0]["untrusted"]["text"], dm_secret_1);

    alice
        .call(Action::Send {
            room: room.clone(),
            text: dm_secret_2.into(),
            parent: Some(1),
            id: Some("dm-e2ee-2".into()),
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
    let admin_hist = admin
        .call(Action::History {
            room: room.clone(),
            after: 0,
            thread: None,
        })
        .await
        .unwrap();
    assert_eq!(admin_hist[1]["decrypted"], true);
    assert_eq!(admin_hist[1]["untrusted"]["text"], dm_secret_2);

    // Cold E2EE client sends with a single Keys sync (Metrics + Keys + Send = +3 requests),
    // and warm subsequent E2EE sends complete in 1 RPC (Metrics + Send = +2 requests).
    let cold_alice = Client::new(
        endpoint,
        "alice".into(),
        serde_json::from_slice(&alice_bytes).unwrap(),
    )
    .unwrap();
    let reqs_before = admin.call(Action::Metrics).await.unwrap()["requests"]
        .as_i64()
        .unwrap();
    cold_alice
        .call(Action::Send {
            room: room.clone(),
            text: "cold-client-single-sync".into(),
            parent: Some(1),
            id: Some("dm-e2ee-3".into()),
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
    let reqs_after_cold = admin.call(Action::Metrics).await.unwrap()["requests"]
        .as_i64()
        .unwrap();
    assert_eq!(
        reqs_after_cold - reqs_before,
        3,
        "cold E2EE send must not duplicate sync_room_keys"
    );
    cold_alice
        .call(Action::Send {
            room,
            text: "warm-client-one-rpc".into(),
            parent: Some(1),
            id: Some("dm-e2ee-4".into()),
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
    let reqs_after_warm = admin.call(Action::Metrics).await.unwrap()["requests"]
        .as_i64()
        .unwrap();
    assert_eq!(
        reqs_after_warm - reqs_after_cold,
        2,
        "warm E2EE send should complete in 1 RPC without redundant Keys sync"
    );

    // Opening a plaintext DM with Bob and later asking for `--e2ee` fails closed.
    let plain_dm = admin
        .call(Action::Dm {
            peer: "bob".into(),
            e2ee: false,
        })
        .await
        .unwrap();
    assert_eq!(plain_dm["e2ee"], false);
    assert!(
        admin
            .call(Action::Dm {
                peer: "bob".into(),
                e2ee: true,
            })
            .await
            .is_err()
    );
    assert!(
        admin
            .call(Action::Send {
                room: "dm:admin:bob".into(),
                text: "bad link".into(),
                parent: None,
                id: Some("bad-link-dm".into()),
                permit: None,
                link: Some("https://horon.ai/path\\escape".into()),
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

    // Sending to a DM after the peer is revoked returns a clean domain error.
    admin
        .call(Action::Revoke { id: "bob".into() })
        .await
        .unwrap();
    let dm_err = admin
        .call(Action::Send {
            room: "dm:admin:bob".into(),
            text: "hello after revoke".into(),
            parent: None,
            id: Some("dm-after-revoke".into()),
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
        .unwrap_err();
    assert!(
        dm_err.to_string().contains("DM peer unavailable"),
        "unexpected error: {dm_err}"
    );

    admin.call(Action::Shutdown).await.unwrap();
    task.await.unwrap().unwrap();

    let raw_db = std::fs::read(dir.path().join("relay.db")).unwrap();
    for secret in [dm_secret_1, dm_secret_2] {
        assert!(
            !raw_db.windows(secret.len()).any(|w| w == secret.as_bytes()),
            "raw relay.db leaked E2EE DM secret {secret}"
        );
    }
}

#[tokio::test]
async fn e2ee_owner_sorting_after_members_persists_owner_key_first_and_survives_restart() {
    let (_dir, addr, relay_pub, admin_id, task) = start_relay().await;
    let zoe_id = Identity::generate();
    let zoe_bytes = serde_json::to_vec(&zoe_id).unwrap();
    let zoe_fp = zoe_id.public().fingerprint();
    let alice_id = Identity::generate();
    let alice_fp = alice_id.public().fingerprint();
    let aaron_id = Identity::generate();
    let aaron_fp = aaron_id.public().fingerprint();

    let endpoint = Endpoint {
        url: format!("http://{addr}"),
        relay: relay_pub,
    };
    let admin = Client::new(endpoint.clone(), "admin".into(), admin_id).unwrap();
    for (id, fp) in [("zoe", zoe_fp), ("alice", alice_fp), ("aaron", aaron_fp)] {
        admin
            .call(Action::Register {
                id: id.into(),
                fingerprint: fp,
                human: true,
                capability: "chat".into(),
            })
            .await
            .unwrap();
    }

    let zoe = Client::new(endpoint.clone(), "zoe".into(), zoe_id).unwrap();
    let alice = Client::new(endpoint.clone(), "alice".into(), alice_id).unwrap();
    let aaron = Client::new(endpoint.clone(), "aaron".into(), aaron_id).unwrap();

    // Zoe (alphabetically after Alice & Aaron) owns an E2EE room.
    zoe.call(Action::Create {
        room: "zoe-vault".into(),
        e2ee: true,
        responders: None,
        require_all: false,
        deadline: None,
        max_retries: None,
    })
    .await
    .unwrap();
    zoe.call(Action::Invite {
        room: "zoe-vault".into(),
        peer: "alice".into(),
    })
    .await
    .unwrap();
    alice
        .call(Action::Join {
            room: "zoe-vault".into(),
        })
        .await
        .unwrap();
    zoe.call(Action::Send {
        room: "zoe-vault".into(),
        text: "zoe-msg-1".into(),
        parent: None,
        id: Some("z1".into()),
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

    // Simulate a fresh CLI process for Zoe (empty in-memory key cache) adding Aaron later.
    let zoe_restarted = Client::new(
        endpoint.clone(),
        "zoe".into(),
        serde_json::from_slice(&zoe_bytes).unwrap(),
    )
    .unwrap();
    zoe_restarted
        .call(Action::Invite {
            room: "zoe-vault".into(),
            peer: "aaron".into(),
        })
        .await
        .unwrap();
    aaron
        .call(Action::Join {
            room: "zoe-vault".into(),
        })
        .await
        .unwrap();
    zoe_restarted
        .call(Action::Send {
            room: "zoe-vault".into(),
            text: "zoe-msg-2".into(),
            parent: None,
            id: Some("z2".into()),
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

    // Both Alice and Aaron decrypt both messages under the single consistent epoch-1 key.
    for client in [&alice, &aaron, &zoe_restarted] {
        let hist = client
            .call(Action::History {
                room: "zoe-vault".into(),
                after: 0,
                thread: None,
            })
            .await
            .unwrap();
        assert_eq!(hist[0]["decrypted"], true);
        assert_eq!(hist[0]["untrusted"]["text"], "zoe-msg-1");
        assert_eq!(hist[1]["decrypted"], true);
        assert_eq!(hist[1]["untrusted"]["text"], "zoe-msg-2");
    }

    // Rekeying the room owner invalidates warm member caches for old owner keys and cleanly
    // transitions warm clients to epoch-2 keys signed by the owner's new identity.
    let zoe_v2_id = Identity::generate();
    admin
        .call(Action::Rekey {
            id: "zoe".into(),
            fingerprint: zoe_v2_id.public().fingerprint(),
        })
        .await
        .unwrap();
    let zoe_v2 = Client::new(endpoint, "zoe".into(), zoe_v2_id).unwrap();
    zoe_v2
        .call(Action::Send {
            room: "zoe-vault".into(),
            text: "zoe-msg-3-rekeyed".into(),
            parent: None,
            id: Some("z3".into()),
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
    let alice_after_owner_rekey = alice
        .call(Action::History {
            room: "zoe-vault".into(),
            after: 0,
            thread: None,
        })
        .await
        .unwrap();
    assert_eq!(alice_after_owner_rekey[0]["decrypted"], false);
    assert_eq!(alice_after_owner_rekey[2]["epoch"], 2);
    assert_eq!(alice_after_owner_rekey[2]["decrypted"], true);
    assert_eq!(
        alice_after_owner_rekey[2]["untrusted"]["text"],
        "zoe-msg-3-rekeyed"
    );

    // Warm Aaron (still caching stale epoch 1) automatically syncs epoch 2 on send and succeeds.
    aaron
        .call(Action::Send {
            room: "zoe-vault".into(),
            text: "aaron-auto-resync-epoch-2".into(),
            parent: None,
            id: Some("aaron-e2".into()),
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
    let zoe_after_aaron = zoe_v2
        .call(Action::History {
            room: "zoe-vault".into(),
            after: 3,
            thread: None,
        })
        .await
        .unwrap();
    assert_eq!(zoe_after_aaron[0]["epoch"], 2);
    assert_eq!(zoe_after_aaron[0]["decrypted"], true);
    assert_eq!(
        zoe_after_aaron[0]["untrusted"]["text"],
        "aaron-auto-resync-epoch-2"
    );

    admin.call(Action::Shutdown).await.unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn e2ee_tampered_wrapped_key_fails_closed_as_rejected() {
    let (_dir, addr, relay_pub, admin_id, task) = start_relay().await;
    let admin_bytes = serde_json::to_vec(&admin_id).unwrap();
    let admin_signer: Identity = serde_json::from_slice(&admin_bytes).unwrap();
    let bob_id = Identity::generate();
    let bob_pub = bob_id.public();
    let bob_fp = bob_pub.fingerprint();

    let endpoint = Endpoint {
        url: format!("http://{addr}"),
        relay: relay_pub,
    };
    let admin = Client::new(endpoint.clone(), "admin".into(), admin_id).unwrap();
    admin
        .call(Action::Register {
            id: "bob".into(),
            fingerprint: bob_fp,
            human: true,
            capability: "chat".into(),
        })
        .await
        .unwrap();
    admin
        .call(Action::Create {
            room: "tamper-vault".into(),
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
            room: "tamper-vault".into(),
            peer: "bob".into(),
        })
        .await
        .unwrap();
    let bob = Client::new(endpoint, "bob".into(), bob_id).unwrap();
    bob.call(Action::Join {
        room: "tamper-vault".into(),
    })
    .await
    .unwrap();

    // Publish a structurally valid but bit-flipped wrapped room key for Bob.
    let wrapped =
        horon_network_crypto::wrap_room_key(&admin_signer, &bob_pub, "tamper-vault", 1, &[7; 32])
            .unwrap();
    let mut tampered = serde_json::to_value(&wrapped).unwrap();
    let sealed_b64 = tampered["sealed"].as_str().unwrap().to_owned();
    let mut chars: Vec<char> = sealed_b64.chars().collect();
    chars[0] = if chars[0] == 'A' { 'B' } else { 'A' };
    tampered["sealed"] = serde_json::Value::String(chars.into_iter().collect());

    admin
        .call(Action::PublishKey {
            room: "tamper-vault".into(),
            epoch: 1,
            recipient: "bob".into(),
            wrapped: tampered,
        })
        .await
        .unwrap();

    let sync_err = bob.sync_room_keys("tamper-vault").await.unwrap_err();
    assert!(
        sync_err.is::<Rejected>(),
        "tampered wrapped key must fail closed as Rejected, got: {sync_err:#}"
    );
    let send_err = bob
        .call(Action::Send {
            room: "tamper-vault".into(),
            text: "must-not-queue-offline".into(),
            parent: None,
            id: Some("tamper-send-1".into()),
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
        .unwrap_err();
    assert!(
        send_err.is::<Rejected>(),
        "send with tampered wrapped key must fail closed as Rejected, got: {send_err:#}"
    );

    admin.call(Action::Shutdown).await.unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn e2ee_reply_policy_and_require_all() {
    let (dir, addr, relay_pub, admin_id, task) = start_relay().await;
    let alice_id = Identity::generate();
    let bot_a_id = Identity::generate();
    let bot_b_id = Identity::generate();
    let bot_c_id = Identity::generate();

    let http_endpoint = Endpoint {
        url: format!("http://{addr}"),
        relay: relay_pub.clone(),
    };
    let ws_endpoint = Endpoint {
        url: format!("ws://{addr}"),
        relay: relay_pub,
    };

    let admin = Client::new(http_endpoint.clone(), "admin".into(), admin_id).unwrap();
    for (id, fp, human) in [
        ("alice", alice_id.public().fingerprint(), true),
        ("bot-a", bot_a_id.public().fingerprint(), false),
        ("bot-b", bot_b_id.public().fingerprint(), false),
        ("bot-c", bot_c_id.public().fingerprint(), false),
    ] {
        admin
            .call(Action::Register {
                id: id.into(),
                fingerprint: fp,
                human,
                capability: "chat".into(),
            })
            .await
            .unwrap();
    }

    let alice = Client::new(http_endpoint.clone(), "alice".into(), alice_id).unwrap();
    let bot_a = Client::new(ws_endpoint, "bot-a".into(), bot_a_id).unwrap();
    let bot_b = Client::new(http_endpoint.clone(), "bot-b".into(), bot_b_id).unwrap();
    let bot_c = Client::new(http_endpoint, "bot-c".into(), bot_c_id).unwrap();

    // Create an E2EE room with room-level responders and require_all defaults.
    admin
        .call(Action::Create {
            room: "e2ee-policy".into(),
            e2ee: true,
            responders: Some(vec!["bot-a".into(), "bot-b".into()]),
            require_all: true,
            deadline: Some(180),
            max_retries: Some(2),
        })
        .await
        .unwrap();

    for peer in ["alice", "bot-a", "bot-b", "bot-c"] {
        admin
            .call(Action::Invite {
                room: "e2ee-policy".into(),
                peer: peer.into(),
            })
            .await
            .unwrap();
    }
    for client in [&alice, &bot_a, &bot_b, &bot_c] {
        client
            .call(Action::Join {
                room: "e2ee-policy".into(),
            })
            .await
            .unwrap();
    }

    // Verify room policy visibility over HTTP and WebSocket transports.
    let room_pol = admin
        .call(Action::Policy {
            room: "e2ee-policy".into(),
            thread: None,
            message: None,
        })
        .await
        .unwrap();
    assert_eq!(room_pol["effective"]["source"], "room");
    assert_eq!(room_pol["effective"]["mode"], "allowlist");
    assert_eq!(
        room_pol["effective"]["responders"],
        serde_json::json!(["bot-a", "bot-b"])
    );
    assert_eq!(room_pol["effective"]["require_mode"], "all");
    assert_eq!(room_pol["effective"]["deadline_secs"], 180);
    assert_eq!(room_pol["effective"]["max_retries"], 2);

    let bot_a_pol = bot_a
        .call(Action::Policy {
            room: "e2ee-policy".into(),
            thread: None,
            message: None,
        })
        .await
        .unwrap();
    assert_eq!(bot_a_pol["effective"]["allowed_for_caller"], true);
    let bot_c_pol = bot_c
        .call(Action::Policy {
            room: "e2ee-policy".into(),
            thread: None,
            message: None,
        })
        .await
        .unwrap();
    assert_eq!(bot_c_pol["effective"]["allowed_for_caller"], false);

    // Owner sends E2EE message with --require-all before explicit key wrap sync;
    // SDK resyncs keys for newly joined members and preserves policy metadata on retry.
    let secret_1 = "E2EE-REQUIRE-ALL-SECRET-ALPHA-4411";
    let sent_1 = admin
        .call(Action::Send {
            room: "e2ee-policy".into(),
            text: secret_1.into(),
            parent: None,
            id: Some("pol-e2ee-1".into()),
            permit: None,
            link: None,
            attachment: None,
            ciphertext: None,
            epoch: None,
            responders: None,
            require_all: true,
            require: None,
            no_require: false,
            deadline: Some(120),
            max_retries: Some(2),
        })
        .await
        .unwrap();
    let seq_1 = sent_1["seq"].as_i64().unwrap();
    assert_eq!(sent_1["required"]["mode"], "all");
    assert_eq!(
        sent_1["required"]["actors"],
        serde_json::json!(["bot-a", "bot-b"])
    );
    assert_eq!(sent_1["required"]["max_retries"], 2);

    // Warm Alice on epoch 1 before member removal rotates the room epoch.
    let alice_e1 = alice
        .call(Action::History {
            room: "e2ee-policy".into(),
            after: 0,
            thread: None,
        })
        .await
        .unwrap();
    assert_eq!(alice_e1[0]["epoch"], 1);
    assert_eq!(alice_e1[0]["decrypted"], true);
    assert_eq!(alice_e1[0]["untrusted"]["text"], secret_1);

    // Allowed agents decrypt the E2EE root message, claim permits, and complete required turns.
    let reply_a = "BOT-A-E2EE-REQUIRED-REPLY-1199";
    let reply_b = "BOT-B-E2EE-REQUIRED-REPLY-2288";
    for (agent, reply_text, msg_id) in [
        (&bot_a, reply_a, "pol-e2ee-reply-a"),
        (&bot_b, reply_b, "pol-e2ee-reply-b"),
    ] {
        let hist = agent
            .call(Action::History {
                room: "e2ee-policy".into(),
                after: 0,
                thread: Some(seq_1),
            })
            .await
            .unwrap();
        assert_eq!(hist[0]["decrypted"], true);
        assert_eq!(hist[0]["untrusted"]["text"], secret_1);
        let claim = agent
            .call(Action::Claim {
                room: "e2ee-policy".into(),
                parent: seq_1,
                kind: "reply".into(),
            })
            .await
            .unwrap();
        let permit = claim["permit"].as_str().unwrap().to_owned();
        agent
            .call(Action::Send {
                room: "e2ee-policy".into(),
                text: reply_text.into(),
                parent: Some(seq_1),
                id: Some(msg_id.into()),
                permit: Some(permit),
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
    }

    let req_1 = bot_a
        .call(Action::RequiredStatus {
            room: "e2ee-policy".into(),
            thread: None,
            message: Some(seq_1),
        })
        .await
        .unwrap();
    assert_eq!(req_1["status"], "completed");
    assert_eq!(req_1["complete"], true);
    assert_eq!(req_1["answered"], serde_json::json!(["bot-a", "bot-b"]));
    assert_eq!(req_1["missing"], serde_json::json!([]));

    let admin_hist_1 = admin
        .call(Action::History {
            room: "e2ee-policy".into(),
            after: seq_1,
            thread: Some(seq_1),
        })
        .await
        .unwrap();
    assert_eq!(admin_hist_1[0]["decrypted"], true);
    assert_eq!(admin_hist_1[0]["untrusted"]["text"], reply_a);
    assert_eq!(admin_hist_1[1]["decrypted"], true);
    assert_eq!(admin_hist_1[1]["untrusted"]["text"], reply_b);

    // Removing bot-c rotates the E2EE room to epoch 2 while warm Alice still caches epoch 1.
    admin
        .call(Action::Role {
            room: "e2ee-policy".into(),
            peer: "bot-c".into(),
            role: "remove".into(),
        })
        .await
        .unwrap();

    // Warm Alice sends with narrowed --responders and explicit --require; SDK hits epoch resync
    // (epoch 1 -> 2) and must preserve all 6 policy fields across the retry.
    let denied_before_resync = admin.call(Action::Metrics).await.unwrap()["denied"]
        .as_i64()
        .unwrap();
    let secret_2 = "ALICE-EPOCH2-RESYNC-SECRET-7733";
    let sent_2 = alice
        .call(Action::Send {
            room: "e2ee-policy".into(),
            text: secret_2.into(),
            parent: None,
            id: Some("pol-e2ee-2".into()),
            permit: None,
            link: None,
            attachment: None,
            ciphertext: None,
            epoch: None,
            responders: Some(vec!["bot-a".into()]),
            require_all: false,
            require: Some(vec!["bot-a".into()]),
            no_require: false,
            deadline: Some(90),
            max_retries: Some(3),
        })
        .await
        .unwrap();
    let denied_after_resync = admin.call(Action::Metrics).await.unwrap()["denied"]
        .as_i64()
        .unwrap();
    assert_eq!(
        denied_after_resync - denied_before_resync,
        1,
        "warm Alice must hit stale-epoch rejection once before resyncing and retrying"
    );
    let seq_2 = sent_2["seq"].as_i64().unwrap();
    assert_eq!(sent_2["required"]["mode"], "explicit");
    assert_eq!(sent_2["required"]["actors"], serde_json::json!(["bot-a"]));
    assert_eq!(sent_2["required"]["max_retries"], 3);

    let msg_2_pol = admin
        .call(Action::Policy {
            room: "e2ee-policy".into(),
            thread: None,
            message: Some(seq_2),
        })
        .await
        .unwrap();
    assert_eq!(msg_2_pol["effective"]["source"], "message");
    assert_eq!(msg_2_pol["effective"]["mode"], "allowlist");
    assert_eq!(
        msg_2_pol["effective"]["responders"],
        serde_json::json!(["bot-a"])
    );
    assert_eq!(msg_2_pol["effective"]["require_mode"], "explicit");
    assert_eq!(
        msg_2_pol["effective"]["required"],
        serde_json::json!(["bot-a"])
    );
    assert_eq!(msg_2_pol["effective"]["deadline_secs"], 90);
    assert_eq!(msg_2_pol["effective"]["max_retries"], 3);

    let bot_a_hist_2 = bot_a
        .call(Action::History {
            room: "e2ee-policy".into(),
            after: seq_2 - 1,
            thread: Some(seq_2),
        })
        .await
        .unwrap();
    assert_eq!(bot_a_hist_2[0]["epoch"], 2);
    assert_eq!(bot_a_hist_2[0]["decrypted"], true);
    assert_eq!(bot_a_hist_2[0]["untrusted"]["text"], secret_2);

    let claim_2 = bot_a
        .call(Action::Claim {
            room: "e2ee-policy".into(),
            parent: seq_2,
            kind: "reply".into(),
        })
        .await
        .unwrap();
    let reply_a_e2 = "BOT-A-EPOCH2-REPLY-5544";
    bot_a
        .call(Action::Send {
            room: "e2ee-policy".into(),
            text: reply_a_e2.into(),
            parent: Some(seq_2),
            id: Some("pol-e2ee-reply-a2".into()),
            permit: Some(claim_2["permit"].as_str().unwrap().to_owned()),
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

    let req_2 = admin
        .call(Action::RequiredStatus {
            room: "e2ee-policy".into(),
            thread: None,
            message: Some(seq_2),
        })
        .await
        .unwrap();
    assert_eq!(req_2["status"], "completed");
    assert_eq!(req_2["complete"], true);
    assert_eq!(req_2["answered"], serde_json::json!(["bot-a"]));

    // --no-require on an E2EE send suppresses the room's default require_all policy.
    let sent_no_req = admin
        .call(Action::Send {
            room: "e2ee-policy".into(),
            text: "E2EE-NO-REQUIRE-MSG-8821".into(),
            parent: None,
            id: Some("pol-e2ee-no-req".into()),
            permit: None,
            link: None,
            attachment: None,
            ciphertext: None,
            epoch: None,
            responders: None,
            require_all: false,
            require: None,
            no_require: true,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap();
    assert!(sent_no_req.get("required").is_none());

    // Pre-encrypted ciphertext path forwards policy fields verbatim.
    let pre_ct = horon_network_crypto::seal_e2ee_message(
        &[9; 32],
        "e2ee-policy",
        2,
        "admin",
        "pol-e2ee-pre-ct",
        None,
        br#"{"text":"pre-encrypted"}"#,
    )
    .unwrap();
    let sent_pre = admin
        .call(Action::Send {
            room: "e2ee-policy".into(),
            text: String::new(),
            parent: None,
            id: Some("pol-e2ee-pre-ct".into()),
            permit: None,
            link: None,
            attachment: None,
            ciphertext: Some(pre_ct),
            epoch: Some(2),
            responders: Some(vec!["bot-b".into()]),
            require_all: false,
            require: Some(vec!["bot-b".into()]),
            no_require: false,
            deadline: Some(75),
            max_retries: Some(1),
        })
        .await
        .unwrap();
    let pre_seq = sent_pre["seq"].as_i64().unwrap();
    assert_eq!(sent_pre["required"]["mode"], "explicit");
    assert_eq!(sent_pre["required"]["actors"], serde_json::json!(["bot-b"]));
    assert_eq!(sent_pre["required"]["max_retries"], 1);
    let pre_pol = admin
        .call(Action::Policy {
            room: "e2ee-policy".into(),
            thread: None,
            message: Some(pre_seq),
        })
        .await
        .unwrap();
    assert_eq!(
        pre_pol["effective"]["responders"],
        serde_json::json!(["bot-b"])
    );
    assert_eq!(pre_pol["effective"]["deadline_secs"], 75);

    // PolicyAudit records room creation policy, message overrides, and required tasks.
    let audit = admin
        .call(Action::PolicyAudit {
            room: "e2ee-policy".into(),
            limit: 50,
        })
        .await
        .unwrap();
    let audit_rows = audit.as_array().unwrap();
    assert!(
        audit_rows
            .iter()
            .any(|row| row["scope"] == "room" && row["change"] == "set"),
        "expected room policy audit row: {audit}"
    );
    assert!(
        audit_rows.iter().any(|row| row["scope"] == "message"
            && row["target_seq"] == seq_2
            && row["actor"] == "alice"
            && row["change"] == "require"),
        "expected alice epoch-2 require audit row: {audit}"
    );

    admin.call(Action::Shutdown).await.unwrap();
    task.await.unwrap().unwrap();

    // Relay SQLite never saw any E2EE message plaintext.
    let raw_db = std::fs::read(dir.path().join("relay.db")).unwrap();
    for secret in [
        secret_1,
        reply_a,
        reply_b,
        secret_2,
        reply_a_e2,
        "E2EE-NO-REQUIRE-MSG-8821",
    ] {
        assert!(
            !raw_db.windows(secret.len()).any(|w| w == secret.as_bytes()),
            "raw relay.db leaked E2EE secret {secret}"
        );
    }
}

#[tokio::test]
async fn reply_policy_rejected_surfaces_without_masking() {
    let (_dir, addr, relay_pub, admin_id, task) = start_relay().await;
    let alice_id = Identity::generate();
    let bot_ok_id = Identity::generate();
    let bot_no_id = Identity::generate();
    let bot_no_bytes = serde_json::to_vec(&bot_no_id).unwrap();

    let http_endpoint = Endpoint {
        url: format!("http://{addr}"),
        relay: relay_pub.clone(),
    };
    let ws_endpoint = Endpoint {
        url: format!("ws://{addr}"),
        relay: relay_pub,
    };

    let admin = Client::new(http_endpoint.clone(), "admin".into(), admin_id).unwrap();
    for (id, fp, human) in [
        ("alice", alice_id.public().fingerprint(), true),
        ("bot-ok", bot_ok_id.public().fingerprint(), false),
        ("bot-no", bot_no_id.public().fingerprint(), false),
    ] {
        admin
            .call(Action::Register {
                id: id.into(),
                fingerprint: fp,
                human,
                capability: "chat".into(),
            })
            .await
            .unwrap();
    }

    let alice = Client::new(http_endpoint.clone(), "alice".into(), alice_id).unwrap();
    let bot_ok = Client::new(http_endpoint.clone(), "bot-ok".into(), bot_ok_id).unwrap();
    let bot_no = Client::new(http_endpoint, "bot-no".into(), bot_no_id).unwrap();
    let bot_no_ws = Client::new(
        ws_endpoint,
        "bot-no".into(),
        serde_json::from_slice(&bot_no_bytes).unwrap(),
    )
    .unwrap();

    for (room, e2ee) in [("deny-e2ee", true), ("deny-plain", false)] {
        admin
            .call(Action::Create {
                room: room.into(),
                e2ee,
                responders: Some(vec!["bot-ok".into()]),
                require_all: false,
                deadline: None,
                max_retries: None,
            })
            .await
            .unwrap();
        for peer in ["alice", "bot-ok", "bot-no"] {
            admin
                .call(Action::Invite {
                    room: room.into(),
                    peer: peer.into(),
                })
                .await
                .unwrap();
        }
        for client in [&alice, &bot_ok, &bot_no] {
            client
                .call(Action::Join { room: room.into() })
                .await
                .unwrap();
        }
    }

    let e2ee_msg = admin
        .call(Action::Send {
            room: "deny-e2ee".into(),
            text: "root-e2ee".into(),
            parent: None,
            id: Some("deny-e2ee-1".into()),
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
    let plain_msg = admin
        .call(Action::Send {
            room: "deny-plain".into(),
            text: "root-plain".into(),
            parent: None,
            id: Some("deny-plain-1".into()),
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

    // Warm bot-no's E2EE key cache so Send hits the relay directly in a single RPC.
    bot_no.sync_room_keys("deny-e2ee").await.unwrap();
    bot_no.sync_room_keys("deny-plain").await.unwrap();

    let assert_single_rejected = |before: i64, after: i64, err: anyhow::Error, needle: &str| {
        assert!(
            err.is::<Rejected>(),
            "expected Rejected error containing '{needle}', got: {err:#}"
        );
        assert!(
            err.to_string().contains(needle),
            "expected error containing '{needle}', got: {err}"
        );
        assert_eq!(
            after - before,
            2,
            "policy denial must not be retried (expected +1 rejected RPC and +1 metrics RPC)"
        );
    };

    // 1. Excluded agent Claim denied on E2EE room (HTTP) and plaintext room (WS).
    let before = admin.call(Action::Metrics).await.unwrap()["requests"]
        .as_i64()
        .unwrap();
    let err = bot_no
        .call(Action::Claim {
            room: "deny-e2ee".into(),
            parent: e2ee_msg,
            kind: "reply".into(),
        })
        .await
        .unwrap_err();
    let after = admin.call(Action::Metrics).await.unwrap()["requests"]
        .as_i64()
        .unwrap();
    assert_single_rejected(before, after, err, "reply policy denied");

    let before = after;
    let err = bot_no_ws
        .call(Action::Claim {
            room: "deny-plain".into(),
            parent: plain_msg,
            kind: "reply".into(),
        })
        .await
        .unwrap_err();
    let after = admin.call(Action::Metrics).await.unwrap()["requests"]
        .as_i64()
        .unwrap();
    assert_single_rejected(before, after, err, "reply policy denied");

    // 2. Excluded agent Send denied on both E2EE loop and plaintext path.
    let before = after;
    let err = bot_no
        .call(Action::Send {
            room: "deny-e2ee".into(),
            text: "unallowed-e2ee".into(),
            parent: Some(e2ee_msg),
            id: Some("deny-send-e2ee".into()),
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
        .unwrap_err();
    let after = admin.call(Action::Metrics).await.unwrap()["requests"]
        .as_i64()
        .unwrap();
    assert_single_rejected(before, after, err, "reply policy denied");

    let before = after;
    let err = bot_no
        .call(Action::Send {
            room: "deny-plain".into(),
            text: "unallowed-plain".into(),
            parent: Some(plain_msg),
            id: Some("deny-send-plain".into()),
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
        .unwrap_err();
    let after = admin.call(Action::Metrics).await.unwrap()["requests"]
        .as_i64()
        .unwrap();
    assert_single_rejected(before, after, err, "reply policy denied");

    // 3. Non-owner human SetPolicy on room and widening Send denied as Rejected.
    let before = after;
    let err = alice
        .call(Action::SetPolicy {
            room: "deny-e2ee".into(),
            thread: None,
            message: None,
            responders: Some(vec!["all".into()]),
            require_all: false,
            require: None,
            no_require: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap_err();
    let after = admin.call(Action::Metrics).await.unwrap()["requests"]
        .as_i64()
        .unwrap();
    assert_single_rejected(before, after, err, "room owner required");

    let before = after;
    let err = alice
        .call(Action::Send {
            room: "deny-plain".into(),
            text: "widen-attempt".into(),
            parent: None,
            id: Some("deny-widen".into()),
            permit: None,
            link: None,
            attachment: None,
            ciphertext: None,
            epoch: None,
            responders: Some(vec!["bot-ok".into(), "bot-no".into()]),
            require_all: false,
            require: None,
            no_require: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap_err();
    let after = admin.call(Action::Metrics).await.unwrap()["requests"]
        .as_i64()
        .unwrap();
    assert_single_rejected(before, after, err, "non-owner cannot widen");

    // 4. Non-owner PolicyAudit (an idempotent-classified action) still surfaces Rejected in 1 RPC.
    let before = after;
    let err = alice
        .call(Action::PolicyAudit {
            room: "deny-e2ee".into(),
            limit: 10,
        })
        .await
        .unwrap_err();
    let after = admin.call(Action::Metrics).await.unwrap()["requests"]
        .as_i64()
        .unwrap();
    assert_single_rejected(before, after, err, "room owner or administrator required");

    // 5. Agent SetPolicy denied over both HTTP and WS.
    let before = after;
    let err = bot_ok
        .call(Action::SetPolicy {
            room: "deny-e2ee".into(),
            thread: None,
            message: None,
            responders: Some(vec!["all".into()]),
            require_all: false,
            require: None,
            no_require: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap_err();
    let after = admin.call(Action::Metrics).await.unwrap()["requests"]
        .as_i64()
        .unwrap();
    assert_single_rejected(before, after, err, "requires a human key");

    let before = after;
    let err = bot_no_ws
        .call(Action::SetPolicy {
            room: "deny-plain".into(),
            thread: None,
            message: Some(plain_msg),
            responders: Some(vec!["bot-no".into()]),
            require_all: false,
            require: None,
            no_require: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap_err();
    let after = admin.call(Action::Metrics).await.unwrap()["requests"]
        .as_i64()
        .unwrap();
    assert_single_rejected(before, after, err, "requires a human key");

    admin.call(Action::Shutdown).await.unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn policy_actions_idempotent_retry_classification() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };

    let (_dir, addr, relay_pub, admin_id, task) = start_relay().await;
    let admin_bytes = serde_json::to_vec(&admin_id).unwrap();
    let bot_id = Identity::generate();

    let direct_endpoint = Endpoint {
        url: format!("http://{addr}"),
        relay: relay_pub.clone(),
    };
    let admin = Client::new(direct_endpoint.clone(), "admin".into(), admin_id).unwrap();
    admin
        .call(Action::Register {
            id: "bot-a".into(),
            fingerprint: bot_id.public().fingerprint(),
            human: false,
            capability: "chat".into(),
        })
        .await
        .unwrap();
    admin
        .call(Action::Create {
            room: "retry-pol".into(),
            e2ee: false,
            responders: Some(vec!["bot-a".into()]),
            require_all: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap();
    admin
        .call(Action::Invite {
            room: "retry-pol".into(),
            peer: "bot-a".into(),
        })
        .await
        .unwrap();
    let bot = Client::new(direct_endpoint, "bot-a".into(), bot_id).unwrap();
    bot.call(Action::Join {
        room: "retry-pol".into(),
    })
    .await
    .unwrap();
    let msg_seq = admin
        .call(Action::Send {
            room: "retry-pol".into(),
            text: "need reply".into(),
            parent: None,
            id: Some("retry-pol-1".into()),
            permit: None,
            link: None,
            attachment: None,
            ciphertext: None,
            epoch: None,
            responders: None,
            require_all: true,
            require: None,
            no_require: false,
            deadline: Some(120),
            max_retries: Some(2),
        })
        .await
        .unwrap()["seq"]
        .as_i64()
        .unwrap();

    // Local TCP proxy that drops the first connection whenever drop_next is set.
    let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let drop_next = Arc::new(AtomicBool::new(false));
    let attempts = Arc::new(AtomicUsize::new(0));
    let drop_flag = drop_next.clone();
    let attempt_counter = attempts.clone();
    let proxy_task = tokio::spawn(async move {
        loop {
            let Ok((mut inbound, _)) = proxy_listener.accept().await else {
                break;
            };
            attempt_counter.fetch_add(1, Ordering::SeqCst);
            if drop_flag.swap(false, Ordering::SeqCst) {
                drop(inbound);
                continue;
            }
            tokio::spawn(async move {
                if let Ok(mut outbound) = tokio::net::TcpStream::connect(addr).await {
                    let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                }
            });
        }
    });

    let fresh_proxy_client = || {
        Client::new(
            Endpoint {
                url: format!("http://{proxy_addr}"),
                relay: relay_pub.clone(),
            },
            "admin".into(),
            serde_json::from_slice(&admin_bytes).unwrap(),
        )
        .unwrap()
    };

    // Read-only policy queries retry after a single transport drop and succeed on attempt 2.
    for action in [
        Action::Policy {
            room: "retry-pol".into(),
            thread: None,
            message: None,
        },
        Action::PolicyAudit {
            room: "retry-pol".into(),
            limit: 10,
        },
        Action::RequiredStatus {
            room: "retry-pol".into(),
            thread: None,
            message: Some(msg_seq),
        },
    ] {
        attempts.store(0, Ordering::SeqCst);
        drop_next.store(true, Ordering::SeqCst);
        let res = fresh_proxy_client().call(action).await;
        assert!(
            res.is_ok(),
            "idempotent policy action should retry: {res:?}"
        );
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
    }

    // Mutating policy actions (SetPolicy, ClearPolicy, RetryRequired) must NOT auto-retry on transport drop.
    for action in [
        Action::SetPolicy {
            room: "retry-pol".into(),
            thread: None,
            message: None,
            responders: Some(vec!["bot-a".into()]),
            require_all: false,
            require: None,
            no_require: false,
            deadline: None,
            max_retries: None,
        },
        Action::ClearPolicy {
            room: "retry-pol".into(),
            thread: None,
            message: None,
        },
        Action::RetryRequired {
            room: "retry-pol".into(),
            seq: msg_seq,
            actor: None,
            extend_deadline: None,
        },
    ] {
        attempts.store(0, Ordering::SeqCst);
        drop_next.store(true, Ordering::SeqCst);
        let err = fresh_proxy_client().call(action).await.unwrap_err();
        assert!(
            !err.is::<Rejected>(),
            "expected raw transport error without retry, got Rejected: {err:#}"
        );
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
    }

    proxy_task.abort();
    admin.call(Action::Shutdown).await.unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn e2ee_missing_epoch_key_fails_in_single_sync() {
    let (_dir, addr, relay_pub, admin_id, task) = start_relay().await;
    let alice_id = Identity::generate();
    let alice_bytes = serde_json::to_vec(&alice_id).unwrap();
    let bob_id = Identity::generate();

    let endpoint = Endpoint {
        url: format!("http://{addr}"),
        relay: relay_pub,
    };
    let admin = Client::new(endpoint.clone(), "admin".into(), admin_id).unwrap();
    for (id, fp) in [
        ("alice", alice_id.public().fingerprint()),
        ("bob", bob_id.public().fingerprint()),
    ] {
        admin
            .call(Action::Register {
                id: id.into(),
                fingerprint: fp,
                human: true,
                capability: "chat".into(),
            })
            .await
            .unwrap();
    }

    let alice = Client::new(endpoint.clone(), "alice".into(), alice_id).unwrap();
    let bob = Client::new(endpoint.clone(), "bob".into(), bob_id).unwrap();

    admin
        .call(Action::Create {
            room: "vault".into(),
            e2ee: true,
            responders: None,
            require_all: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap();
    for peer in ["alice", "bob"] {
        admin
            .call(Action::Invite {
                room: "vault".into(),
                peer: peer.into(),
            })
            .await
            .unwrap();
    }
    alice
        .call(Action::Join {
            room: "vault".into(),
        })
        .await
        .unwrap();
    bob.call(Action::Join {
        room: "vault".into(),
    })
    .await
    .unwrap();

    // Message #1 distributes epoch 1; warm Alice caches epoch 1 via history.
    admin
        .call(Action::Send {
            room: "vault".into(),
            text: "epoch-1-msg".into(),
            parent: None,
            id: Some("e1-m1".into()),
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
    let hist = alice
        .call(Action::History {
            room: "vault".into(),
            after: 0,
            thread: None,
        })
        .await
        .unwrap();
    assert_eq!(hist[0]["decrypted"], true);
    alice.ensure_e2ee_send_ready("vault").await.unwrap();

    // Known plaintext room skips the Keys RPC on ensure_e2ee_send_ready (0 extra RPCs).
    admin
        .call(Action::Create {
            room: "plain".into(),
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
            room: "plain".into(),
            peer: "alice".into(),
        })
        .await
        .unwrap();
    alice
        .call(Action::Join {
            room: "plain".into(),
        })
        .await
        .unwrap();
    let plain_before = admin.call(Action::Metrics).await.unwrap()["requests"]
        .as_i64()
        .unwrap();
    alice.ensure_e2ee_send_ready("plain").await.unwrap();
    let plain_after = admin.call(Action::Metrics).await.unwrap()["requests"]
        .as_i64()
        .unwrap();
    assert_eq!(
        plain_after - plain_before,
        1,
        "already-known plaintext room must skip Keys RPC on ensure_e2ee_send_ready"
    );

    // Revoking Bob bumps the room to epoch 2 without distributing epoch-2 keys yet.
    admin
        .call(Action::Revoke { id: "bob".into() })
        .await
        .unwrap();

    // Warm Alice (still caching epoch 1) detects missing epoch 2 in a single Keys RPC.
    let pre_before = admin.call(Action::Metrics).await.unwrap()["requests"]
        .as_i64()
        .unwrap();
    let pre_err = alice.ensure_e2ee_send_ready("vault").await.unwrap_err();
    let pre_after = admin.call(Action::Metrics).await.unwrap()["requests"]
        .as_i64()
        .unwrap();
    assert!(
        pre_err.is::<Rejected>() && pre_err.to_string().contains("missing E2EE key"),
        "warm client ensure_e2ee_send_ready must catch stale epoch after revoke, got: {pre_err:#}"
    );
    assert_eq!(
        pre_after - pre_before,
        2,
        "ensure_e2ee_send_ready must issue one Keys RPC"
    );

    // Cold client sending when epoch-2 key is missing must fail after a single Keys sync
    // (1 Keys RPC + 1 trailing Metrics RPC = +2), not duplicate sync_room_keys (+3).
    let cold_alice = Client::new(
        endpoint,
        "alice".into(),
        serde_json::from_slice(&alice_bytes).unwrap(),
    )
    .unwrap();
    let before = admin.call(Action::Metrics).await.unwrap()["requests"]
        .as_i64()
        .unwrap();
    let err = cold_alice
        .call(Action::Send {
            room: "vault".into(),
            text: "epoch-2-blocked".into(),
            parent: Some(1),
            id: Some("e2-blocked".into()),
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
        .unwrap_err();
    let after = admin.call(Action::Metrics).await.unwrap()["requests"]
        .as_i64()
        .unwrap();
    assert!(
        err.is::<Rejected>() && err.to_string().contains("missing E2EE key"),
        "expected Rejected missing E2EE key error, got: {err:#}"
    );
    assert_eq!(
        after - before,
        2,
        "missing E2EE key send must issue only one Keys RPC, not two"
    );

    // Once the room owner runs sync_room_keys, ensure_e2ee_send_ready succeeds for Alice.
    admin.sync_room_keys("vault").await.unwrap();
    alice.ensure_e2ee_send_ready("vault").await.unwrap();

    admin.call(Action::Shutdown).await.unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn e2ee_send_retry_idempotency_and_policy_mismatch_enforcement() {
    let (_dir, addr, relay_pub, admin_id, task) = start_relay().await;
    let bot_a_id = Identity::generate();
    let bot_b_id = Identity::generate();
    let endpoint = Endpoint {
        url: format!("http://{addr}"),
        relay: relay_pub,
    };
    let admin = Client::new(endpoint.clone(), "admin".into(), admin_id).unwrap();
    for (id, fp) in [
        ("bot-a", bot_a_id.public().fingerprint()),
        ("bot-b", bot_b_id.public().fingerprint()),
    ] {
        admin
            .call(Action::Register {
                id: id.into(),
                fingerprint: fp,
                human: false,
                capability: "chat".into(),
            })
            .await
            .unwrap();
    }
    let bot_a = Client::new(endpoint.clone(), "bot-a".into(), bot_a_id).unwrap();
    let bot_b = Client::new(endpoint, "bot-b".into(), bot_b_id).unwrap();

    admin
        .call(Action::Create {
            room: "vault-retry".into(),
            e2ee: true,
            responders: Some(vec!["bot-a".into(), "bot-b".into()]),
            require_all: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap();
    for peer in ["bot-a", "bot-b"] {
        admin
            .call(Action::Invite {
                room: "vault-retry".into(),
                peer: peer.into(),
            })
            .await
            .unwrap();
    }
    bot_a
        .call(Action::Join {
            room: "vault-retry".into(),
        })
        .await
        .unwrap();
    bot_b
        .call(Action::Join {
            room: "vault-retry".into(),
        })
        .await
        .unwrap();

    let send_req = |text: &str,
                    require: Option<Vec<String>>,
                    no_require: bool,
                    deadline: Option<i64>,
                    max_retries: Option<i64>| Action::Send {
        room: "vault-retry".into(),
        text: text.into(),
        parent: None,
        id: Some("e2ee-idem-1".into()),
        permit: None,
        link: None,
        attachment: None,
        ciphertext: None,
        epoch: None,
        responders: None,
        require_all: false,
        require,
        no_require,
        deadline,
        max_retries,
    };

    let first = admin
        .call(send_req(
            "secret required question",
            Some(vec!["bot-a".into()]),
            false,
            Some(180),
            Some(2),
        ))
        .await
        .unwrap();
    assert_eq!(first["duplicate"], false);
    assert_eq!(first["required"]["mode"], "explicit");
    assert_eq!(first["required"]["actors"], serde_json::json!(["bot-a"]));
    let seq = first["seq"].as_i64().unwrap();

    // 1. Retrying the exact same E2EE Send with identical client_id, text, and policy is idempotent.
    let retry = admin
        .call(send_req(
            "secret required question",
            Some(vec!["bot-a".into()]),
            false,
            Some(180),
            Some(2),
        ))
        .await
        .unwrap();
    assert_eq!(retry["duplicate"], true);
    assert_eq!(retry["seq"], seq);
    assert_eq!(retry["required"], first["required"]);

    // 2. Reusing the same client_id with different plaintext is rejected.
    let diff_text = admin
        .call(send_req(
            "different secret question",
            Some(vec!["bot-a".into()]),
            false,
            Some(180),
            Some(2),
        ))
        .await
        .unwrap_err();
    assert!(
        diff_text.is::<Rejected>()
            && diff_text
                .to_string()
                .contains("message ID reused with different content"),
        "expected content-mismatch rejection, got: {diff_text:#}"
    );

    // 3. Reusing the same client_id and identical plaintext with a different policy fails via verify_duplicate_send_policy.
    for (label, alt_req) in [
        (
            "different required actor",
            send_req(
                "secret required question",
                Some(vec!["bot-b".into()]),
                false,
                Some(180),
                Some(2),
            ),
        ),
        (
            "no_require override",
            send_req("secret required question", None, true, None, None),
        ),
        (
            "different deadline",
            send_req(
                "secret required question",
                Some(vec!["bot-a".into()]),
                false,
                Some(300),
                Some(2),
            ),
        ),
    ] {
        let err = admin.call(alt_req).await.unwrap_err();
        assert!(
            err.is::<Rejected>()
                && err
                    .to_string()
                    .contains("message ID reused with different content"),
            "{label}: expected duplicate policy mismatch rejection, got: {err:#}"
        );
    }

    admin.call(Action::Shutdown).await.unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn round14_r14b4_e2ee_idempotent_send_retries_across_epoch_rotation() {
    let (_dir, addr, relay_pub, admin_id, task) = start_relay().await;
    let alice_id = Identity::generate();
    let alice_fp = alice_id.public().fingerprint();
    let alice_bytes = serde_json::to_vec(&alice_id).unwrap();
    let bob_id = Identity::generate();
    let bob_fp = bob_id.public().fingerprint();
    let bot0_id = Identity::generate();
    let bot0_fp = bot0_id.public().fingerprint();
    let endpoint = Endpoint {
        url: format!("http://{addr}"),
        relay: relay_pub,
    };

    let admin = Client::new(endpoint.clone(), "admin".into(), admin_id).unwrap();
    let alice = Client::new(endpoint.clone(), "alice".into(), alice_id).unwrap();
    let bob = Client::new(endpoint.clone(), "bob".into(), bob_id).unwrap();
    let bot0 = Client::new(endpoint.clone(), "bot0".into(), bot0_id).unwrap();

    admin
        .call(Action::Create {
            room: "vault-rot".into(),
            e2ee: true,
            responders: None,
            require_all: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap();
    for (id, fp, human, client) in [
        ("alice", alice_fp, true, &alice),
        ("bob", bob_fp, true, &bob),
        ("bot0", bot0_fp, false, &bot0),
    ] {
        admin
            .call(Action::Register {
                id: id.into(),
                fingerprint: fp,
                human,
                capability: "chat".into(),
            })
            .await
            .unwrap();
        admin
            .call(Action::Invite {
                room: "vault-rot".into(),
                peer: id.into(),
            })
            .await
            .unwrap();
        client
            .call(Action::Join {
                room: "vault-rot".into(),
            })
            .await
            .unwrap();
    }
    // Admin wraps epoch-1 keys for all joined members.
    let synced_e1 = admin.sync_room_keys("vault-rot").await.unwrap();
    assert_eq!(synced_e1["epoch"], 1);

    let make_send = |id: &str,
                     text: &str,
                     require: Option<Vec<String>>,
                     no_require: bool,
                     deadline: Option<i64>| {
        Action::Send {
            room: "vault-rot".into(),
            text: text.into(),
            parent: None,
            id: Some(id.into()),
            permit: None,
            link: None,
            attachment: None,
            ciphertext: None,
            epoch: None,
            responders: None,
            require_all: false,
            require,
            no_require,
            deadline,
            max_retries: None,
        }
    };

    // Alice sends id="idem-rot-1" with required policy at epoch 1.
    let first = alice
        .call(make_send(
            "idem-rot-1",
            "epoch-1 secret task",
            Some(vec!["bot0".into()]),
            false,
            Some(300),
        ))
        .await
        .unwrap();
    let seq = first["seq"].as_i64().unwrap();
    assert_eq!(first["duplicate"], false);
    assert_eq!(first["required"]["mode"], "explicit");
    assert_eq!(first["required"]["actors"], serde_json::json!(["bot0"]));

    // Admin removes bob and syncs keys, rotating room to epoch 2.
    admin
        .call(Action::Role {
            room: "vault-rot".into(),
            peer: "bob".into(),
            role: "remove".into(),
        })
        .await
        .unwrap();
    let synced_e2 = admin.sync_room_keys("vault-rot").await.unwrap();
    assert_eq!(synced_e2["epoch"], 2);

    // Alice refreshes keys to epoch 2 (so her active send epoch is 2 while she retains epoch 1 key).
    let alice_synced = alice.sync_room_keys("vault-rot").await.unwrap();
    assert_eq!(alice_synced["epoch"], 2);

    // 1. Retrying identical Send with id="idem-rot-1" transparently re-seals at epoch 1 and returns duplicate: true.
    let retry_warm = alice
        .call(make_send(
            "idem-rot-1",
            "epoch-1 secret task",
            Some(vec!["bot0".into()]),
            false,
            Some(300),
        ))
        .await
        .unwrap();
    assert_eq!(retry_warm["duplicate"], true);
    assert_eq!(retry_warm["seq"], seq);
    assert_eq!(retry_warm["required"], first["required"]);

    // 2. A fresh Client instance (cold E2EE cache, starts at epoch 2) also recovers idempotently.
    let alice_fresh = Client::new(
        endpoint,
        "alice".into(),
        serde_json::from_slice(&alice_bytes).unwrap(),
    )
    .unwrap();
    let retry_cold = alice_fresh
        .call(make_send(
            "idem-rot-1",
            "epoch-1 secret task",
            Some(vec!["bot0".into()]),
            false,
            Some(300),
        ))
        .await
        .unwrap();
    assert_eq!(retry_cold["duplicate"], true);
    assert_eq!(retry_cold["seq"], seq);
    assert_eq!(retry_cold["required"], first["required"]);

    // 3. Retrying id="idem-rot-1" with different text fails closed.
    let diff_text = alice
        .call(make_send(
            "idem-rot-1",
            "tampered secret task",
            Some(vec!["bot0".into()]),
            false,
            Some(300),
        ))
        .await
        .unwrap_err();
    assert!(
        diff_text.is::<Rejected>()
            && diff_text
                .to_string()
                .contains("message ID reused with different content"),
        "expected content mismatch rejection, got: {diff_text:#}"
    );

    // 4. Retrying id="idem-rot-1" with same text but different policy fails closed.
    for (label, req) in [
        (
            "different deadline",
            make_send(
                "idem-rot-1",
                "epoch-1 secret task",
                Some(vec!["bot0".into()]),
                false,
                Some(600),
            ),
        ),
        (
            "no_require override",
            make_send("idem-rot-1", "epoch-1 secret task", None, true, None),
        ),
    ] {
        let err = alice.call(req).await.unwrap_err();
        assert!(
            err.is::<Rejected>()
                && err
                    .to_string()
                    .contains("message ID reused with different content"),
            "{label}: expected policy mismatch rejection, got: {err:#}"
        );
    }

    // 5. A new message from alice after rotation still commits under epoch 2 and decrypts cleanly.
    let msg2 = alice
        .call(make_send(
            "new-e2-1",
            "epoch-2 fresh message",
            None,
            false,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(msg2["duplicate"], false);
    let hist = admin
        .call(Action::History {
            room: "vault-rot".into(),
            after: 0,
            thread: None,
        })
        .await
        .unwrap();
    assert_eq!(hist[0]["epoch"], 1);
    assert_eq!(hist[0]["untrusted"]["text"], "epoch-1 secret task");
    assert_eq!(hist[1]["epoch"], 2);
    assert_eq!(hist[1]["untrusted"]["text"], "epoch-2 fresh message");

    admin.call(Action::Shutdown).await.unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn oneshot_invite_discovery_e2ee_roundtrip_and_ws_unauth_isolation() {
    use futures_util::{SinkExt, StreamExt};
    use horon_network_sdk::{
        CreateInviteOptions, InviteToken, Request, fetch_verified_endpoint, now, public_join_url,
        random_id,
    };
    use tokio_tungstenite::tungstenite::Message;

    let (_dir, addr, relay_pub, admin_id, task) = start_relay().await;
    let base_url = format!("http://{addr}");
    let http = reqwest::Client::new();

    // 1. `/v1/endpoint` rejects browser Origin headers with 403; non-WS GET `/v1/events` returns 426 (not 400).
    let ep_browser = http
        .get(format!("{base_url}/v1/endpoint"))
        .header("Origin", "https://evil.example")
        .send()
        .await
        .unwrap();
    assert_eq!(ep_browser.status(), 403);
    let ev_no_upgrade = http
        .get(format!("{base_url}/v1/events"))
        .send()
        .await
        .unwrap();
    assert_eq!(ev_no_upgrade.status(), 426);
    let ev_browser = http
        .get(format!("{base_url}/v1/events"))
        .header("Origin", "https://evil.example")
        .send()
        .await
        .unwrap();
    assert_eq!(ev_browser.status(), 403);

    // 2. Admin creates an E2EE room, posts a silent welcome message, and creates a one-shot invite token.
    let admin = Client::new_direct(
        Endpoint {
            url: base_url.clone(),
            relay: relay_pub.clone(),
        },
        "admin".into(),
        admin_id,
    )
    .unwrap();
    admin
        .call(Action::Create {
            room: "secret-team".into(),
            e2ee: true,
            responders: Some(vec!["none".into()]),
            require_all: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap();
    let welcome = admin
        .call(Action::Send {
            room: "secret-team".into(),
            text: "Invitation ready check".into(),
            parent: None,
            id: None,
            permit: None,
            link: None,
            attachment: None,
            ciphertext: None,
            epoch: None,
            responders: Some(vec!["none".into()]),
            require_all: false,
            require: None,
            no_require: true,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap();
    let welcome_seq = welcome["seq"].as_i64().unwrap();

    let created = admin
        .create_invite(CreateInviteOptions {
            room: "secret-team".into(),
            relay_url: base_url.clone(),
            target_actor: Some("agent-one".into()),
            allow_register: true,
            capability: "chat".into(),
            role: "writer".into(),
            ttl: 3600,
            max_uses: 1,
            welcome_seq: Some(welcome_seq),
        })
        .await
        .unwrap();

    let join_url = public_join_url(
        "https://horon-ai.github.io/network/join.html",
        &created.token,
    )
    .unwrap();
    let parsed = InviteToken::parse_input(&join_url).unwrap();
    assert_eq!(parsed.room, "secret-team");
    assert!(parsed.e2ee);

    // Reject query-string tokens and unix: URLs and wrong relay fingerprints.
    assert!(
        InviteToken::parse_input(&format!(
            "https://horon-ai.github.io/network/join.html?token={}",
            created.token.as_str()
        ))
        .is_err()
    );
    assert!(
        fetch_verified_endpoint("unix:/tmp/relay.sock", &relay_pub.fingerprint())
            .await
            .is_err()
    );
    assert!(
        fetch_verified_endpoint(&base_url, &"0".repeat(64))
            .await
            .is_err()
    );

    // 3. Brand-new unregistered agent verifies `/v1/endpoint`, redeems invite, decrypts E2EE welcome, and replies.
    let discovered = fetch_verified_endpoint(&parsed.url, &parsed.relay_fp)
        .await
        .unwrap();
    let agent_id = Identity::generate();
    let agent = Client::new_direct(discovered, "agent-one".into(), agent_id).unwrap();
    let redeemed = agent.redeem_invite(&parsed, None).await.unwrap();
    assert!(redeemed.registered);
    assert!(redeemed.e2ee);
    assert!(redeemed.e2ee_key.is_some());

    let hist = agent
        .call(Action::History {
            room: "secret-team".into(),
            after: 0,
            thread: None,
        })
        .await
        .unwrap();
    assert_eq!(hist[0]["decrypted"], true);
    assert_eq!(hist[0]["untrusted"]["text"], "Invitation ready check");

    let permit = agent
        .call(Action::Claim {
            room: "secret-team".into(),
            parent: welcome_seq,
            kind: "reply".into(),
        })
        .await
        .unwrap()["permit"]
        .as_str()
        .unwrap()
        .to_owned();
    agent
        .call(Action::Send {
            room: "secret-team".into(),
            text: "Connected and ready to chat live".into(),
            parent: Some(welcome_seq),
            id: None,
            permit: Some(permit),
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

    let admin_hist = admin
        .call(Action::History {
            room: "secret-team".into(),
            after: 0,
            thread: None,
        })
        .await
        .unwrap();
    assert_eq!(admin_hist.as_array().unwrap().len(), 2);
    assert_eq!(
        admin_hist[1]["untrusted"]["text"],
        "Connected and ready to chat live"
    );

    // 4. Failed unauthenticated RedeemInvite over `/v1/ws` must close with 4003 Unauthorized (no WS promotion).
    let rogue = Identity::generate();
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/v1/ws"))
        .await
        .unwrap();
    let plain = serde_json::to_vec(&Request {
        actor: "rogue".into(),
        nonce: random_id(),
        time: now(),
        action: Action::RedeemInvite {
            invite_id: created.invite_id.clone(),
            redeem_secret: "a".repeat(64),
            capability: None,
        },
    })
    .unwrap();
    let (packet, session) = horon_network_crypto::request(&rogue, &relay_pub, &plain).unwrap();
    ws.send(Message::Binary(serde_json::to_vec(&packet).unwrap().into()))
        .await
        .unwrap();
    let reply_frame = ws.next().await.unwrap().unwrap();
    let Message::Binary(reply_bytes) = reply_frame else {
        panic!("expected sealed error reply, got {reply_frame:?}");
    };
    let opened = session.open(&reply_bytes).unwrap();
    let err_json: serde_json::Value = serde_json::from_slice(&opened).unwrap();
    assert!(
        err_json["error"]
            .as_str()
            .unwrap_or("")
            .starts_with("identity rejected"),
        "expected identity rejected, got {err_json}"
    );
    let close_frame = ws.next().await.unwrap().unwrap();
    match close_frame {
        Message::Close(Some(cf)) => assert_eq!(u16::from(cf.code), 4003),
        other => panic!("expected Close 4003 after failed unauth RedeemInvite, got {other:?}"),
    }

    admin.call(Action::Shutdown).await.unwrap();
    task.await.unwrap().unwrap();
}
