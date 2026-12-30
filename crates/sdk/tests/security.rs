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
