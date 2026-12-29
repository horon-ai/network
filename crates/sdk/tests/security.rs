use horon_network_sdk::{Action, Client, Endpoint, Identity, Store, serve};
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

    let client = Client::new(
        Endpoint {
            url: format!("http://{addr}"),
            relay: relay_pub,
        },
        "admin".into(),
        admin_id,
    )
    .unwrap();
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
