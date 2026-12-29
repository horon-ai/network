use super::{Identity, MAX_PACKET, Request, Store, now};
use anyhow::{Context, Result, ensure};
use axum::{
    Json, Router,
    body::{Body, Bytes, to_bytes},
    extract::{
        DefaultBodyLimit, Request as HttpRequest, State,
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use horon_network_crypto::accept;
use serde_json::json;
use std::{
    net::SocketAddr,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    net::TcpListener,
    sync::{Semaphore, watch},
    time::timeout,
};

const BODY_READ_TIMEOUT: Duration = Duration::from_secs(10);

struct Relay {
    key: Identity,
    store: Mutex<Store>,
    workers: Arc<Semaphore>,
    sockets: Arc<Semaphore>,
    quit: watch::Sender<bool>,
}
type Shared = Arc<Relay>;

fn is_browser_request(headers: &HeaderMap) -> bool {
    headers.contains_key(header::ORIGIN)
        || headers.contains_key("sec-fetch-site")
        || headers.contains_key("sec-fetch-mode")
        || headers.contains_key("sec-fetch-dest")
}

async fn security_headers(req: HttpRequest, next: Next) -> Response {
    let mut response = next.run(req).await;
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

async fn process(state: Shared, input: Bytes) -> Result<Vec<u8>, StatusCode> {
    let slot = state
        .workers
        .clone()
        .try_acquire_owned()
        .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
    tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
        let _slot = slot;
        let (public, plain, session) = accept(&state.key, serde_json::from_slice(&input)?)?;
        let req: Request = serde_json::from_slice(&plain)?;
        let result = state
            .store
            .lock()
            .map_err(|_| anyhow::anyhow!("store unavailable"))?
            .apply(&public.fingerprint(), req, now());
        let response = match result {
            Ok(v) if v["shutting_down"] == true => {
                state.quit.send_replace(true);
                json!({"result": v})
            }
            Ok(v) if v.get("error").is_some() => json!({"error": v}),
            Ok(v) => json!({"result": v}),
            Err(e) => {
                json!({"error": e.to_string(), "retryable": e.is::<horon_network_core::Deferred>()})
            }
        };
        session.reply(&serde_json::to_vec(&response)?)
    })
    .await
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
    .map_err(|_| StatusCode::BAD_REQUEST)
}
async fn rpc(
    State(state): State<Shared>,
    headers: HeaderMap,
    body: Body,
) -> Result<Vec<u8>, StatusCode> {
    if is_browser_request(&headers) {
        return Err(StatusCode::FORBIDDEN);
    }
    let bytes = timeout(BODY_READ_TIMEOUT, to_bytes(body, MAX_PACKET))
        .await
        .map_err(|_| StatusCode::REQUEST_TIMEOUT)?
        .map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?;
    process(state, bytes).await
}
async fn upgrade(
    State(state): State<Shared>,
    headers: HeaderMap,
    upgrade: WebSocketUpgrade,
) -> Result<impl IntoResponse, StatusCode> {
    if is_browser_request(&headers) {
        return Err(StatusCode::FORBIDDEN);
    }
    let slot = state
        .sockets
        .clone()
        .try_acquire_owned()
        .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
    Ok(upgrade
        .max_message_size(MAX_PACKET)
        .max_frame_size(MAX_PACKET)
        .on_upgrade(move |socket| async move {
            let _slot = slot;
            frames(state, socket).await
        }))
}
async fn frames(state: Shared, mut socket: WebSocket) {
    let mut quit = state.quit.subscribe();
    loop {
        let next = tokio::select! {
            _ = quit.changed() => {
                let _ = timeout(Duration::from_secs(2), socket.send(Message::Close(None))).await;
                break;
            }
            msg = timeout(Duration::from_secs(30), socket.recv()) => msg,
        };
        match next {
            Ok(Some(Ok(Message::Binary(bytes)))) => {
                let Ok(reply) = process(state.clone(), bytes).await else {
                    let _ =
                        timeout(Duration::from_secs(2), socket.send(Message::Close(None))).await;
                    break;
                };
                if !matches!(
                    timeout(
                        Duration::from_secs(10),
                        socket.send(Message::Binary(reply.into()))
                    )
                    .await,
                    Ok(Ok(()))
                ) {
                    break;
                }
            }
            Ok(Some(Ok(Message::Ping(_) | Message::Pong(_)))) => continue,
            _ => break,
        }
    }
}
async fn signal() {
    #[cfg(unix)]
    if let Ok(mut term) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
    {
        tokio::select! { _ = term.recv() => {}, _ = tokio::signal::ctrl_c() => {} }
        return;
    }
    let _ = tokio::signal::ctrl_c().await;
}
/// Serve a single authenticated protocol on TCP and optionally a local Unix socket.
pub async fn serve(
    store: Store,
    key: Identity,
    bind: SocketAddr,
    socket: Option<&Path>,
) -> Result<()> {
    let listener = TcpListener::bind(bind)
        .await
        .context("cannot bind relay address")?;
    let (quit, mut rx) = watch::channel(false);
    let state = Arc::new(Relay {
        store: Mutex::new(store),
        key,
        workers: Arc::new(Semaphore::new(16)),
        sockets: Arc::new(Semaphore::new(128)),
        quit: quit.clone(),
    });
    let app = Router::new()
        .route("/health", get(|| async { Json(json!({"ok": true})) }))
        .route("/v1/rpc", post(rpc))
        .route("/v1/ws", get(upgrade))
        .layer(DefaultBodyLimit::max(MAX_PACKET))
        .layer(middleware::from_fn(security_headers))
        .with_state(state);
    #[cfg(not(unix))]
    ensure!(socket.is_none(), "Unix sockets require macOS or Linux");
    #[cfg(unix)]
    let local = if let Some(path) = socket {
        use std::os::unix::fs::{FileTypeExt, PermissionsExt};
        if path.exists() {
            ensure!(
                path.symlink_metadata()?.file_type().is_socket()
                    && tokio::net::UnixStream::connect(path).await.is_err(),
                "socket path busy"
            );
            std::fs::remove_file(path)?;
        }
        let sock = tokio::net::UnixListener::bind(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        let router = app.clone();
        let mut done = rx.clone();
        Some(tokio::spawn(async move {
            axum::serve(sock, router)
                .with_graceful_shutdown(async move {
                    let _ = done.changed().await;
                })
                .await
        }))
    } else {
        None
    };
    let result = axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            tokio::select! { _ = signal() => {}, _ = rx.changed() => {} }
        })
        .await;
    quit.send_replace(true);
    #[cfg(unix)]
    if let (Some(task), Some(path)) = (local, socket) {
        task.await??;
        std::fs::remove_file(path)?;
    }
    result?;
    Ok(())
}
