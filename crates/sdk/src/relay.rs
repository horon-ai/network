use super::{Identity, MAX_PACKET, Request, Store, now};
use anyhow::{Context, Result, ensure};
use axum::{
    Json, Router,
    body::{Body, Bytes, to_bytes},
    extract::{
        DefaultBodyLimit, Request as HttpRequest, State,
        ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade},
    },
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use horon_network_crypto::{Zeroizing, accept};
use serde_json::json;
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    net::TcpListener,
    sync::{Semaphore, watch},
    time::timeout,
};

const BODY_READ_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_DRAIN_TIMEOUT: Duration = Duration::from_secs(30);
const WS_AUTH_TIMEOUT: Duration = Duration::from_secs(10);
const WS_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_UNAUTH_PINGS: u8 = 2;
const MAX_IDLE_PINGS: u8 = 4;
const WS_CLOSE_SERVICE_RESTART: u16 = 1012;

/// Configuration for running the authenticated relay, including zero-downtime handover options.
#[derive(Clone, Debug)]
pub struct ServeOptions {
    pub bind: SocketAddr,
    pub socket: Option<PathBuf>,
    /// When `true`, binds alongside an existing `SO_REUSEPORT` listener on Unix during an
    /// authorized handover instead of refusing an already-listening address.
    pub handover: bool,
    /// Optional private loopback listener dedicated to direct readiness probes and targeted drain.
    pub control_bind: Option<SocketAddr>,
    /// Optional path where the relay atomically writes its live readiness metadata (PID, version,
    /// protocol range, and `control_addr`).
    pub ready_file: Option<PathBuf>,
    /// Maximum time to wait for active RPCs and WebSocket sessions to drain cleanly on shutdown.
    pub drain_timeout: Duration,
}

impl ServeOptions {
    /// Creates standard non-handover relay options for `bind`.
    #[must_use]
    pub fn new(bind: SocketAddr) -> Self {
        Self {
            bind,
            socket: None,
            handover: false,
            control_bind: None,
            ready_file: None,
            drain_timeout: DEFAULT_DRAIN_TIMEOUT,
        }
    }
}

struct Relay {
    key: Identity,
    store: Mutex<Store>,
    workers: Arc<Semaphore>,
    sockets: Arc<Semaphore>,
    draining: AtomicBool,
    active_requests: AtomicUsize,
    active_sockets: AtomicUsize,
    quit: watch::Sender<bool>,
}
type Shared = Arc<Relay>;

struct ActiveGuard<'a>(&'a AtomicUsize);
impl Drop for ActiveGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn is_browser_request(headers: &HeaderMap) -> bool {
    headers.contains_key(header::ORIGIN)
        || headers.contains_key("sec-fetch-site")
        || headers.contains_key("sec-fetch-mode")
        || headers.contains_key("sec-fetch-dest")
}

fn exceeds_packet_limit(headers: &HeaderMap) -> bool {
    headers.get(header::CONTENT_LENGTH).is_some_and(|raw| {
        !raw.to_str()
            .ok()
            .and_then(|s| s.trim().parse::<usize>().ok())
            .is_some_and(|len| len <= MAX_PACKET)
    })
}

const CORP_HEADER: HeaderName = HeaderName::from_static("cross-origin-resource-policy");

async fn security_headers(req: HttpRequest, next: Next) -> Response {
    let mut response = next.run(req).await;
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(CORP_HEADER, HeaderValue::from_static("same-origin"));
    response
}

async fn health(State(state): State<Shared>) -> impl IntoResponse {
    let draining = state.draining.load(Ordering::SeqCst);
    let status = if draining {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::OK
    };
    (
        status,
        Json(json!({
            "ok": !draining,
            "draining": draining,
            "version": env!("CARGO_PKG_VERSION"),
            "protocol": {"min": 1, "max": 1},
            "schema_version": horon_network_core::SCHEMA_VERSION,
            "pid": std::process::id(),
            "active_requests": state.active_requests.load(Ordering::SeqCst),
            "active_sockets": state.active_sockets.load(Ordering::SeqCst),
        })),
    )
}

async fn process(state: Shared, input: Bytes) -> Result<Vec<u8>, StatusCode> {
    if state.draining.load(Ordering::SeqCst) {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    let slot = state
        .workers
        .clone()
        .try_acquire_owned()
        .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
    state.active_requests.fetch_add(1, Ordering::SeqCst);
    let _active = ActiveGuard(&state.active_requests);
    let state_bg = state.clone();
    tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
        let _slot = slot;
        let (public, plain, session) = accept(&state_bg.key, serde_json::from_slice(&input)?)?;
        let plain = Zeroizing::new(plain);
        let req: Request = serde_json::from_slice(&plain)?;
        let result = state_bg
            .store
            .lock()
            .map_err(|_| anyhow::anyhow!("store unavailable"))?
            .apply_with_public(&public, req, now());
        let response = match result {
            Ok(v) if v["shutting_down"] == true => {
                state_bg.draining.store(true, Ordering::SeqCst);
                state_bg.quit.send_replace(true);
                json!({"result": v})
            }
            Ok(v) if v.get("error").is_some() => json!({"error": v}),
            Ok(v) => json!({"result": v}),
            Err(e) => {
                json!({"error": e.to_string(), "retryable": e.is::<horon_network_core::Deferred>()})
            }
        };
        let encoded = Zeroizing::new(serde_json::to_vec(&response)?);
        session.reply(&encoded)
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
    if state.draining.load(Ordering::SeqCst) {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    if exceeds_packet_limit(&headers) {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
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
    if state.draining.load(Ordering::SeqCst) {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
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
            state.active_sockets.fetch_add(1, Ordering::SeqCst);
            let _active = ActiveGuard(&state.active_sockets);
            frames(state.clone(), socket).await
        }))
}

fn restart_close_frame() -> Message {
    Message::Close(Some(CloseFrame {
        code: WS_CLOSE_SERVICE_RESTART,
        reason: "service restart".into(),
    }))
}

async fn frames(state: Shared, mut socket: WebSocket) {
    let mut quit = state.quit.subscribe();
    let mut authenticated = false;
    let mut pings_since_rpc: u8 = 0;
    loop {
        if *quit.borrow() || state.draining.load(Ordering::SeqCst) {
            let _ = timeout(Duration::from_secs(2), socket.send(restart_close_frame())).await;
            break;
        }
        let read_limit = if authenticated {
            WS_IDLE_TIMEOUT
        } else {
            WS_AUTH_TIMEOUT
        };
        let next = tokio::select! {
            _ = quit.changed() => {
                let _ = timeout(Duration::from_secs(2), socket.send(restart_close_frame())).await;
                break;
            }
            msg = timeout(read_limit, socket.recv()) => msg,
        };
        match next {
            Ok(Some(Ok(Message::Binary(bytes)))) => {
                let reply = match process(state.clone(), bytes).await {
                    Ok(reply) => reply,
                    Err(status) => {
                        let frame = if state.draining.load(Ordering::SeqCst)
                            || status == StatusCode::SERVICE_UNAVAILABLE
                        {
                            restart_close_frame()
                        } else if status == StatusCode::TOO_MANY_REQUESTS {
                            Message::Close(Some(CloseFrame {
                                code: 1013,
                                reason: "try again later".into(),
                            }))
                        } else {
                            Message::Close(None)
                        };
                        let _ = timeout(Duration::from_secs(2), socket.send(frame)).await;
                        break;
                    }
                };
                authenticated = true;
                pings_since_rpc = 0;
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
                if state.draining.load(Ordering::SeqCst) {
                    let _ =
                        timeout(Duration::from_secs(2), socket.send(restart_close_frame())).await;
                    break;
                }
            }
            Ok(Some(Ok(Message::Ping(_) | Message::Pong(_)))) => {
                pings_since_rpc = pings_since_rpc.saturating_add(1);
                let max_pings = if authenticated {
                    MAX_IDLE_PINGS
                } else {
                    MAX_UNAUTH_PINGS
                };
                if pings_since_rpc > max_pings {
                    let _ =
                        timeout(Duration::from_secs(2), socket.send(Message::Close(None))).await;
                    break;
                }
                continue;
            }
            Ok(Some(Ok(Message::Text(_)))) => {
                let _ = timeout(
                    Duration::from_secs(2),
                    socket.send(Message::Close(Some(CloseFrame {
                        code: 1008,
                        reason: "expected binary sealed packet".into(),
                    }))),
                )
                .await;
                break;
            }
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

async fn bind_tcp_listener(bind: SocketAddr, handover: bool) -> Result<TcpListener> {
    #[cfg(unix)]
    {
        use socket2::{Domain, Protocol, Socket, Type};
        use tokio::net::TcpStream;

        if !handover && bind.port() != 0 {
            // Refuse binding when another listener already owns this address, so SO_REUSEPORT
            // cannot be abused to silently split traffic with an unrelated local node.
            let probe_addr = if bind.ip().is_unspecified() {
                if bind.is_ipv4() {
                    SocketAddr::from(([127, 0, 0, 1], bind.port()))
                } else {
                    SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], bind.port()))
                }
            } else {
                bind
            };
            let occupied = matches!(
                timeout(Duration::from_millis(80), TcpStream::connect(probe_addr)).await,
                Ok(Ok(_))
            );
            ensure!(
                !occupied,
                "cannot bind relay address {bind}: address already in use"
            );
        }
        let socket = Socket::new(Domain::for_address(bind), Type::STREAM, Some(Protocol::TCP))
            .with_context(|| format!("cannot bind relay address {bind}"))?;
        socket
            .set_reuse_address(true)
            .with_context(|| format!("cannot bind relay address {bind}"))?;
        socket
            .set_reuse_port(true)
            .with_context(|| format!("cannot bind relay address {bind}"))?;
        socket
            .set_nonblocking(true)
            .with_context(|| format!("cannot bind relay address {bind}"))?;
        socket
            .bind(&bind.into())
            .with_context(|| format!("cannot bind relay address {bind}"))?;
        socket
            .listen(1024)
            .with_context(|| format!("cannot bind relay address {bind}"))?;
        let std_listener: std::net::TcpListener = socket.into();
        TcpListener::from_std(std_listener)
            .with_context(|| format!("cannot bind relay address {bind}"))
    }
    #[cfg(not(unix))]
    {
        ensure!(
            !handover,
            "SO_REUSEPORT handover is only supported on macOS and Linux"
        );
        TcpListener::bind(bind)
            .await
            .with_context(|| format!("cannot bind relay address {bind}"))
    }
}

fn current_exe_sha256() -> Option<String> {
    use sha2::{Digest as _, Sha256};
    use std::io::Read as _;
    const MAX_EXE_BYTES: u64 = 512 * 1024 * 1024;
    let exe = std::env::current_exe().ok()?;
    let meta = std::fs::metadata(&exe).ok()?;
    if !meta.is_file() || meta.len() > MAX_EXE_BYTES {
        return None;
    }
    let mut file = std::fs::File::open(&exe).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                total = total.checked_add(n as u64)?;
                if total > MAX_EXE_BYTES {
                    return None;
                }
                hasher.update(&buf[..n]);
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    Some(hex::encode(hasher.finalize()))
}

fn write_ready_file(path: &Path, bind: SocketAddr, control_addr: Option<SocketAddr>) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => ensure!(
            !meta.file_type().is_symlink() && meta.is_file(),
            "ready file path must be a regular non-symlink file"
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let mut ready = json!({
        "pid": std::process::id(),
        "version": env!("CARGO_PKG_VERSION"),
        "protocol": {"min": 1, "max": 1},
        "schema_version": horon_network_core::SCHEMA_VERSION,
        "bind": bind.to_string(),
        "control_addr": control_addr.map(|addr| addr.to_string()),
        "started_at": now(),
    });
    if let Some(exe_sha256) = current_exe_sha256() {
        ready["binary_sha256"] = json!(exe_sha256);
    }
    let payload = serde_json::to_vec_pretty(&ready)?;
    let dir = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(
        ".ready-{}-{}.tmp",
        std::process::id(),
        &super::random_id()[..8]
    ));
    let write_res: Result<()> = (|| {
        use std::io::Write;
        let mut options = std::fs::OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp)?;
        file.write_all(&payload)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res.and_then(|()| std::fs::rename(&tmp, path).map_err(Into::into)) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

fn remove_ready_file_if_owned(path: &Path) {
    use std::io::Read as _;
    const MAX_READY_BYTES: u64 = 64 * 1024;
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_READY_BYTES {
        return;
    }
    let Ok(file) = std::fs::File::open(path) else {
        return;
    };
    let mut bytes = Vec::new();
    if file
        .take(MAX_READY_BYTES + 1)
        .read_to_end(&mut bytes)
        .is_err()
        || bytes.len() as u64 > MAX_READY_BYTES
    {
        return;
    }
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return;
    };
    if value["pid"].as_u64() == Some(u64::from(std::process::id())) {
        let _ = std::fs::remove_file(path);
    }
}

/// Serve a single authenticated protocol on TCP and optionally a local Unix socket.
pub async fn serve(
    store: Store,
    key: Identity,
    bind: SocketAddr,
    socket: Option<&Path>,
) -> Result<()> {
    let mut options = ServeOptions::new(bind);
    options.socket = socket.map(Path::to_path_buf);
    serve_with_options(store, key, options).await
}

/// Serve the authenticated relay with zero-downtime handover, drain timeout, and control options.
pub async fn serve_with_options(store: Store, key: Identity, options: ServeOptions) -> Result<()> {
    if let Some(control_bind) = options.control_bind {
        ensure!(
            control_bind.ip().is_loopback(),
            "control listener must bind to loopback"
        );
    }
    let listener = bind_tcp_listener(options.bind, options.handover).await?;
    let bound_addr = listener.local_addr()?;

    let (quit, mut rx) = watch::channel(false);
    let state = Arc::new(Relay {
        store: Mutex::new(store),
        key,
        workers: Arc::new(Semaphore::new(16)),
        sockets: Arc::new(Semaphore::new(128)),
        draining: AtomicBool::new(false),
        active_requests: AtomicUsize::new(0),
        active_sockets: AtomicUsize::new(0),
        quit: quit.clone(),
    });
    let app = Router::new()
        .route("/health", get(health))
        .route("/v1/rpc", post(rpc))
        .route("/v1/ws", get(upgrade))
        .layer(DefaultBodyLimit::max(MAX_PACKET))
        .layer(middleware::from_fn(security_headers))
        .with_state(state.clone());

    let control = if let Some(control_bind) = options.control_bind {
        let ctrl_listener = TcpListener::bind(control_bind)
            .await
            .context("cannot bind relay control address")?;
        let ctrl_addr = ctrl_listener.local_addr()?;
        let ctrl_router = app.clone();
        let mut ctrl_done = rx.clone();
        let task = tokio::spawn(async move {
            axum::serve(ctrl_listener, ctrl_router)
                .with_graceful_shutdown(async move {
                    let _ = ctrl_done.changed().await;
                })
                .await
        });
        Some((ctrl_addr, task))
    } else {
        None
    };

    #[cfg(not(unix))]
    ensure!(
        options.socket.is_none(),
        "Unix sockets require macOS or Linux"
    );

    #[cfg(unix)]
    let local = if let Some(path) = options.socket.as_deref() {
        use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
        match std::fs::symlink_metadata(path) {
            Ok(meta) => {
                ensure!(
                    !meta.file_type().is_symlink() && meta.file_type().is_socket(),
                    "socket path is not a Unix socket"
                );
                if !options.handover {
                    ensure!(
                        tokio::net::UnixStream::connect(path).await.is_err(),
                        "socket path busy"
                    );
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        // Keep the staged name short to stay well within macOS sun_path (104 bytes), and set
        // mode 0600 before moving into place so the socket is never exposed with umask permissions.
        let staged = parent.join(format!(
            ".s-{}-{}",
            std::process::id(),
            &super::random_id()[..8]
        ));
        let sock = tokio::net::UnixListener::bind(&staged)?;
        let bind_res: Result<u64> = (|| {
            std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o600))?;
            let inode = std::fs::symlink_metadata(&staged)?.ino();
            std::fs::rename(&staged, path)?;
            Ok(inode)
        })();
        let inode = match bind_res {
            Ok(inode) => inode,
            Err(err) => {
                let _ = std::fs::remove_file(&staged);
                return Err(err);
            }
        };
        let router = app.clone();
        let mut done = rx.clone();
        Some((
            tokio::spawn(async move {
                axum::serve(sock, router)
                    .with_graceful_shutdown(async move {
                        let _ = done.changed().await;
                    })
                    .await
            }),
            path.to_path_buf(),
            inode,
        ))
    } else {
        None
    };

    if let Some(ready_path) = options.ready_file.as_deref() {
        let ctrl_addr = control.as_ref().map(|(addr, _)| *addr);
        write_ready_file(ready_path, bound_addr, ctrl_addr)?;
    }

    let state_shutdown = state.clone();
    let quit_signal = quit.clone();
    let main_serve = axum::serve(listener, app).with_graceful_shutdown(async move {
        tokio::select! {
            _ = signal() => {
                state_shutdown.draining.store(true, Ordering::SeqCst);
                quit_signal.send_replace(true);
            }
            _ = rx.changed() => {
                state_shutdown.draining.store(true, Ordering::SeqCst);
            }
        }
    });

    let result = main_serve.await;
    state.draining.store(true, Ordering::SeqCst);
    quit.send_replace(true);

    let drain_budget = options.drain_timeout;
    let _ = timeout(drain_budget, async {
        while state.active_requests.load(Ordering::SeqCst) > 0
            || state.active_sockets.load(Ordering::SeqCst) > 0
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;

    if let Some((_, ctrl_task)) = control {
        let _ = timeout(Duration::from_secs(2), ctrl_task).await;
    }

    #[cfg(unix)]
    if let Some((task, path, inode)) = local {
        use std::os::unix::fs::MetadataExt;
        let _ = timeout(Duration::from_secs(5), task).await;
        if let Ok(meta) = std::fs::symlink_metadata(&path)
            && meta.ino() == inode
        {
            let _ = std::fs::remove_file(&path);
        }
    }

    if let Some(ready_path) = options.ready_file.as_deref() {
        remove_ready_file_if_owned(ready_path);
    }

    result?;
    Ok(())
}
