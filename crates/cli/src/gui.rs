//! The browser never sees an identity key or the relay's general RPC surface.
use crate::{
    home::Home,
    invite::{InviteLinkOptions, issue_invite_link},
};
use anyhow::{Context, Result, ensure};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Request, State},
    http::{HeaderName, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{Html, Response},
    routing::{get, post},
};
use horon_network_core::valid_id;
use horon_network_sdk::{Action, Client, public_join_url, random_id, validate_invite_url};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{process::Command, sync::Arc, time::Duration};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

const CORP_HEADER: HeaderName = HeaderName::from_static("cross-origin-resource-policy");
const PERMISSIONS_HEADER: HeaderName = HeaderName::from_static("permissions-policy");

struct Local {
    home: Home,
    client: Client,
    host_header: HeaderValue,
    origin_header: HeaderValue,
    token: Zeroizing<String>,
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Operation {
    Rooms,
    Create {
        room: String,
        #[serde(default)]
        e2ee: bool,
    },
    History {
        room: String,
        after: i64,
    },
    Send {
        room: String,
        text: String,
        id: String,
    },
    Invite {
        room: String,
        peer: String,
    },
    InviteLink {
        room: String,
        #[serde(default)]
        actor: Option<String>,
        #[serde(default)]
        url: Option<String>,
        #[serde(default)]
        public_url: Option<String>,
    },
    SyncKeys {
        room: String,
    },
}

fn trim_non_empty(value: Option<String>) -> Option<String> {
    value.and_then(|s| {
        let trimmed = s.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_owned())
    })
}

async fn dispatch(
    State(local): State<Arc<Local>>,
    Json(operation): Json<Operation>,
) -> Result<Json<Value>, StatusCode> {
    let result = match operation {
        Operation::SyncKeys { room } => local.client.sync_room_keys(&room).await,
        Operation::InviteLink {
            room,
            actor,
            url,
            public_url,
        } => {
            if valid_id(&room).is_err() {
                return Err(StatusCode::BAD_REQUEST);
            }
            let actor = trim_non_empty(actor);
            if let Some(ref a) = actor
                && (valid_id(a).is_err() || a == "admin")
            {
                return Err(StatusCode::BAD_REQUEST);
            }
            let url = trim_non_empty(url);
            if let Some(ref u) = url
                && validate_invite_url(u).is_err()
            {
                return Err(StatusCode::BAD_REQUEST);
            }
            let public_url = trim_non_empty(public_url);
            if let Some(ref p) = public_url
                && public_join_url(p, "hni1_00000000000000000000000000000000").is_err()
            {
                return Err(StatusCode::BAD_REQUEST);
            }

            let rooms = local.client.call(Action::Rooms).await.map_err(|error| {
                if error.is::<horon_network_sdk::Rejected>() {
                    StatusCode::CONFLICT
                } else {
                    StatusCode::BAD_GATEWAY
                }
            })?;
            let Some(existing) = rooms.as_array().and_then(|rows| {
                rows.iter()
                    .find(|r| r["room"].as_str() == Some(room.as_str()))
            }) else {
                return Err(StatusCode::CONFLICT);
            };
            if existing["direct"].as_bool().unwrap_or(false)
                || existing["role"].as_str() == Some("invited")
            {
                return Err(StatusCode::CONFLICT);
            }
            let is_e2ee = existing["e2ee"].as_bool().unwrap_or(false);
            issue_invite_link(
                &local.home,
                "admin",
                InviteLinkOptions {
                    room,
                    target_actor: actor,
                    e2ee: is_e2ee,
                    url,
                    public_url,
                    role: "writer".to_owned(),
                    capability: "chat".to_owned(),
                    ttl: 86_400,
                    max_uses: 1,
                    allow_register: true,
                    no_welcome: false,
                },
            )
            .await
        }
        other => {
            let action = match other {
                Operation::Rooms => Action::Rooms,
                Operation::Create { room, e2ee } => Action::Create {
                    room,
                    e2ee,
                    responders: None,
                    require_all: false,
                    deadline: None,
                    max_retries: None,
                },
                Operation::History { room, after } => {
                    if after < 0 {
                        return Err(StatusCode::BAD_REQUEST);
                    }
                    Action::History {
                        room,
                        after,
                        thread: None,
                    }
                }
                Operation::Invite { room, peer } => {
                    if !matches!(peer.as_str(), "horon" | "omp" | "codex" | "claude" | "omo") {
                        return Err(StatusCode::BAD_REQUEST);
                    }
                    Action::Invite { room, peer }
                }
                Operation::Send { room, text, id } => Action::Send {
                    room,
                    text,
                    id: Some(id),
                    parent: None,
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
                },
                Operation::SyncKeys { .. } | Operation::InviteLink { .. } => unreachable!(),
            };
            local.client.call(action).await
        }
    };
    result.map(Json).map_err(|error| {
        if error.is::<horon_network_sdk::Rejected>() {
            StatusCode::CONFLICT
        } else {
            StatusCode::BAD_GATEWAY
        }
    })
}

async fn guard(
    State(local): State<Arc<Local>>,
    req: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    let fields = req.headers();
    if fields.get(header::HOST) != Some(&local.host_header) {
        return Err(StatusCode::FORBIDDEN);
    }
    if req.uri().path() == "/api" {
        if let Some(site) = fields.get("sec-fetch-site")
            && site != "same-origin"
        {
            return Err(StatusCode::FORBIDDEN);
        }
        let origin_ok = fields.get(header::ORIGIN) == Some(&local.origin_header);
        let token_ok = fields
            .get("x-horon-session")
            .is_some_and(|v| constant_time_eq(v.as_bytes(), local.token.as_bytes()));
        if !origin_ok || !token_ok {
            return Err(StatusCode::FORBIDDEN);
        }
    }
    let mut response = next.run(req).await;
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(CORP_HEADER, HeaderValue::from_static("same-origin"));
    headers.insert(
        PERMISSIONS_HEADER,
        HeaderValue::from_static("camera=(), microphone=(), geolocation=(), interest-cohort=()"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        ),
    );
    Ok(response)
}

fn app(local: Arc<Local>) -> Router {
    Router::new()
        .route(
            "/",
            get(|| async { Html(include_str!("../gui/index.html")) }),
        )
        .route(
            "/app.css",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
                    include_str!("../gui/app.css"),
                )
            }),
        )
        .route(
            "/app.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../gui/app.js"),
                )
            }),
        )
        .route(
            "/sky.webp",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "image/webp")],
                    include_bytes!("../gui/sky.webp").as_slice(),
                )
            }),
        )
        .route("/api", post(dispatch))
        .layer(DefaultBodyLimit::max(64 * 1024))
        .layer(middleware::from_fn_with_state(local.clone(), guard))
        .with_state(local)
}

fn open(url: &str) -> std::io::Result<()> {
    let mut command = match std::env::consts::OS {
        "macos" => Command::new("open"),
        "windows" => Command::new("explorer.exe"),
        _ => Command::new("xdg-open"),
    };
    command.arg(url).spawn()?;
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    if let Ok(mut term) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
    {
        tokio::select! {
            _ = term.recv() => (),
            _ = tokio::signal::ctrl_c() => (),
            _ = tokio::time::sleep(Duration::from_secs(8 * 60 * 60)) => (),
        }
        return;
    }
    tokio::select! {
        _ = tokio::signal::ctrl_c() => (),
        _ = tokio::time::sleep(Duration::from_secs(8 * 60 * 60)) => (),
    }
}

pub async fn serve(home: &Home, no_open: bool) -> Result<Value> {
    ensure!(
        std::env::var("HORON_NETWORK_URL")
            .ok()
            .is_none_or(|v| v.trim().is_empty()),
        "gui only uses this computer. Unset HORON_NETWORK_URL to continue."
    );
    home.prepare()?;
    if home.path("endpoint.json").try_exists()? {
        let address = home.local_addr()?;
        ensure!(
            address.ip().is_loopback() && home.path("relay.key").is_file(),
            "gui needs a local relay on this computer"
        );
        home.start().await?;
    } else {
        home.setup(None, false).await?;
    }
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let host = listener.local_addr()?.to_string();
    let host_header = HeaderValue::from_str(&host).context("invalid loopback host header")?;
    let origin_header =
        HeaderValue::from_str(&format!("http://{host}")).context("invalid loopback origin")?;
    let token = Zeroizing::new(random_id());
    let url = format!("http://{host}/#{}", token.as_str());
    let local = Arc::new(Local {
        home: home.clone(),
        client: home.local_client("admin")?,
        host_header,
        origin_header,
        token,
    });
    eprintln!(
        "Open this private link on this computer. Keep it to yourself.\n{url}\nCtrl+C closes this screen. The relay stays on."
    );
    if !no_open && let Err(err) = open(&url) {
        eprintln!("Could not open the browser ({err}). Use the link above.");
    }
    axum::serve(listener, app(local))
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(json!({"gui":"closed"}))
}
