//! The browser never sees an identity key or the relay's general RPC surface.
use crate::home::Home;
use anyhow::{Result, ensure};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Request, State},
    http::{HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{Html, Response},
    routing::{get, post},
};
use horon_network_sdk::{Action, Client, random_id};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{net::SocketAddr, process::Command, sync::Arc, time::Duration};
use tokio::net::TcpListener;

struct Local {
    client: Client,
    host: String,
    token: String,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Operation {
    Rooms,
    Create {
        room: String,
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
}

async fn dispatch(
    State(local): State<Arc<Local>>,
    Json(operation): Json<Operation>,
) -> Result<Json<Value>, StatusCode> {
    let action = match operation {
        Operation::Rooms => Action::Rooms,
        Operation::Create { room } => Action::Create { room },
        Operation::History { room, after } => Action::History {
            room,
            after,
            thread: None,
        },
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
        },
    };
    local.client.call(action).await.map(Json).map_err(|error| {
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
    if fields.get(header::HOST) != Some(&HeaderValue::from_str(&local.host).unwrap()) {
        return Err(StatusCode::FORBIDDEN);
    }
    if req.uri().path() == "/api" {
        let origin = format!("http://{}", local.host);
        if fields.get(header::ORIGIN).and_then(|v| v.to_str().ok()) != Some(origin.as_str())
            || fields.get("x-horon-session").and_then(|v| v.to_str().ok())
                != Some(local.token.as_str())
        {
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
    headers.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
    ));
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
                    [(header::CONTENT_TYPE, "text/css")],
                    include_str!("../gui/app.css"),
                )
            }),
        )
        .route(
            "/app.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript")],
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

pub async fn serve(home: &Home, no_open: bool) -> Result<Value> {
    ensure!(
        std::env::var_os("HORON_NETWORK_URL").is_none(),
        "gui only uses this computer. Unset HORON_NETWORK_URL to continue."
    );
    home.prepare()?;
    if home.path("endpoint.json").try_exists()? {
        let ep = home.endpoint()?;
        let address: SocketAddr = ep.url.trim_start_matches("http://").parse()?;
        ensure!(
            address.ip().is_loopback() && home.path("relay.key").is_file(),
            "gui needs a local relay on this computer"
        );
        home.start().await?;
    } else {
        home.setup(None, false).await?;
    }
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let local = Arc::new(Local {
        client: home.client("admin")?,
        host: listener.local_addr()?.to_string(),
        token: random_id(),
    });
    let url = format!("http://{}/#{}", local.host, local.token);
    eprintln!(
        "Open this private link on this computer. Keep it to yourself.\n{url}\nCtrl+C closes this screen. The relay stays on."
    );
    if !no_open && let Err(err) = open(&url) {
        eprintln!("Could not open the browser ({err}). Use the link above.");
    }
    axum::serve(listener, app(local))
        .with_graceful_shutdown(async {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => (),
                _ = tokio::time::sleep(Duration::from_secs(8 * 60 * 60)) => (),
            }
        })
        .await?;
    Ok(json!({"gui":"closed"}))
}
