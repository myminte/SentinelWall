use crate::models::{GuardSettingsRequest, KillProcessRequest, PolicyUpdateRequest};
use crate::state::AppState;
use crate::wfp::kill_process_by_pid;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::{Html, IntoResponse};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::{SinkExt, StreamExt};
use std::sync::Arc;
use tokio::sync::Notify;

const INDEX_HTML: &str = include_str!("../ui/index.html");
const FAVICON_ICO: &[u8] = include_bytes!("../assets/sentinelwall.ico");

#[derive(Clone)]
pub struct WebContext {
    pub state: Arc<AppState>,
    pub shutdown: Arc<Notify>,
}

pub fn create_router(state: Arc<AppState>, shutdown: Arc<Notify>) -> Router {
    let ctx = WebContext { state, shutdown };
    Router::new()
        .route("/", get(serve_index))
        .route("/favicon.ico", get(serve_favicon))
        .route("/api/snapshot", get(get_snapshot))
        .route("/api/policy", post(update_policy))
        .route("/api/guard", post(update_guard))
        .route("/api/kill", post(kill_process))
        .route("/api/threat-feed/update", post(update_threat_feed))
        .route("/api/shutdown", post(trigger_shutdown))
        .route("/ws", get(ws_handler))
        .with_state(ctx)
}

async fn serve_index() -> Html<&'static str> {
    Html(INDEX_HTML)
}

async fn serve_favicon() -> impl IntoResponse {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "image/x-icon")],
        FAVICON_ICO,
    )
}

async fn get_snapshot(State(ctx): State<WebContext>) -> impl IntoResponse {
    Json(ctx.state.build_snapshot())
}

async fn update_policy(
    State(ctx): State<WebContext>,
    Json(req): Json<PolicyUpdateRequest>,
) -> impl IntoResponse {
    match ctx.state.set_policy(&req.process_path, req.policy) {
        Ok(()) => (
            StatusCode::OK,
            Json(serde_json::json!({ "ok": true, "policy": req.policy })),
        ),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": e })),
        ),
    }
}

async fn update_guard(
    State(ctx): State<WebContext>,
    Json(req): Json<GuardSettingsRequest>,
) -> impl IntoResponse {
    ctx.state.update_guard_settings(req);
    (StatusCode::OK, Json(serde_json::json!({ "ok": true })))
}

async fn kill_process(Json(req): Json<KillProcessRequest>) -> impl IntoResponse {
    match kill_process_by_pid(req.pid) {
        Ok(()) => (
            StatusCode::OK,
            Json(serde_json::json!({ "ok": true, "pid": req.pid })),
        ),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": e })),
        ),
    }
}

async fn trigger_shutdown(State(ctx): State<WebContext>) -> impl IntoResponse {
    ctx.shutdown.notify_waiters();
    (StatusCode::OK, Json(serde_json::json!({ "ok": true })))
}

async fn update_threat_feed(State(ctx): State<WebContext>) -> impl IntoResponse {
    match ctx.state.threat_feed.refresh_now().await {
        Ok((ips, domains)) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "ips": ips,
                "domains": domains,
                "last_updated": ctx.state.threat_feed.last_updated(),
            })),
        ),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": e })),
        ),
    }
}

async fn ws_handler(
    ws: WebSocketUpgrade,
    State(ctx): State<WebContext>,
) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_socket(socket, ctx.state))
}

async fn handle_socket(socket: WebSocket, state: Arc<AppState>) {
    let (mut sender, mut receiver) = socket.split();

    // Send immediate initial snapshot
    let initial = state.build_snapshot();
    if let Ok(json) = serde_json::to_string(&initial) {
        if sender.send(Message::Text(json)).await.is_err() {
            return;
        }
    }

    let mut rx = state.tx.subscribe();

    let send_task = tokio::spawn(async move {
        while let Ok(msg) = rx.recv().await {
            if sender.send(Message::Text(msg)).await.is_err() {
                break;
            }
        }
    });

    let recv_task = tokio::spawn(async move {
        while let Some(Ok(msg)) = receiver.next().await {
            if matches!(msg, Message::Close(_)) {
                break;
            }
        }
    });

    tokio::select! {
        _ = send_task => {},
        _ = recv_task => {},
    }
}
