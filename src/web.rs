use crate::models::{
    AiAnalyzeProcessRequest, AiConfigRequest, AiListModelsRequest, GuardSettingsRequest,
    KillProcessRequest, PolicyUpdateRequest,
};
use crate::state::AppState;
use crate::wfp::kill_process_by_pid;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::http::{header, StatusCode};
use axum::response::{Html, IntoResponse};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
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
        .route("/api/preview-image", get(preview_image))
        .route("/api/policy", post(update_policy))
        .route("/api/pick-exe", post(pick_exe_dialog))
        .route("/api/guard", post(update_guard))
        .route("/api/kill", post(kill_process))
        .route("/api/alerts/clear", post(clear_alerts))
        .route("/api/threat-feed/update", post(update_threat_feed))
        .route("/api/ai/config", post(update_ai_config))
        .route("/api/ai/models", post(ai_list_models))
        .route("/api/ai/analyze-process", post(ai_analyze_process))
        .route("/api/ai/analyze-system", post(ai_analyze_system))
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

#[derive(Deserialize)]
struct PreviewQuery {
    path: String,
}

async fn preview_image(
    State(ctx): State<WebContext>,
    Query(q): Query<PreviewQuery>,
) -> impl IntoResponse {
    let lower = q.path.to_lowercase();
    let content_type = if lower.ends_with(".png") {
        "image/png"
    } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        "image/jpeg"
    } else if lower.ends_with(".bmp") {
        "image/bmp"
    } else if lower.ends_with(".gif") {
        "image/gif"
    } else if lower.ends_with(".webp") {
        "image/webp"
    } else {
        return (StatusCode::BAD_REQUEST, [(header::CONTENT_TYPE, "text/plain")], Vec::new());
    };

    // Security: only serve image paths actually recorded by SentinelWall's ETW monitor
    let allowed = {
        let files = ctx.state.recent_files.read().unwrap();
        files.iter().any(|f| f.path.eq_ignore_ascii_case(&q.path))
    };
    if !allowed {
        return (StatusCode::FORBIDDEN, [(header::CONTENT_TYPE, "text/plain")], Vec::new());
    }

    match std::fs::read(&q.path) {
        Ok(bytes) if bytes.len() <= 15 * 1024 * 1024 => {
            (StatusCode::OK, [(header::CONTENT_TYPE, content_type)], bytes)
        }
        _ => (StatusCode::NOT_FOUND, [(header::CONTENT_TYPE, "text/plain")], Vec::new()),
    }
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

async fn pick_exe_dialog() -> impl IntoResponse {
    let res = tokio::task::spawn_blocking(|| -> Result<Option<String>, String> {
        let script = r#"
Add-Type -AssemblyName System.Windows.Forms
$dlg = New-Object System.Windows.Forms.OpenFileDialog
$dlg.Title = 'เลือกไฟล์ .exe ที่ต้องการบล็อกล่วงหน้า (SentinelWall)'
$dlg.Filter = 'Executable Files (*.exe)|*.exe|All Files (*.*)|*.*'
$dlg.Multiselect = $false
$top = New-Object System.Windows.Forms.Form
$top.TopMost = $true
$top.StartPosition = 'CenterScreen'
$res = $dlg.ShowDialog($top)
$top.Dispose()
if ($res -eq [System.Windows.Forms.DialogResult]::OK) { Write-Output $dlg.FileName }
"#;
        let out = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-STA", "-WindowStyle", "Hidden", "-Command", script])
            .output()
            .map_err(|e| format!("Failed to open file dialog: {}", e))?;
        let path = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if path.is_empty() {
            Ok(None)
        } else {
            Ok(Some(path))
        }
    })
    .await;

    match res {
        Ok(Ok(Some(path))) => (StatusCode::OK, Json(serde_json::json!({ "ok": true, "path": path }))),
        Ok(Ok(None)) => (StatusCode::OK, Json(serde_json::json!({ "ok": false, "canceled": true }))),
        Ok(Err(e)) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "ok": false, "error": e }))),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({ "ok": false, "error": e.to_string() }))),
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

async fn clear_alerts(State(ctx): State<WebContext>) -> impl IntoResponse {
    ctx.state.clear_alerts();
    (StatusCode::OK, Json(serde_json::json!({ "ok": true })))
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

async fn update_ai_config(
    State(ctx): State<WebContext>,
    Json(req): Json<AiConfigRequest>,
) -> impl IntoResponse {
    ctx.state.update_ai_config(req);
    (StatusCode::OK, Json(serde_json::json!({ "ok": true })))
}

async fn ai_list_models(
    State(ctx): State<WebContext>,
    Json(req): Json<AiListModelsRequest>,
) -> impl IntoResponse {
    match crate::ai::list_available_models(
        &ctx.state,
        &req.ai_provider,
        req.ai_api_key.as_deref(),
        req.ai_endpoint.as_deref(),
    )
    .await
    {
        Ok(models) => (
            StatusCode::OK,
            Json(serde_json::json!({ "ok": true, "models": models })),
        ),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": e })),
        ),
    }
}

async fn ai_analyze_process(
    State(ctx): State<WebContext>,
    Json(req): Json<AiAnalyzeProcessRequest>,
) -> impl IntoResponse {
    match crate::ai::analyze_process(&ctx.state, req.pid).await {
        Ok(res) => (
            StatusCode::OK,
            Json(serde_json::json!({ "ok": true, "result": res })),
        ),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": e })),
        ),
    }
}

async fn ai_analyze_system(State(ctx): State<WebContext>) -> impl IntoResponse {
    match crate::ai::analyze_system(&ctx.state).await {
        Ok(res) => (
            StatusCode::OK,
            Json(serde_json::json!({ "ok": true, "result": res })),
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
