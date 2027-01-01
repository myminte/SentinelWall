#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod ai;
mod config;
mod detector;
mod etw;
mod models;
mod state;
mod threat_feed;
mod tray;
mod web;
mod wfp;

use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;
use tracing::{info, warn};

fn is_already_running() -> bool {
    TcpStream::connect_timeout(
        &SocketAddr::from(([127, 0, 0, 1], 8787)),
        Duration::from_millis(250),
    )
    .is_ok()
}

pub fn open_desktop_app_window() {
    let url = "http://127.0.0.1:8787";
    let local_app_data = std::env::var("LOCALAPPDATA").unwrap_or_else(|_| "C:\\Temp".into());
    let profile_dir = format!("{}\\SentinelWall\\AppProfile", local_app_data);
    let _ = std::fs::create_dir_all(&profile_dir);

    let browser_candidates = [
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    ];

    // Also check user-local Chrome
    let user_chrome = format!(
        "{}\\Google\\Chrome\\Application\\chrome.exe",
        local_app_data
    );

    let mut chosen: Option<String> = None;
    for p in browser_candidates {
        if Path::new(p).exists() {
            chosen = Some(p.to_string());
            break;
        }
    }
    if chosen.is_none() && Path::new(&user_chrome).exists() {
        chosen = Some(user_chrome);
    }

    if let Some(browser) = chosen {
        let _ = Command::new(browser)
            .args([
                &format!("--app={}", url),
                &format!("--user-data-dir={}", profile_dir),
                "--window-size=1440,860",
                "--no-first-run",
                "--no-default-browser-check",
            ])
            .spawn();
    } else {
        // Fallback to default system browser
        let _ = Command::new("cmd").args(["/C", "start", "", url]).spawn();
    }
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let background_only = args.iter().any(|a| a == "--background" || a == "--bg");
    let ui_only = args.iter().any(|a| a == "--ui-only");

    if ui_only {
        open_desktop_app_window();
        return;
    }

    // If SentinelWall engine is already running in background, just open the Desktop App window!
    if is_already_running() {
        if !background_only {
            open_desktop_app_window();
        }
        return;
    }

    // Set working directory to executable's parent (so sentinel_rules.json is always found when launched via Scheduled Task)
    if let Ok(exe_path) = std::env::current_exe() {
        if let Some(dir) = exe_path.parent() {
            // If running from target\release\, step up to project root if sentinel_rules.json or Cargo.toml is there
            let project_root = dir.parent().and_then(|p| p.parent());
            if let Some(root) = project_root {
                if root.join("Cargo.toml").exists() {
                    let _ = std::env::set_current_dir(root);
                } else {
                    let _ = std::env::set_current_dir(dir);
                }
            } else {
                let _ = std::env::set_current_dir(dir);
            }
        }
    }

    tracing_subscriber::fmt().init();

    info!("SentinelWall starting (background_only={})", background_only);

    let app_state = state::AppState::new();
    let shutdown = Arc::new(Notify::new());

    if app_state.is_admin {
        info!(
            "Admin mode active. WFP Firewall: {}",
            if app_state.wfp.is_active() {
                "ACTIVE"
            } else {
                "FAILED"
            }
        );
    } else {
        warn!("Non-Admin mode: WFP blocking & ETW Kernel-File require Administrator.");
    }

    etw::spawn_pollers(app_state.clone());
    etw::spawn_etw_collector(app_state.clone());
    app_state.threat_feed.clone().spawn_auto_updater();
    ai::spawn_auto_watch(app_state.clone());
    tray::spawn_tray_icon(shutdown.clone());

    let router = web::create_router(app_state.clone(), shutdown.clone());
    let addr = SocketAddr::from(([127, 0, 0, 1], 8787));

    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(_) => {
            if !background_only {
                open_desktop_app_window();
            }
            return;
        }
    };

    if !background_only {
        tokio::spawn(async {
            tokio::time::sleep(Duration::from_millis(500)).await;
            open_desktop_app_window();
        });
    }

    let shutdown_wait = shutdown.clone();
    axum::serve(listener, router)
        .with_graceful_shutdown(async move {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {},
                _ = shutdown_wait.notified() => {},
            }
            info!("Shutting down SentinelWall cleanly...");
        })
        .await
        .expect("Server error");
}
