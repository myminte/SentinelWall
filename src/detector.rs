use crate::config::{match_sensitive_file, CORE_TRUSTED_PROCESSES};
use crate::models::{AlertCategory, AlertSeverity, FileAccessRecord, FirewallPolicy};
use crate::state::AppState;
use chrono::Utc;
use std::sync::Arc;

/// Evaluates a file access event for Windows Password / Credential / Browser secret theft
/// as well as suspicious screenshot temp-file creation.
pub fn inspect_file_event(state: &Arc<AppState>, pid: u32, path: &str, operation: &str) {
    if path.is_empty() || pid == 0 || pid == 4 {
        return;
    }

    let (process_name, process_path) = {
        let cached = {
            let procs = state.processes.read().unwrap();
            procs.get(&pid).map(|p| (p.name.clone(), p.path.clone()))
        };
        match cached {
            Some(v) => v,
            None => crate::etw::lookup_process_instant(pid)
                .unwrap_or_else(|| (format!("PID {}", pid), String::new())),
        }
    };

    let lower_proc = process_name.to_lowercase();
    if CORE_TRUSTED_PROCESSES.contains(&lower_proc.as_str()) {
        return;
    }

    // 1. Check Credential / Windows Password / Browser Secret Watchlist
    if let Some((label, is_cred)) = match_sensitive_file(path, &process_name) {
        state.record_file_access(FileAccessRecord {
            timestamp: Utc::now(),
            pid,
            process_name: process_name.clone(),
            path: path.to_string(),
            operation: operation.to_string(),
            is_sensitive: true,
            sensitivity_label: Some(label.to_string()),
        });

        let auto_block = state.config.read().unwrap().auto_block_credential_theft;
        let dedup_key = format!("cred:{}:{}", pid, label);

        state.record_alert(
            &dedup_key,
            if is_cred {
                AlertSeverity::Critical
            } else {
                AlertSeverity::High
            },
            AlertCategory::CredentialTheft,
            pid,
            process_name.clone(),
            process_path,
            path.to_string(),
            format!("ตรวจพบการเข้าถึงไฟล์รหัสผ่าน: {}", label),
            format!(
                "โปรเซส '{}' (PID {}) พยายามเปิดไฟล์สำคัญ: {}",
                process_name, pid, path
            ),
            auto_block,
        );
        return;
    }

    // 2. Track user-folder & image file activity (filter out Windows shortcut/Zone.Identifier/shell noise)
    let lower_path = path.to_lowercase();
    if lower_path.contains(":zone.identifier")
        || lower_path.ends_with(".lnk")
        || lower_path.ends_with("\\desktop.ini")
        || lower_path.ends_with("\\thumbs.db")
        || lower_path.ends_with("\\%1")
    {
        return;
    }

    let shell_noise_procs = [
        "explorer.exe",
        "runtimebroker.exe",
        "shellexperiencehost.exe",
        "startmenuexperiencehost.exe",
        "dsatray.exe",
    ];
    let is_shell_proc = shell_noise_procs.contains(&lower_proc.as_str());

    let is_user_doc = !is_shell_proc
        && lower_path.contains("\\users\\")
        && (lower_path.contains("\\documents\\")
            || lower_path.contains("\\desktop\\")
            || lower_path.contains("\\downloads\\")
            || lower_path.contains("\\pictures\\"));
    let is_temp_image = !is_shell_proc
        && lower_path.contains("\\temp\\")
        && (lower_path.ends_with(".png")
            || lower_path.ends_with(".jpg")
            || lower_path.ends_with(".jpeg")
            || lower_path.ends_with(".bmp"));

    if is_user_doc || is_temp_image {
        state.record_file_access(FileAccessRecord {
            timestamp: Utc::now(),
            pid,
            process_name: process_name.clone(),
            path: path.to_string(),
            operation: operation.to_string(),
            is_sensitive: is_temp_image,
            sensitivity_label: if is_temp_image {
                Some("ไฟล์ภาพชั่วคราว (Temp Image)".to_string())
            } else {
                None
            },
        });
    }
}

/// Evaluates outbound byte transfers for sudden upload spikes (e.g. screenshot exfiltration).
pub fn inspect_upload_bytes(state: &Arc<AppState>, pid: u32, bytes_sent: u64, remote_target: &str) {
    if pid == 0 || pid == 4 || bytes_sent == 0 {
        return;
    }

    let (process_name, process_path, window_bytes) = {
        let mut procs = state.processes.write().unwrap();
        let Some(p) = procs.get_mut(&pid) else {
            return;
        };
        p.bytes_sent_total = p.bytes_sent_total.saturating_add(bytes_sent);
        p.bytes_sent_window = p.bytes_sent_window.saturating_add(bytes_sent);
        (p.name.clone(), p.path.clone(), p.bytes_sent_window)
    };

    let lower_proc = process_name.to_lowercase();
    if CORE_TRUSTED_PROCESSES.contains(&lower_proc.as_str()) {
        return;
    }

    let policy = state.get_policy(&process_path);
    let (auto_block_spike, threshold_bytes) = {
        let cfg = state.config.read().unwrap();
        (
            cfg.auto_block_upload_spike,
            cfg.upload_spike_threshold_kb * 1024,
        )
    };

    if (policy == FirewallPolicy::SmartGuard || auto_block_spike) && window_bytes >= threshold_bytes
    {
        let should_block = policy == FirewallPolicy::SmartGuard || auto_block_spike;
        let dedup_key = format!("spike:{}", pid);
        state.record_alert(
            &dedup_key,
            AlertSeverity::High,
            AlertCategory::UploadSpike,
            pid,
            process_name.clone(),
            process_path,
            remote_target.to_string(),
            format!("ยอดส่งข้อมูลออกพุ่งผิดปกติ ({} KB)", window_bytes / 1024),
            format!(
                "โปรเซส '{}' (PID {}) ส่งข้อมูลออกอย่างรวดเร็ว {} KB ไปยัง {} (อาจเป็นการแอบส่งภาพหน้าจอหรือไฟล์)",
                process_name,
                pid,
                window_bytes / 1024,
                remote_target
            ),
            should_block,
        );
    }
}

/// Evaluates Windows Privacy sensors: Screen Capture, Location (GPS), Webcam, Microphone.
pub fn inspect_privacy_sensor(
    state: &Arc<AppState>,
    sensor_kind: &str,
    app_identifier: &str,
    active: bool,
) {
    let lower_app = app_identifier.to_lowercase();
    if lower_app.contains("screensketch") || lower_app.contains("svchost") {
        return;
    }

    let matched: Option<(u32, String, String)> = {
        let mut procs = state.processes.write().unwrap();
        let mut found = None;
        for p in procs.values_mut() {
            let p_path_hash = p.path.to_lowercase().replace('\\', "#");
            let p_name_low = p.name.to_lowercase();
            if (!p_path_hash.is_empty() && lower_app.contains(&p_path_hash))
                || (!p_name_low.is_empty() && lower_app.contains(&p_name_low))
            {
                if sensor_kind == "location" {
                    p.location_access_active = active;
                } else if sensor_kind == "screen_capture" {
                    p.screen_capture_active = active;
                }
                found = Some((p.pid, p.name.clone(), p.path.clone()));
                break;
            }
        }
        found
    };

    if active {
        let (pid, proc_name, proc_path) =
            matched.unwrap_or((0, app_identifier.to_string(), String::new()));
        let low_proc = proc_name.to_lowercase();
        if CORE_TRUSTED_PROCESSES.contains(&low_proc.as_str()) {
            return;
        }
        let policy = state.get_policy(&proc_path);
        let should_block = policy == FirewallPolicy::SmartGuard;
        let dedup_key = format!("sensor:{}:{}", sensor_kind, proc_name);

        let (cat, title, details, target) = match sensor_kind {
            "location" => (
                AlertCategory::LocationAccess,
                format!("📍 ตรวจพบการขอตำแหน่ง (Location): {}", proc_name),
                format!(
                    "โปรแกรม '{}' กำลังเข้าถึงตำแหน่งที่ตั้ง (Windows Location / GPS)!",
                    proc_name
                ),
                "Windows Location / GPS".to_string(),
            ),
            "webcam" => (
                AlertCategory::ScreenCapture,
                format!("📷 ตรวจพบการเปิดกล้อง (Webcam): {}", proc_name),
                format!("โปรแกรม '{}' กำลังเรียกใช้งานกล้องเว็บแคม!", proc_name),
                "Windows Webcam".to_string(),
            ),
            "microphone" => (
                AlertCategory::ScreenCapture,
                format!("🎤 ตรวจพบการเปิดไมโครโฟน: {}", proc_name),
                format!("โปรแกรม '{}' กำลังเรียกใช้งานไมโครโฟน!", proc_name),
                "Windows Microphone".to_string(),
            ),
            _ => (
                AlertCategory::ScreenCapture,
                format!("ตรวจพบการแคปหน้าจอ: {}", proc_name),
                format!(
                    "โปรแกรม '{}' กำลังเรียกใช้ระบบแคปหน้าจอของ Windows (Screen Capture API)!",
                    proc_name
                ),
                "Windows Graphics Capture".to_string(),
            ),
        };

        state.record_alert(
            &dedup_key,
            AlertSeverity::High,
            cat,
            pid,
            proc_name,
            proc_path,
            target,
            title,
            details,
            should_block,
        );
    }
}

/// Checks if a remote IP or resolved domain matches our auto-updated Malware Threat Feed.
pub fn inspect_malware_connection(
    state: &Arc<AppState>,
    pid: u32,
    process_name: &str,
    process_path: &str,
    remote_ip: &str,
    remote_domain: Option<&str>,
) -> bool {
    if pid == 0 || pid == 4 {
        return false;
    }
    let lower_proc = process_name.to_lowercase();
    if CORE_TRUSTED_PROCESSES.contains(&lower_proc.as_str()) {
        return false;
    }

    let matched_target = if let Some(dom) = remote_domain {
        if state.threat_feed.check_domain(dom) {
            Some(format!("โดเมนมัลแวร์ {}", dom))
        } else if state.threat_feed.check_ip(remote_ip) {
            Some(format!("IP มัลแวร์ {}", remote_ip))
        } else {
            None
        }
    } else if state.threat_feed.check_ip(remote_ip) {
        Some(format!("IP มัลแวร์ {}", remote_ip))
    } else {
        None
    };

    if let Some(target_desc) = matched_target {
        let dedup_key = format!("malware:{}:{}", pid, target_desc);
        let auto_block = state.config.read().unwrap().auto_block_credential_theft;
        state.record_alert(
            &dedup_key,
            AlertSeverity::Critical,
            AlertCategory::MalwareConnection,
            pid,
            process_name.to_string(),
            process_path.to_string(),
            target_desc.clone(),
            format!("ตรวจพบการเชื่อมต่อเซิร์ฟเวอร์มัลแวร์: {}", process_name),
            format!(
                "โปรเซส '{}' (PID {}) พยายามเชื่อมต่อไปยัง {} (ตรงกับฐานข้อมูล Abuse.ch / ThreatFeed)",
                process_name, pid, target_desc
            ),
            auto_block,
        );
        return true;
    }
    false
}
