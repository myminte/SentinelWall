use crate::config::CORE_TRUSTED_PROCESSES;
use crate::models::{AiAnalysisResult, AlertCategory, AlertSeverity, FirewallPolicy};
use crate::state::AppState;
use chrono::Utc;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

const SUSPICIOUS_EXFIL_DOMAINS: &[&str] = &[
    "api.telegram.org",
    "discord.com",
    "discordapp.com",
    "pastebin.com",
    "ngrok",
    "webhook.site",
    "transfer.sh",
    "mega.nz",
    "anonfiles",
    "catbox.moe",
];

fn build_process_evidence(state: &Arc<AppState>, pid: u32) -> Result<(String, String, Value), String> {
    let snap = state.build_snapshot();
    let proc = snap
        .processes
        .iter()
        .find(|p| p.pid == pid)
        .ok_or_else(|| format!("ไม่พบโปรเซส PID {} ที่กำลังทำงานอยู่", pid))?;

    let conns: Vec<Value> = snap
        .recent_connections
        .iter()
        .filter(|c| c.pid == pid)
        .take(25)
        .map(|c| {
            serde_json::json!({
                "protocol": c.protocol,
                "remote_ip": c.remote_addr,
                "remote_port": c.remote_port,
                "remote_domain": c.remote_domain,
                "state": c.state,
                "blocked": c.blocked
            })
        })
        .collect();

    let files: Vec<Value> = snap
        .recent_files
        .iter()
        .filter(|f| f.pid == pid)
        .take(25)
        .map(|f| {
            serde_json::json!({
                "path": f.path,
                "operation": f.operation,
                "is_sensitive": f.is_sensitive,
                "label": f.sensitivity_label
            })
        })
        .collect();

    let alerts: Vec<Value> = snap
        .alerts
        .iter()
        .filter(|a| a.pid == pid)
        .take(10)
        .map(|a| {
            serde_json::json!({
                "severity": a.severity,
                "title": a.title,
                "details": a.details
            })
        })
        .collect();

    let evidence = serde_json::json!({
        "pid": proc.pid,
        "name": proc.name,
        "path": proc.path,
        "policy": proc.policy,
        "bytes_sent_total": proc.bytes_sent_total,
        "bytes_sent_recent_burst": proc.bytes_sent_recent,
        "active_connections_count": proc.active_connections,
        "sensitive_file_hits": proc.sensitive_file_hits,
        "screen_capture_active": proc.screen_capture_active,
        "risk_score": proc.risk_score,
        "connections": conns,
        "recent_files": files,
        "alerts": alerts
    });

    Ok((proc.name.clone(), proc.path.clone(), evidence))
}

fn build_system_evidence(state: &Arc<AppState>) -> Value {
    let snap = state.build_snapshot();
    let interesting_procs: Vec<Value> = snap
        .processes
        .iter()
        .filter(|p| {
            p.active_connections > 0
                || p.bytes_sent_total > 0
                || p.risk_score > 0
                || p.sensitive_file_hits > 0
                || p.screen_capture_active
        })
        .take(30)
        .map(|p| {
            serde_json::json!({
                "pid": p.pid,
                "name": p.name,
                "path": p.path,
                "policy": p.policy,
                "bytes_sent_total": p.bytes_sent_total,
                "active_connections": p.active_connections,
                "sensitive_file_hits": p.sensitive_file_hits,
                "screen_capture_active": p.screen_capture_active,
                "risk_score": p.risk_score
            })
        })
        .collect();

    let recent_alerts: Vec<Value> = snap
        .alerts
        .iter()
        .take(15)
        .map(|a| {
            serde_json::json!({
                "severity": a.severity,
                "process": a.process_name,
                "title": a.title,
                "details": a.details
            })
        })
        .collect();

    serde_json::json!({
        "total_processes": snap.total_processes,
        "total_connections": snap.total_connections,
        "blocked_apps_count": snap.blocked_apps_count,
        "active_or_risky_processes": interesting_procs,
        "recent_alerts": recent_alerts
    })
}

/// Built-in offline Behavioral AI Analyst — works out-of-the-box with zero API keys!
fn builtin_analyze_process(
    name: &str,
    path: &str,
    pid: u32,
    ev: &Value,
) -> AiAnalysisResult {
    let mut score: i32 = 0;
    let mut reasons: Vec<String> = Vec::new();
    let low_path = path.to_lowercase();

    let bytes_sent = ev["bytes_sent_total"].as_u64().unwrap_or(0);
    let burst = ev["bytes_sent_recent_burst"].as_u64().unwrap_or(0);
    let sens_hits = ev["sensitive_file_hits"].as_u64().unwrap_or(0);
    let screen_cap = ev["screen_capture_active"].as_bool().unwrap_or(false);
    let alerts_len = ev["alerts"].as_array().map(|a| a.len()).unwrap_or(0);
    let conns = ev["connections"].as_array().cloned().unwrap_or_default();

    // 1. Check install path reputation
    if low_path.contains("\\temp\\") || low_path.contains("\\downloads\\") {
        score += 30;
        reasons.push(format!("รันจากโฟลเดอร์ชั่วคราว/ดาวน์โหลด ({}) ซึ่งมัลแวร์นิยมใช้", path));
    } else if low_path.starts_with("c:\\windows\\")
        || low_path.starts_with("c:\\program files\\")
        || low_path.starts_with("c:\\program files (x86)\\")
    {
        reasons.push("ติดตั้งอยู่ในโฟลเดอร์ระบบมาตรฐาน (Windows / Program Files)".into());
    } else if !path.is_empty() {
        score += 10;
        reasons.push(format!("รันจากโฟลเดอร์ผู้ใช้/ภายนอก: {}", path));
    }

    // 2. Credential / Temp image access
    if sens_hits > 0 {
        score += 45;
        reasons.push(format!(
            "พบการเข้าถึงไฟล์สำคัญ/ไฟล์ภาพชั่วคราว {} ครั้ง",
            sens_hits
        ));
    }
    if screen_cap {
        score += 45;
        reasons.push("กำลังเรียกใช้ระบบแคปหน้าจอของ Windows (Screen Capture API)!".into());
    }
    if alerts_len > 0 {
        score += 35;
        reasons.push(format!("มีการแจ้งเตือนความปลอดภัยแล้ว {} รายการ", alerts_len));
    }

    // 3. Outbound connections & exfiltration endpoints
    let mut raw_ip_count = 0usize;
    let mut exfil_domains: Vec<String> = Vec::new();
    for c in &conns {
        let dom = c["remote_domain"].as_str().unwrap_or("");
        let ip = c["remote_ip"].as_str().unwrap_or("");
        if dom.is_empty() && !ip.is_empty() && ip != "127.0.0.1" && ip != "::1" {
            raw_ip_count += 1;
        }
        let low_dom = dom.to_lowercase();
        for bad in SUSPICIOUS_EXFIL_DOMAINS {
            if low_dom.contains(bad) && !exfil_domains.contains(&dom.to_string()) {
                exfil_domains.push(dom.to_string());
            }
        }
    }
    if !exfil_domains.is_empty() {
        score += 35;
        reasons.push(format!(
            "เชื่อมต่อไปยังโดเมนที่มักใช้รับข้อมูล/Webhook: {}",
            exfil_domains.join(", ")
        ));
    }
    if raw_ip_count > 0 && low_path.contains("\\downloads\\") {
        score += 20;
        reasons.push(format!(
            "ติดต่อไปยัง IP เปลือย (ไม่มีชื่อโดเมน) {} จุด",
            raw_ip_count
        ));
    }

    // 4. Outbound volume
    if bytes_sent == 0 && conns.is_empty() {
        reasons.push("ไม่มีการส่งข้อมูลออกอินเทอร์เน็ตในขณะนี้ (0 B)".into());
    } else if bytes_sent < 15 * 1024 {
        reasons.push(format!(
            "ปริมาณส่งออกน้อยมาก ({:.1} KB) — ลักษณะคล้ายการเช็ก License หรือ Telemetry ขนาดเล็ก",
            bytes_sent as f64 / 1024.0
        ));
    } else if burst > 100 * 1024 {
        score += 25;
        reasons.push(format!(
            "มียอดอัปโหลดพุ่งเร็ว {:.1} KB (ขนาดใกล้เคียงการส่งภาพหน้าจอหรือไฟล์)",
            burst as f64 / 1024.0
        ));
    } else {
        reasons.push(format!(
            "มียอดส่งข้อมูลออกรวม {:.1} KB ไปยัง {} การเชื่อมต่อ",
            bytes_sent as f64 / 1024.0,
            conns.len()
        ));
    }

    let (verdict, recommended_action, summary) = if score >= 60 {
        (
            "dangerous".to_string(),
            "block".to_string(),
            format!(
                "โปรเซส '{}' มีพฤติกรรมเสี่ยงสูง (เช่น แตะไฟล์สำคัญ/แคปจอ/ส่งข้อมูลผิดปกติ) แนะนำให้กด 'บล็อก' ออกเน็ตทันที",
                name
            ),
        )
    } else if score >= 25 {
        (
            "suspicious".to_string(),
            "smart_guard".to_string(),
            format!(
                "โปรเซส '{}' มีจุดน่าสังเกตบางส่วน (เช่น โฟลเดอร์ที่รันหรือรูปแบบการเชื่อมต่อ) แนะนำให้ตั้งโหมด 'เฝ้าระวัง (Guard)' เพื่อดักจับยอดส่งออกพุ่ง",
                name
            ),
        )
    } else {
        (
            "safe".to_string(),
            "allow".to_string(),
            format!(
                "โปรเซส '{}' มีพฤติกรรมปกติ ไม่พบการแอบดึงรหัสผ่าน การแคปหน้าจอ หรือการส่งข้อมูลออกผิดปกติ",
                name
            ),
        )
    };

    AiAnalysisResult {
        target_name: name.to_string(),
        target_path: path.to_string(),
        pid: Some(pid),
        verdict,
        confidence: (75 + (score.min(20))).min(96) as u8,
        recommended_action,
        summary,
        reasons,
        provider_used: "Built-in Behavioral AI (Offline)".into(),
    }
}

fn builtin_analyze_system(ev: &Value) -> AiAnalysisResult {
    let alerts = ev["recent_alerts"].as_array().cloned().unwrap_or_default();
    let procs = ev["active_or_risky_processes"]
        .as_array()
        .cloned()
        .unwrap_or_default();

    let mut reasons = Vec::new();
    let mut risky = 0usize;
    for p in &procs {
        let r = p["risk_score"].as_u64().unwrap_or(0);
        let sc = p["screen_capture_active"].as_bool().unwrap_or(false);
        if r >= 50 || sc {
            risky += 1;
            reasons.push(format!(
                "พบโปรเซสเสี่ยง: {} (PID {}, Risk {})",
                p["name"].as_str().unwrap_or("?"),
                p["pid"].as_u64().unwrap_or(0),
                r
            ));
        }
    }
    if !alerts.is_empty() {
        reasons.push(format!(
            "มีการแจ้งเตือนความปลอดภัยสะสม {} รายการในระบบ",
            alerts.len()
        ));
    }
    if reasons.is_empty() {
        reasons.push(format!(
            "ตรวจโปรเซสที่มีกิจกรรมเครือข่าย/ไฟล์ทั้งหมด {} ตัว ไม่พบพฤติกรรมแอบส่งรหัสผ่านหรือแคปหน้าจอ",
            procs.len()
        ));
    }

    let (verdict, rec, summary) = if risky > 0 || alerts.len() >= 3 {
        (
            "suspicious".to_string(),
            "smart_guard".to_string(),
            format!(
                "พบโปรเซสที่ควรตรวจสอบ {} รายการ แนะนำให้ตรวจสอบในแท็บแจ้งเตือนหรือกด 'เฝ้าระวัง/บล็อก'",
                risky.max(1)
            ),
        )
    } else {
        (
            "safe".to_string(),
            "allow".to_string(),
            "ภาพรวมทั้งเครื่องปลอดภัยดีครับ ยังไม่พบพฤติกรรมขโมยรหัสผ่าน แอบแคปหน้าจอ หรือส่งข้อมูลออกผิดปกติ".to_string(),
        )
    };

    AiAnalysisResult {
        target_name: "System Security Audit".into(),
        target_path: String::new(),
        pid: None,
        verdict,
        confidence: 85,
        recommended_action: rec,
        summary,
        reasons,
        provider_used: "Built-in Behavioral AI (Offline)".into(),
    }
}

fn build_llm_prompt(scope_desc: &str, evidence: &Value) -> String {
    format!(
        r#"คุณคือผู้เชี่ยวชาญด้าน Windows Cybersecurity / EDR Analyst ช่วยวิเคราะห์หลักฐานการเชื่อมต่อเครือข่ายและไฟล์ของ "{}" จากข้อมูล JSON ด้านล่างนี้
ประเมินว่าแอปนี้กำลังส่งข้อมูลปกติ (เช่น เช็กอัปเดต/License/การทำงานปกติ) หรือมีความเสี่ยงแอบส่งภาพหน้าจอ/ขโมยรหัสผ่าน/ข้อมูลส่วนตัว

ตอบกลับเป็น JSON เท่านั้น (ห้ามมีข้อความอื่นนอก JSON และห้ามใส่ markdown code fence) ตามโครงสร้างนี้เป๊ะๆ:
{{
  "verdict": "safe" | "suspicious" | "dangerous",
  "confidence": 0-100,
  "recommended_action": "allow" | "smart_guard" | "block",
  "summary": "สรุปภาษาไทย 2-3 ประโยคที่เข้าใจง่ายว่าแอปนี้กำลังทำอะไรและปลอดภัยหรือไม่",
  "reasons": ["เหตุผลข้อที่ 1 เป็นภาษาไทย", "เหตุผลข้อที่ 2 เป็นภาษาไทย"]
}}

ข้อมูลหลักฐาน:
{}"#,
        scope_desc,
        serde_json::to_string_pretty(evidence).unwrap_or_default()
    )
}

fn parse_llm_json(
    raw_text: &str,
    target_name: String,
    target_path: String,
    pid: Option<u32>,
    provider_used: String,
) -> Result<AiAnalysisResult, String> {
    // Strip markdown code fences if the LLM included them
    let trimmed = raw_text.trim();
    let start = trimmed.find('{').ok_or("AI response did not contain JSON")?;
    let end = trimmed.rfind('}').ok_or("AI response did not contain closing brace")?;
    let slice = &trimmed[start..=end];

    let v: Value = serde_json::from_str(slice)
        .map_err(|e| format!("Failed to parse AI JSON: {}", e))?;

    let verdict = v["verdict"].as_str().unwrap_or("suspicious").to_string();
    let confidence = v["confidence"].as_u64().unwrap_or(75).min(100) as u8;
    let recommended_action = v["recommended_action"]
        .as_str()
        .unwrap_or("smart_guard")
        .to_string();
    let summary = v["summary"]
        .as_str()
        .unwrap_or("ไม่สามารถสรุปผลได้")
        .to_string();
    let reasons: Vec<String> = v["reasons"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();

    Ok(AiAnalysisResult {
        target_name,
        target_path,
        pid,
        verdict,
        confidence,
        recommended_action,
        summary,
        reasons,
        provider_used,
    })
}

async fn call_external_ai(
    provider: &str,
    api_key: &str,
    model: &str,
    endpoint: &str,
    prompt: &str,
) -> Result<(String, String), String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|e| format!("HTTP error: {}", e))?;

    match provider {
        "gemini" => {
            if api_key.trim().is_empty() {
                return Err("ยังไม่ได้ใส่ Gemini API Key ในหน้าตั้งค่า AI".into());
            }
            let mdl = if model.trim().is_empty() {
                "gemini-3.5-flash-lite"
            } else {
                model.trim()
            };
            let url = format!(
                "https://generativelanguage.googleapis.com/v1beta/models/{}:generateContent?key={}",
                mdl,
                api_key.trim()
            );
            let body = serde_json::json!({
                "contents": [{ "parts": [{ "text": prompt }] }],
                "generationConfig": {
                    "temperature": 0.2,
                    "maxOutputTokens": 2048,
                    "responseMimeType": "application/json"
                }
            });
            let resp = client
                .post(&url)
                .json(&body)
                .send()
                .await
                .map_err(|e| format!("Gemini request failed: {}", e))?;
            if !resp.status().is_success() {
                let status = resp.status();
                let txt = resp.text().await.unwrap_or_default();
                return Err(format!("Gemini HTTP {}: {}", status, txt));
            }
            let json: Value = resp.json().await.map_err(|e| e.to_string())?;
            let text = json["candidates"][0]["content"]["parts"][0]["text"]
                .as_str()
                .ok_or("Empty Gemini response")?
                .to_string();
            Ok((text, format!("Gemini ({})", mdl)))
        }
        "openai" => {
            if api_key.trim().is_empty() {
                return Err("ยังไม่ได้ใส่ OpenAI API Key ในหน้าตั้งค่า AI".into());
            }
            let mdl = if model.trim().is_empty() {
                "gpt-4o-mini"
            } else {
                model.trim()
            };
            let base = if endpoint.trim().is_empty() || endpoint.contains("11434") {
                "https://api.openai.com/v1"
            } else {
                endpoint.trim().trim_end_matches('/')
            };
            let url = format!("{}/chat/completions", base);
            let body = serde_json::json!({
                "model": mdl,
                "temperature": 0.2,
                "messages": [
                    { "role": "user", "content": prompt }
                ]
            });
            let resp = client
                .post(&url)
                .bearer_auth(api_key.trim())
                .json(&body)
                .send()
                .await
                .map_err(|e| format!("OpenAI request failed: {}", e))?;
            if !resp.status().is_success() {
                let status = resp.status();
                let txt = resp.text().await.unwrap_or_default();
                return Err(format!("OpenAI HTTP {}: {}", status, txt));
            }
            let json: Value = resp.json().await.map_err(|e| e.to_string())?;
            let text = json["choices"][0]["message"]["content"]
                .as_str()
                .ok_or("Empty OpenAI response")?
                .to_string();
            Ok((text, format!("OpenAI ({})", mdl)))
        }
        "ollama" => {
            let mdl = if model.trim().is_empty() {
                "llama3.2"
            } else {
                model.trim()
            };
            let base = if endpoint.trim().is_empty() {
                "http://127.0.0.1:11434"
            } else {
                endpoint.trim().trim_end_matches('/')
            };
            let url = format!("{}/api/generate", base);
            let body = serde_json::json!({
                "model": mdl,
                "prompt": prompt,
                "stream": false
            });
            let resp = client
                .post(&url)
                .json(&body)
                .send()
                .await
                .map_err(|e| format!("เชื่อมต่อ Ollama ที่ {} ไม่ได้: {}", base, e))?;
            if !resp.status().is_success() {
                let status = resp.status();
                let txt = resp.text().await.unwrap_or_default();
                return Err(format!("Ollama HTTP {}: {}", status, txt));
            }
            let json: Value = resp.json().await.map_err(|e| e.to_string())?;
            let text = json["response"]
                .as_str()
                .ok_or("Empty Ollama response")?
                .to_string();
            Ok((text, format!("Ollama Local ({})", mdl)))
        }
        _ => Err("Unknown AI provider".into()),
    }
}

pub async fn analyze_process(state: &Arc<AppState>, pid: u32) -> Result<AiAnalysisResult, String> {
    let (name, path, evidence) = build_process_evidence(state, pid)?;
    let cfg = state.config.read().unwrap().clone();

    if cfg.ai_provider == "builtin" {
        return Ok(builtin_analyze_process(&name, &path, pid, &evidence));
    }

    let prompt = build_llm_prompt(&format!("{} (PID {})", name, pid), &evidence);
    match call_external_ai(
        &cfg.ai_provider,
        &cfg.ai_api_key,
        &cfg.ai_model,
        &cfg.ai_endpoint,
        &prompt,
    )
    .await
    {
        Ok((text, prov)) => parse_llm_json(&text, name, path, Some(pid), prov),
        Err(err) => {
            // Graceful fallback to Built-in Behavioral AI with clear notice
            let mut fb = builtin_analyze_process(&name, &path, pid, &evidence);
            fb.reasons.insert(0, format!("(สลับมาใช้ Built-in AI ชั่วคราว: {})", err));
            Ok(fb)
        }
    }
}

pub async fn analyze_system(state: &Arc<AppState>) -> Result<AiAnalysisResult, String> {
    let evidence = build_system_evidence(state);
    let cfg = state.config.read().unwrap().clone();

    if cfg.ai_provider == "builtin" {
        return Ok(builtin_analyze_system(&evidence));
    }

    let prompt = build_llm_prompt("ภาพรวมความปลอดภัยทั้งเครื่องคอมพิวเตอร์", &evidence);
    match call_external_ai(
        &cfg.ai_provider,
        &cfg.ai_api_key,
        &cfg.ai_model,
        &cfg.ai_endpoint,
        &prompt,
    )
    .await
    {
        Ok((text, prov)) => {
            parse_llm_json(&text, "System Security Audit".into(), String::new(), None, prov)
        }
        Err(err) => {
            let mut fb = builtin_analyze_system(&evidence);
            fb.reasons.insert(0, format!("(สลับมาใช้ Built-in AI ชั่วคราว: {})", err));
            Ok(fb)
        }
    }
}

/// Background AI Auto-Watch loop: automatically inspects outbound non-system / guarded / risky apps
/// and fires alerts + Windows popups (and auto-blocks if AI verdict is "dangerous").
pub fn spawn_auto_watch(state: Arc<AppState>) {
    tokio::spawn(async move {
        let mut last_checked: HashMap<u32, chrono::DateTime<Utc>> = HashMap::new();
        tokio::time::sleep(Duration::from_secs(12)).await;

        loop {
            let enabled = state.config.read().unwrap().ai_auto_watch;
            if enabled {
                let now = Utc::now();
                let candidates: Vec<(u32, String, String)> = {
                    let snap = state.build_snapshot();
                    snap.processes
                        .into_iter()
                        .filter(|p| {
                            if p.pid == 0 || p.pid == 4 || p.policy == FirewallPolicy::Block {
                                return false;
                            }
                            let low_name = p.name.to_lowercase();
                            if CORE_TRUSTED_PROCESSES.contains(&low_name.as_str())
                                || state.is_trusted_app(&p.path)
                            {
                                return false;
                            }
                            let has_outbound = p.active_connections > 0 || p.bytes_sent_total > 0;
                            if !has_outbound {
                                return false;
                            }
                            let low_path = p.path.to_lowercase();
                            let is_untrusted_loc = !low_path.is_empty()
                                && !low_path.starts_with("c:\\windows\\")
                                && !low_path.starts_with("c:\\program files\\")
                                && !low_path.starts_with("c:\\program files (x86)\\");
                            p.policy == FirewallPolicy::SmartGuard
                                || p.risk_score >= 30
                                || (is_untrusted_loc && p.bytes_sent_total >= 20 * 1024)
                        })
                        .map(|p| (p.pid, p.name, p.path))
                        .take(5)
                        .collect()
                };

                for (pid, name, path) in candidates {
                    if let Some(prev) = last_checked.get(&pid) {
                        if (now - *prev).num_seconds() < 300 {
                            continue;
                        }
                    }
                    last_checked.insert(pid, now);

                    if let Ok(res) = analyze_process(&state, pid).await {
                        if res.verdict == "dangerous" {
                            let dedup = format!("ai_watch:danger:{}", pid);
                            state.record_alert(
                                &dedup,
                                AlertSeverity::Critical,
                                AlertCategory::AiThreatDetected,
                                pid,
                                name,
                                path,
                                res.provider_used.clone(),
                                format!("🤖 AI ตรวจพบแอปอันตราย: {}", res.target_name),
                                format!("{} ({})", res.summary, res.reasons.join(" • ")),
                                true, // Auto-block dangerous app via WFP!
                            );
                        } else if res.verdict == "suspicious" {
                            let dedup = format!("ai_watch:susp:{}", pid);
                            state.record_alert(
                                &dedup,
                                AlertSeverity::High,
                                AlertCategory::AiThreatDetected,
                                pid,
                                name,
                                path,
                                res.provider_used.clone(),
                                format!("🤖 AI พบพฤติกรรมน่าสงสัย: {}", res.target_name),
                                format!("{} ({})", res.summary, res.reasons.join(" • ")),
                                false,
                            );
                        }
                    }
                }

                // Prune old cache entries
                last_checked.retain(|_, t| (now - *t).num_seconds() < 600);
            }

            tokio::time::sleep(Duration::from_secs(10)).await;
        }
    });
}

/// Fetches the live list of available models from Google Gemini, OpenAI, or Local Ollama.
pub async fn list_available_models(
    state: &Arc<AppState>,
    provider: &str,
    api_key_override: Option<&str>,
    endpoint_override: Option<&str>,
) -> Result<Vec<String>, String> {
    let cfg = state.config.read().unwrap().clone();
    let api_key = api_key_override
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or(cfg.ai_api_key.trim())
        .to_string();
    let endpoint = endpoint_override
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or(cfg.ai_endpoint.trim())
        .to_string();

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()
        .map_err(|e| format!("HTTP error: {}", e))?;

    match provider {
        "gemini" => {
            if api_key.is_empty() {
                return Err("กรุณาใส่ Gemini API Key ก่อนดึงรายชื่อโมเดล".into());
            }
            let url = format!(
                "https://generativelanguage.googleapis.com/v1beta/models?key={}&pageSize=100",
                api_key
            );
            let resp = client
                .get(&url)
                .send()
                .await
                .map_err(|e| format!("เชื่อมต่อ Google API ไม่ได้: {}", e))?;
            if !resp.status().is_success() {
                let st = resp.status();
                let txt = resp.text().await.unwrap_or_default();
                return Err(format!("Google API HTTP {}: {}", st, txt));
            }
            let json: Value = resp.json().await.map_err(|e| e.to_string())?;
            let mut models: Vec<String> = json["models"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter(|m| {
                            m["supportedGenerationMethods"]
                                .as_array()
                                .map(|methods| {
                                    methods
                                        .iter()
                                        .any(|x| x.as_str() == Some("generateContent"))
                                })
                                .unwrap_or(false)
                        })
                        .filter_map(|m| m["name"].as_str())
                        .map(|n| n.trim_start_matches("models/").to_string())
                        .filter(|n| n.contains("gemini"))
                        .collect()
                })
                .unwrap_or_default();
            models.sort();
            models.reverse(); // Show newest models (3.x / 2.5) at the top
            Ok(models)
        }
        "openai" => {
            if api_key.is_empty() {
                return Err("กรุณาใส่ OpenAI API Key ก่อนดึงรายชื่อโมเดล".into());
            }
            let base = if endpoint.is_empty() || endpoint.contains("11434") {
                "https://api.openai.com/v1"
            } else {
                endpoint.trim_end_matches('/')
            };
            let url = format!("{}/models", base);
            let resp = client
                .get(&url)
                .bearer_auth(&api_key)
                .send()
                .await
                .map_err(|e| format!("เชื่อมต่อ OpenAI API ไม่ได้: {}", e))?;
            if !resp.status().is_success() {
                let st = resp.status();
                let txt = resp.text().await.unwrap_or_default();
                return Err(format!("OpenAI HTTP {}: {}", st, txt));
            }
            let json: Value = resp.json().await.map_err(|e| e.to_string())?;
            let mut models: Vec<String> = json["data"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|m| m["id"].as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            models.sort();
            Ok(models)
        }
        "ollama" => {
            let base = if endpoint.is_empty() {
                "http://127.0.0.1:11434"
            } else {
                endpoint.trim_end_matches('/')
            };
            let url = format!("{}/api/tags", base);
            let resp = client
                .get(&url)
                .send()
                .await
                .map_err(|e| format!("เชื่อมต่อ Ollama ที่ {} ไม่ได้: {}", base, e))?;
            if !resp.status().is_success() {
                return Err(format!("Ollama HTTP {}", resp.status()));
            }
            let json: Value = resp.json().await.map_err(|e| e.to_string())?;
            let models: Vec<String> = json["models"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|m| m["name"].as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            Ok(models)
        }
        _ => Ok(vec!["builtin-behavioral-ai".into()]),
    }
}
