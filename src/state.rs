use crate::config::{normalize_path, PersistedConfig};
use crate::models::{
    ActivityMapSnapshot, AiConfigRequest, AlertCategory, AlertSeverity, FileAccessRecord,
    FirewallPolicy, GraphEdge, GraphNode, GuardSettingsRequest, NetworkConnectionRecord,
    ProcessSummary, SecurityAlert,
};
use crate::threat_feed::ThreatFeedStore;
use crate::wfp::{is_elevated_admin, WfpFirewall};
use chrono::Utc;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use tokio::sync::broadcast;
use tracing::{info, warn};
use uuid::Uuid;

const MAX_ALERTS: usize = 200;
const MAX_RECENT_FILES: usize = 400;

#[derive(Debug, Clone)]
pub struct ProcessEntry {
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
    pub path: String,
    pub bytes_sent_total: u64,
    pub bytes_sent_window: u64,
    pub bytes_recv_total: u64,
    pub sensitive_file_hits: usize,
    pub screen_capture_active: bool,
    pub location_access_active: bool,
    pub alert_count: usize,
    pub started_at: chrono::DateTime<Utc>,
    pub last_seen: chrono::DateTime<Utc>,
}

pub struct AppState {
    pub is_admin: bool,
    pub wfp: Arc<WfpFirewall>,
    pub threat_feed: Arc<ThreatFeedStore>,
    pub etw_file_active: AtomicBool,
    pub etw_net_active: AtomicBool,
    pub config: RwLock<PersistedConfig>,
    pub processes: RwLock<HashMap<u32, ProcessEntry>>,
    pub connections: RwLock<HashMap<String, NetworkConnectionRecord>>,
    pub dns_cache: RwLock<HashMap<String, String>>,
    pub recent_files: RwLock<VecDeque<FileAccessRecord>>,
    pub alerts: RwLock<VecDeque<SecurityAlert>>,
    pub alert_dedup: RwLock<HashMap<String, chrono::DateTime<Utc>>>,
    pub tx: broadcast::Sender<String>,
}

impl AppState {
    pub fn new() -> Arc<Self> {
        let is_admin = is_elevated_admin();
        let wfp = Arc::new(WfpFirewall::new());
        let threat_feed = ThreatFeedStore::new();
        let config = PersistedConfig::load();

        // Re-apply persisted Block rules to WFP on startup
        if wfp.is_active() {
            for (path, policy) in &config.app_policies {
                if *policy == FirewallPolicy::Block {
                    if let Err(e) = wfp.block_application(path) {
                        warn!("Failed to re-apply persisted block for {}: {}", path, e);
                    }
                }
            }
        }

        let (tx, _) = broadcast::channel(64);

        Arc::new(Self {
            is_admin,
            wfp,
            threat_feed,
            etw_file_active: AtomicBool::new(false),
            etw_net_active: AtomicBool::new(false),
            config: RwLock::new(config),
            processes: RwLock::new(HashMap::new()),
            connections: RwLock::new(HashMap::new()),
            dns_cache: RwLock::new(HashMap::new()),
            recent_files: RwLock::new(VecDeque::with_capacity(MAX_RECENT_FILES)),
            alerts: RwLock::new(VecDeque::with_capacity(MAX_ALERTS)),
            alert_dedup: RwLock::new(HashMap::new()),
            tx,
        })
    }

    pub fn get_policy(&self, exe_path: &str) -> FirewallPolicy {
        let norm = normalize_path(exe_path);
        let cfg = self.config.read().unwrap();
        cfg.app_policies.get(&norm).copied().unwrap_or_default()
    }

    pub fn set_policy(&self, exe_path: &str, policy: FirewallPolicy) -> Result<(), String> {
        let norm = normalize_path(exe_path);
        if norm.is_empty() {
            return Err("Process path is empty".into());
        }

        match policy {
            FirewallPolicy::Block => {
                if self.wfp.is_active() {
                    self.wfp.block_application(exe_path)?;
                }
            }
            FirewallPolicy::Allow | FirewallPolicy::SmartGuard => {
                if self.wfp.is_active() {
                    let _ = self.wfp.unblock_application(exe_path);
                }
            }
        }

        {
            let mut cfg = self.config.write().unwrap();
            if policy == FirewallPolicy::Allow {
                cfg.app_policies.remove(&norm);
                if !cfg.trusted_apps.contains(&norm) {
                    cfg.trusted_apps.push(norm);
                }
            } else {
                cfg.trusted_apps.retain(|x| x != &norm);
                cfg.app_policies.insert(norm, policy);
            }
            cfg.save();
        }

        info!("Updated policy for '{}' -> {:?}", exe_path, policy);
        Ok(())
    }

    pub fn is_trusted_app(&self, exe_path: &str) -> bool {
        let norm = normalize_path(exe_path);
        if norm.is_empty() {
            return false;
        }
        self.config.read().unwrap().trusted_apps.contains(&norm)
    }

    pub fn update_guard_settings(&self, req: GuardSettingsRequest) {
        let mut cfg = self.config.write().unwrap();
        cfg.auto_block_credential_theft = req.auto_block_credential_theft;
        cfg.auto_block_upload_spike = req.auto_block_upload_spike;
        cfg.upload_spike_threshold_kb = req.upload_spike_threshold_kb.max(1);
        if let Some(zt) = req.zero_trust_new_apps {
            cfg.zero_trust_new_apps = zt;
        }
        cfg.save();
    }

    pub fn update_ai_config(&self, req: AiConfigRequest) {
        let mut cfg = self.config.write().unwrap();
        cfg.ai_provider = req.ai_provider;
        cfg.ai_model = req.ai_model;
        cfg.ai_endpoint = req.ai_endpoint;
        if let Some(key) = req.ai_api_key {
            if !key.trim().is_empty() {
                cfg.ai_api_key = key.trim().to_string();
            }
        }
        if let Some(aw) = req.ai_auto_watch {
            cfg.ai_auto_watch = aw;
        }
        cfg.save();
    }

    pub fn record_alert(
        &self,
        dedup_key: &str,
        severity: AlertSeverity,
        category: AlertCategory,
        pid: u32,
        process_name: String,
        process_path: String,
        target: String,
        title: String,
        details: String,
        should_auto_block: bool,
    ) {
        let now = Utc::now();
        {
            let mut dedup = self.alert_dedup.write().unwrap();
            if let Some(prev) = dedup.get(dedup_key) {
                if (now - *prev).num_seconds() < 15 {
                    return;
                }
            }
            dedup.insert(dedup_key.to_string(), now);
            if dedup.len() > 2000 {
                dedup.retain(|_, t| (now - *t).num_seconds() < 60);
            }
        }

        let mut auto_blocked = false;
        if should_auto_block && !process_path.is_empty() {
            if self.set_policy(&process_path, FirewallPolicy::Block).is_ok() {
                auto_blocked = true;
            }
        }

        {
            let mut procs = self.processes.write().unwrap();
            if let Some(p) = procs.get_mut(&pid) {
                p.alert_count += 1;
            }
        }

        let alert = SecurityAlert {
            id: Uuid::new_v4().to_string(),
            timestamp: now,
            severity,
            category,
            pid,
            process_name,
            process_path,
            target,
            title,
            details,
            auto_blocked,
        };

        // Fire native Windows desktop popup notification for High / Critical alerts
        if matches!(severity, AlertSeverity::Critical | AlertSeverity::High) {
            let popup_body = if auto_blocked {
                format!("[บล็อกอัตโนมัติแล้ว] {}", alert.details)
            } else {
                alert.details.clone()
            };
            crate::tray::show_tray_notification(
                &alert.title,
                &popup_body,
                severity == AlertSeverity::Critical,
            );
        }

        let mut alerts = self.alerts.write().unwrap();
        alerts.push_front(alert);
        while alerts.len() > MAX_ALERTS {
            alerts.pop_back();
        }
    }

    pub fn clear_alerts(&self) {
        self.alerts.write().unwrap().clear();
    }

    pub fn record_file_access(&self, record: FileAccessRecord) {
        if record.is_sensitive {
            let mut procs = self.processes.write().unwrap();
            if let Some(p) = procs.get_mut(&record.pid) {
                p.sensitive_file_hits += 1;
            }
        }

        let mut files = self.recent_files.write().unwrap();
        // Deduplicate consecutive identical (pid, path)
        if let Some(front) = files.front() {
            if front.pid == record.pid && front.path == record.path {
                return;
            }
        }
        files.push_front(record);
        while files.len() > MAX_RECENT_FILES {
            files.pop_back();
        }
    }

    pub fn record_dns(&self, ip: String, domain: String) {
        if ip.is_empty() || domain.is_empty() {
            return;
        }
        let mut cache = self.dns_cache.write().unwrap();
        cache.insert(ip, domain);
        if cache.len() > 4000 {
            cache.clear();
        }
    }

    pub fn build_snapshot(&self) -> ActivityMapSnapshot {
        let now = Utc::now();
        let cfg = self.config.read().unwrap().clone();
        let procs_map = self.processes.read().unwrap().clone();
        let conns_map = self.connections.read().unwrap().clone();
        let recent_files_vec: Vec<FileAccessRecord> =
            self.recent_files.read().unwrap().iter().cloned().collect();
        let alerts_vec: Vec<SecurityAlert> =
            self.alerts.read().unwrap().iter().cloned().collect();

        // Count active connections per PID
        let mut conn_counts: HashMap<u32, usize> = HashMap::new();
        let mut active_conns: Vec<NetworkConnectionRecord> = Vec::new();
        for c in conns_map.values() {
            if (now - c.last_seen).num_seconds() <= 30 {
                *conn_counts.entry(c.pid).or_insert(0) += 1;
                active_conns.push(c.clone());
            }
        }
        active_conns.sort_by(|a, b| b.last_seen.cmp(&a.last_seen));

        // Build Process Summaries
        let mut proc_summaries: Vec<ProcessSummary> = Vec::new();
        for p in procs_map.values() {
            let policy = cfg
                .app_policies
                .get(&normalize_path(&p.path))
                .copied()
                .unwrap_or_default();
            let active_conn = conn_counts.get(&p.pid).copied().unwrap_or(0);

            let mut risk_score: u32 = 0;
            if p.sensitive_file_hits > 0 {
                risk_score += 50;
            }
            if p.screen_capture_active {
                risk_score += 40;
            }
            if p.location_access_active {
                risk_score += 35;
            }
            if p.alert_count > 0 {
                risk_score += (p.alert_count as u32 * 25).min(50);
            }
            if p.bytes_sent_window > cfg.upload_spike_threshold_kb * 1024 {
                risk_score += 30;
            }
            risk_score = risk_score.min(100);

            proc_summaries.push(ProcessSummary {
                pid: p.pid,
                parent_pid: p.parent_pid,
                name: p.name.clone(),
                path: p.path.clone(),
                policy,
                bytes_sent_total: p.bytes_sent_total,
                bytes_sent_recent: p.bytes_sent_window,
                bytes_recv_total: p.bytes_recv_total,
                active_connections: active_conn,
                sensitive_file_hits: p.sensitive_file_hits,
                screen_capture_active: p.screen_capture_active,
                location_access_active: p.location_access_active,
                alert_count: p.alert_count,
                risk_score,
                started_at: p.started_at,
                last_seen: p.last_seen,
            });
        }

        // Also include pre-blocked / pre-guarded offline apps from sentinel_rules.json (PID 0)
        // so users can pre-block an .exe BEFORE ever launching it and manage it in the UI!
        let running_paths: HashSet<String> = proc_summaries
            .iter()
            .map(|p| normalize_path(&p.path))
            .collect();
        for (rule_path, policy) in &cfg.app_policies {
            if *policy == FirewallPolicy::Allow || running_paths.contains(rule_path) {
                continue;
            }
            let name = rule_path
                .rsplit('\\')
                .next()
                .unwrap_or(rule_path)
                .to_string();
            proc_summaries.push(ProcessSummary {
                pid: 0,
                parent_pid: 0,
                name,
                path: rule_path.clone(),
                policy: *policy,
                bytes_sent_total: 0,
                bytes_sent_recent: 0,
                bytes_recv_total: 0,
                active_connections: 0,
                sensitive_file_hits: 0,
                screen_capture_active: false,
                location_access_active: false,
                alert_count: 0,
                risk_score: 0,
                started_at: now,
                last_seen: now,
            });
        }

        // Default server sort: most recently launched first so newly opened apps appear at top
        proc_summaries.sort_by(|a, b| {
            b.started_at
                .cmp(&a.started_at)
                .then_with(|| b.risk_score.cmp(&a.risk_score))
                .then_with(|| a.name.cmp(&b.name))
        });

        // Build Interactive Activity Map Graph (focus on interesting/active processes to keep map crisp)
        let mut nodes: Vec<GraphNode> = Vec::new();
        let mut edges: Vec<GraphEdge> = Vec::new();
        let mut node_ids: HashSet<String> = HashSet::new();
        let mut edge_keys: HashSet<String> = HashSet::new();

        // Pick top processes that have network activity, sensitive file hits, alerts, screen capture, or Block/SmartGuard policy
        let mut map_pids: HashSet<u32> = HashSet::new();
        for ps in proc_summaries.iter() {
            if ps.risk_score > 0
                || ps.active_connections > 0
                || ps.sensitive_file_hits > 0
                || ps.screen_capture_active
                || ps.location_access_active
                || ps.policy != FirewallPolicy::Allow
            {
                if map_pids.len() < 40 {
                    map_pids.insert(ps.pid);
                }
            }
        }

        for ps in proc_summaries.iter().filter(|p| map_pids.contains(&p.pid)) {
            let pid_node = format!("proc:{}", ps.pid);
            if node_ids.insert(pid_node.clone()) {
                nodes.push(GraphNode {
                    id: pid_node.clone(),
                    label: ps.name.clone(),
                    node_type: "process".into(),
                    risk: ps.risk_score,
                    blocked: ps.policy == FirewallPolicy::Block,
                    meta: serde_json::json!({
                        "pid": ps.pid,
                        "path": ps.path,
                        "policy": ps.policy,
                        "bytes_sent": ps.bytes_sent_total,
                        "bytes_recv": ps.bytes_recv_total,
                        "alerts": ps.alert_count,
                    }),
                });
            }

            // Screen capture node if active
            if ps.screen_capture_active {
                let sc_id = "sensor:screen_capture".to_string();
                if node_ids.insert(sc_id.clone()) {
                    nodes.push(GraphNode {
                        id: sc_id.clone(),
                        label: "Screen Capture / Display".into(),
                        node_type: "screen_capture".into(),
                        risk: 90,
                        blocked: false,
                        meta: serde_json::json!({ "sensor": "Windows Graphics Capture" }),
                    });
                }
                let ek = format!("{}->{}", pid_node, sc_id);
                if edge_keys.insert(ek) {
                    edges.push(GraphEdge {
                        source: pid_node.clone(),
                        target: sc_id,
                        edge_type: "screen_capture".into(),
                        label: "CAPTURING SCREEN".into(),
                        bytes: 0,
                        blocked: ps.policy == FirewallPolicy::Block,
                    });
                }
            }

            // Location sensor node if active
            if ps.location_access_active {
                let loc_id = "sensor:location".to_string();
                if node_ids.insert(loc_id.clone()) {
                    nodes.push(GraphNode {
                        id: loc_id.clone(),
                        label: "📍 ตำแหน่งที่ตั้ง (Location)".into(),
                        node_type: "screen_capture".into(),
                        risk: 85,
                        blocked: false,
                        meta: serde_json::json!({ "sensor": "Windows Location / GPS" }),
                    });
                }
                let ek = format!("{}->{}", pid_node, loc_id);
                if edge_keys.insert(ek) {
                    edges.push(GraphEdge {
                        source: pid_node.clone(),
                        target: loc_id,
                        edge_type: "screen_capture".into(),
                        label: "ACCESSING LOCATION".into(),
                        bytes: 0,
                        blocked: ps.policy == FirewallPolicy::Block,
                    });
                }
            }
        }

        // Add Remote Network Nodes & Edges
        for c in active_conns.iter().take(120) {
            if !map_pids.contains(&c.pid) {
                continue;
            }
            if c.remote_addr == "0.0.0.0"
                || c.remote_addr == "::"
                || c.remote_addr == "127.0.0.1"
                || c.remote_addr == "::1"
            {
                continue;
            }
            let pid_node = format!("proc:{}", c.pid);
            let target_label = c
                .remote_domain
                .clone()
                .unwrap_or_else(|| format!("{}:{}", c.remote_addr, c.remote_port));
            let remote_id = format!("net:{}", target_label);
            if node_ids.insert(remote_id.clone()) {
                nodes.push(GraphNode {
                    id: remote_id.clone(),
                    label: target_label.clone(),
                    node_type: "remote".into(),
                    risk: if c.blocked { 70 } else { 10 },
                    blocked: c.blocked,
                    meta: serde_json::json!({
                        "ip": c.remote_addr,
                        "port": c.remote_port,
                        "domain": c.remote_domain,
                        "protocol": c.protocol,
                    }),
                });
            }
            let ek = format!("{}->{}", pid_node, remote_id);
            if edge_keys.insert(ek) {
                edges.push(GraphEdge {
                    source: pid_node,
                    target: remote_id,
                    edge_type: "network".into(),
                    label: format!("{}:{}", c.protocol, c.remote_port),
                    bytes: c.bytes_sent,
                    blocked: c.blocked,
                });
            }
        }

        // Add Sensitive & Recent File Access Nodes & Edges
        let mut file_edges_added = 0usize;
        for f in recent_files_vec.iter() {
            if file_edges_added >= 80 {
                break;
            }
            if !f.is_sensitive && !map_pids.contains(&f.pid) {
                continue;
            }
            let pid_node = format!("proc:{}", f.pid);
            if !node_ids.contains(&pid_node) {
                node_ids.insert(pid_node.clone());
                nodes.push(GraphNode {
                    id: pid_node.clone(),
                    label: f.process_name.clone(),
                    node_type: "process".into(),
                    risk: if f.is_sensitive { 80 } else { 10 },
                    blocked: false,
                    meta: serde_json::json!({ "pid": f.pid }),
                });
            }
            let short_name = f
                .sensitivity_label
                .clone()
                .unwrap_or_else(|| {
                    f.path
                        .rsplit('\\')
                        .next()
                        .unwrap_or(&f.path)
                        .to_string()
                });
            let file_id = format!("file:{}", short_name);
            if node_ids.insert(file_id.clone()) {
                nodes.push(GraphNode {
                    id: file_id.clone(),
                    label: short_name.clone(),
                    node_type: if f.is_sensitive {
                        "credential".into()
                    } else {
                        "file".into()
                    },
                    risk: if f.is_sensitive { 95 } else { 5 },
                    blocked: false,
                    meta: serde_json::json!({
                        "path": f.path,
                        "sensitive": f.is_sensitive,
                        "label": f.sensitivity_label,
                    }),
                });
            }
            let ek = format!("{}->{}", pid_node, file_id);
            if edge_keys.insert(ek) {
                edges.push(GraphEdge {
                    source: pid_node,
                    target: file_id,
                    edge_type: if f.is_sensitive {
                        "credential_read".into()
                    } else {
                        "file_read".into()
                    },
                    label: f.operation.clone(),
                    bytes: 0,
                    blocked: false,
                });
                file_edges_added += 1;
            }
        }

        let blocked_apps_count = cfg
            .app_policies
            .values()
            .filter(|p| **p == FirewallPolicy::Block)
            .count();

        ActivityMapSnapshot {
            timestamp: now,
            is_admin: self.is_admin,
            wfp_active: self.wfp.is_active(),
            etw_file_active: self.etw_file_active.load(Ordering::Relaxed),
            etw_net_active: self.etw_net_active.load(Ordering::Relaxed),
            auto_block_credential_theft: cfg.auto_block_credential_theft,
            auto_block_upload_spike: cfg.auto_block_upload_spike,
            zero_trust_new_apps: cfg.zero_trust_new_apps,
            upload_spike_threshold_kb: cfg.upload_spike_threshold_kb,
            total_processes: proc_summaries.len(),
            total_connections: active_conns.len(),
            total_alerts: alerts_vec.len(),
            blocked_apps_count,
            threat_ips_count: self.threat_feed.ips_count(),
            threat_domains_count: self.threat_feed.domains_count(),
            threat_feed_updated: self.threat_feed.last_updated(),
            threat_feed_updating: self.threat_feed.is_updating(),
            ai_provider: cfg.ai_provider.clone(),
            ai_model: cfg.ai_model.clone(),
            ai_endpoint: cfg.ai_endpoint.clone(),
            ai_has_key: !cfg.ai_api_key.is_empty(),
            ai_auto_watch: cfg.ai_auto_watch,
            nodes,
            edges,
            processes: proc_summaries.into_iter().take(150).collect(),
            alerts: alerts_vec.into_iter().take(80).collect(),
            recent_files: recent_files_vec.into_iter().take(120).collect(),
            recent_connections: active_conns.into_iter().take(120).collect(),
        }
    }
}
