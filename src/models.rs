use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirewallPolicy {
    Allow,
    Block,
    SmartGuard,
}

impl Default for FirewallPolicy {
    fn default() -> Self {
        Self::Allow
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertSeverity {
    Info,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertCategory {
    CredentialTheft,
    ScreenCapture,
    UploadSpike,
    AntiReRecon,
    FirewallBlocked,
    SuspiciousFileAccess,
    MalwareConnection,
    LocationAccess,
    AiThreatDetected,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityAlert {
    pub id: String,
    pub timestamp: DateTime<Utc>,
    pub severity: AlertSeverity,
    pub category: AlertCategory,
    pub pid: u32,
    pub process_name: String,
    pub process_path: String,
    pub target: String,
    pub title: String,
    pub details: String,
    pub auto_blocked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileAccessRecord {
    pub timestamp: DateTime<Utc>,
    pub pid: u32,
    pub process_name: String,
    pub path: String,
    pub operation: String,
    pub is_sensitive: bool,
    pub sensitivity_label: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkConnectionRecord {
    pub pid: u32,
    pub process_name: String,
    pub protocol: String,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    pub remote_domain: Option<String>,
    pub state: String,
    pub bytes_sent: u64,
    pub bytes_recv: u64,
    pub last_seen: DateTime<Utc>,
    pub blocked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessSummary {
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
    pub path: String,
    pub policy: FirewallPolicy,
    pub bytes_sent_total: u64,
    pub bytes_sent_recent: u64,
    pub bytes_recv_total: u64,
    pub active_connections: usize,
    pub sensitive_file_hits: usize,
    pub screen_capture_active: bool,
    pub location_access_active: bool,
    pub alert_count: usize,
    pub risk_score: u32,
    pub started_at: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphNode {
    pub id: String,
    pub label: String,
    pub node_type: String, // "process", "file", "credential", "remote", "screen_capture"
    pub risk: u32,
    pub blocked: bool,
    pub meta: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphEdge {
    pub source: String,
    pub target: String,
    pub edge_type: String, // "network", "file_read", "credential_read", "screen_capture", "spawn"
    pub label: String,
    pub bytes: u64,
    pub blocked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivityMapSnapshot {
    pub timestamp: DateTime<Utc>,
    pub is_admin: bool,
    pub wfp_active: bool,
    pub etw_file_active: bool,
    pub etw_net_active: bool,
    pub auto_block_credential_theft: bool,
    pub auto_block_upload_spike: bool,
    pub zero_trust_new_apps: bool,
    pub upload_spike_threshold_kb: u64,
    pub total_processes: usize,
    pub total_connections: usize,
    pub total_alerts: usize,
    pub blocked_apps_count: usize,
    pub threat_ips_count: usize,
    pub threat_domains_count: usize,
    pub threat_feed_updated: Option<DateTime<Utc>>,
    pub threat_feed_updating: bool,
    pub ai_provider: String,
    pub ai_model: String,
    pub ai_endpoint: String,
    pub ai_has_key: bool,
    pub ai_auto_watch: bool,
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
    pub processes: Vec<ProcessSummary>,
    pub alerts: Vec<SecurityAlert>,
    pub recent_files: Vec<FileAccessRecord>,
    pub recent_connections: Vec<NetworkConnectionRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyUpdateRequest {
    pub process_path: String,
    pub policy: FirewallPolicy,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardSettingsRequest {
    pub auto_block_credential_theft: bool,
    pub auto_block_upload_spike: bool,
    #[serde(default)]
    pub zero_trust_new_apps: Option<bool>,
    pub upload_spike_threshold_kb: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KillProcessRequest {
    pub pid: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiConfigRequest {
    pub ai_provider: String,
    pub ai_api_key: Option<String>,
    pub ai_model: String,
    pub ai_endpoint: String,
    pub ai_auto_watch: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiAnalyzeProcessRequest {
    pub pid: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiListModelsRequest {
    pub ai_provider: String,
    pub ai_api_key: Option<String>,
    pub ai_endpoint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiAnalysisResult {
    pub target_name: String,
    pub target_path: String,
    pub pid: Option<u32>,
    pub verdict: String,            // "safe" | "suspicious" | "dangerous"
    pub confidence: u8,             // 0..100
    pub recommended_action: String, // "allow" | "smart_guard" | "block"
    pub summary: String,
    pub reasons: Vec<String>,
    pub provider_used: String,
}
