use crate::models::FirewallPolicy;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedConfig {
    pub auto_block_credential_theft: bool,
    pub auto_block_upload_spike: bool,
    pub upload_spike_threshold_kb: u64,
    pub app_policies: HashMap<String, FirewallPolicy>,
    #[serde(default = "default_ai_provider")]
    pub ai_provider: String, // "builtin" | "gemini" | "openai" | "ollama"
    #[serde(default)]
    pub ai_api_key: String,
    #[serde(default = "default_ai_model")]
    pub ai_model: String,
    #[serde(default = "default_ai_endpoint")]
    pub ai_endpoint: String,
    #[serde(default = "default_true")]
    pub ai_auto_watch: bool,
    #[serde(default)]
    pub zero_trust_new_apps: bool,
    #[serde(default)]
    pub trusted_apps: Vec<String>,
}

fn default_true() -> bool {
    true
}
fn default_ai_provider() -> String {
    "builtin".into()
}
fn default_ai_model() -> String {
    "gemini-3.5-flash-lite".into()
}
fn default_ai_endpoint() -> String {
    "http://127.0.0.1:11434".into()
}

impl Default for PersistedConfig {
    fn default() -> Self {
        Self {
            auto_block_credential_theft: true,
            auto_block_upload_spike: false,
            upload_spike_threshold_kb: 150,
            app_policies: HashMap::new(),
            ai_provider: default_ai_provider(),
            ai_api_key: String::new(),
            ai_model: default_ai_model(),
            ai_endpoint: default_ai_endpoint(),
            ai_auto_watch: true,
            zero_trust_new_apps: false,
            trusted_apps: Vec::new(),
        }
    }
}

impl PersistedConfig {
    pub fn config_path() -> PathBuf {
        if let Ok(pd) = std::env::var("PROGRAMDATA") {
            let dir = PathBuf::from(pd).join("SentinelWall");
            if std::fs::create_dir_all(&dir).is_ok() {
                let target = dir.join("sentinel_rules.json");
                // Migrate legacy local sentinel_rules.json if present and target doesn't exist yet
                if !target.exists() {
                    let legacy = PathBuf::from("sentinel_rules.json");
                    if legacy.exists() {
                        let _ = std::fs::copy(&legacy, &target);
                    }
                }
                return target;
            }
        }
        PathBuf::from("sentinel_rules.json")
    }

    pub fn load() -> Self {
        let path = Self::config_path();
        if let Ok(content) = std::fs::read_to_string(&path) {
            if let Ok(cfg) = serde_json::from_str::<Self>(&content) {
                return cfg;
            }
        }
        Self::default()
    }

    pub fn save(&self) {
        let path = Self::config_path();
        if let Ok(json) = serde_json::to_string_pretty(self) {
            let _ = std::fs::write(path, json);
        }
    }
}

/// Sensitive Windows password, credential, browser secret, and wallet paths targeted by infostealers.
pub struct SensitiveRule {
    pub pattern: &'static str,
    pub exact_suffix: bool,
    pub label: &'static str,
    pub is_credential: bool,
    pub trusted_owners: &'static [&'static str],
}

pub const SENSITIVE_FILE_RULES: &[SensitiveRule] = &[
    // Windows OS SAM / LSA / Registry Hives (exact hive files, never systemprofile!)
    SensitiveRule {
        pattern: "\\windows\\system32\\config\\sam",
        exact_suffix: true,
        label: "ไฟล์รหัสผ่าน Windows (SAM Hive)",
        is_credential: true,
        trusted_owners: &["system", "registry", "svchost.exe", "lsass.exe"],
    },
    SensitiveRule {
        pattern: "\\windows\\system32\\config\\security",
        exact_suffix: true,
        label: "ไฟล์ความลับ Windows (SECURITY Hive)",
        is_credential: true,
        trusted_owners: &["system", "registry", "svchost.exe", "lsass.exe"],
    },
    SensitiveRule {
        pattern: "\\windows\\system32\\config\\system",
        exact_suffix: true,
        label: "ไฟล์คีย์ระบบ Windows (SYSTEM Hive)",
        is_credential: true,
        trusted_owners: &["system", "registry", "svchost.exe", "lsass.exe"],
    },
    SensitiveRule {
        pattern: "\\windows\\repair\\sam",
        exact_suffix: true,
        label: "ไฟล์สำรองรหัสผ่าน Windows (Repair SAM)",
        is_credential: true,
        trusted_owners: &["system"],
    },
    SensitiveRule {
        pattern: "\\windows\\system32\\config\\regback\\sam",
        exact_suffix: true,
        label: "ไฟล์สำรองรหัสผ่าน Windows (RegBack SAM)",
        is_credential: true,
        trusted_owners: &["system"],
    },
    // Windows Credential Manager & DPAPI Master Keys
    SensitiveRule {
        pattern: "\\microsoft\\credentials\\",
        exact_suffix: false,
        label: "คลังรหัสผ่าน Windows (Credential Manager)",
        is_credential: true,
        trusted_owners: &[
            "lsass.exe",
            "svchost.exe",
            "explorer.exe",
            "credentialuibroker.exe",
            "taskhostw.exe",
        ],
    },
    SensitiveRule {
        pattern: "\\microsoft\\vault\\",
        exact_suffix: false,
        label: "คลังรหัสผ่านเว็บ Windows (Web Vault)",
        is_credential: true,
        trusted_owners: &[
            "lsass.exe",
            "svchost.exe",
            "explorer.exe",
            "msedge.exe",
            "msedgewebview2.exe",
        ],
    },
    SensitiveRule {
        pattern: "\\microsoft\\protect\\",
        exact_suffix: false,
        label: "คีย์ถอดรหัส Windows (DPAPI Master Key)",
        is_credential: true,
        trusted_owners: &[
            "lsass.exe",
            "svchost.exe",
            "explorer.exe",
            "chrome.exe",
            "msedge.exe",
            "msedgewebview2.exe",
            "antigravity.exe",
            "language_server.exe",
            "chatgpt.exe",
        ],
    },
    // Chromium Browsers ONLY (Chrome / Edge / Brave / Opera / Vivaldi — NOT Electron/WebView2 app own folders!)
    SensitiveRule {
        pattern: "\\google\\chrome\\user data\\",
        exact_suffix: false,
        label: "รหัสผ่าน/คุกกี้ Google Chrome",
        is_credential: true,
        trusted_owners: &["chrome.exe"],
    },
    SensitiveRule {
        pattern: "\\microsoft\\edge\\user data\\",
        exact_suffix: false,
        label: "รหัสผ่าน/คุกกี้ Microsoft Edge",
        is_credential: true,
        trusted_owners: &["msedge.exe", "msedgewebview2.exe"],
    },
    SensitiveRule {
        pattern: "\\bravesoftware\\brave-browser\\user data\\",
        exact_suffix: false,
        label: "รหัสผ่าน/คุกกี้ Brave Browser",
        is_credential: true,
        trusted_owners: &["brave.exe"],
    },
    SensitiveRule {
        pattern: "\\opera software\\",
        exact_suffix: false,
        label: "รหัสผ่าน/คุกกี้ Opera Browser",
        is_credential: true,
        trusted_owners: &["opera.exe"],
    },
    SensitiveRule {
        pattern: "\\vivaldi\\user data\\",
        exact_suffix: false,
        label: "รหัสผ่าน/คุกกี้ Vivaldi Browser",
        is_credential: true,
        trusted_owners: &["vivaldi.exe"],
    },
    // Firefox
    SensitiveRule {
        pattern: "\\mozilla\\firefox\\profiles\\",
        exact_suffix: false,
        label: "รหัสผ่าน Firefox (key4.db / logins.json)",
        is_credential: true,
        trusted_owners: &["firefox.exe"],
    },
    // SSH, Cloud, Git, Discord, Telegram
    SensitiveRule {
        pattern: "\\.ssh\\id_",
        exact_suffix: false,
        label: "คีย์ส่วนตัว SSH (SSH Private Key)",
        is_credential: true,
        trusted_owners: &["ssh.exe", "git.exe", "sshd.exe"],
    },
    SensitiveRule {
        pattern: "\\.aws\\credentials",
        exact_suffix: false,
        label: "คีย์บัญชี AWS Cloud",
        is_credential: true,
        trusted_owners: &["aws.exe", "python.exe"],
    },
    SensitiveRule {
        pattern: "\\.git-credentials",
        exact_suffix: false,
        label: "รหัสผ่าน Git Credentials",
        is_credential: true,
        trusted_owners: &["git.exe", "git-credential-manager.exe"],
    },
    SensitiveRule {
        pattern: "\\discord\\local storage\\leveldb",
        exact_suffix: false,
        label: "โทเค็นล็อกอิน Discord",
        is_credential: true,
        trusted_owners: &["discord.exe"],
    },
    SensitiveRule {
        pattern: "\\telegram desktop\\tdata",
        exact_suffix: false,
        label: "ข้อมูลเซสชัน Telegram (tdata)",
        is_credential: true,
        trusted_owners: &["telegram.exe"],
    },
];

/// Trusted core OS/AV/IDE processes excluded from false-positive alerts.
pub const CORE_TRUSTED_PROCESSES: &[&str] = &[
    "system",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "mbamservice.exe",
    "malwarebytes.exe",
    "ddshelper.exe",
    "mbamtray.exe",
    "msmpeng.exe",
    "searchindexer.exe",
    "sentinel-firewall.exe",
    "antigravity.exe",
    "language_server.exe",
    "copilotapp.exe",
    "chatgpt.exe",
    "codex.exe",
    "chrome.exe",
    "msedge.exe",
    "msedgewebview2.exe",
    "firefox.exe",
    "brave.exe",
    "gh.exe",
    "git.exe",
    "git-remote-https.exe",
    "python.exe",
    "uv.exe",
    "node.exe",
];

pub fn normalize_path(path: &str) -> String {
    path.trim().replace('/', "\\").to_lowercase()
}

pub fn match_sensitive_file(path: &str, process_name: &str) -> Option<(&'static str, bool)> {
    let lower_path = normalize_path(path);
    let lower_proc = process_name.to_lowercase();

    if CORE_TRUSTED_PROCESSES.contains(&lower_proc.as_str()) {
        return None;
    }

    // Never false-match Windows systemprofile folders (e.g. C:\Windows\System32\config\systemprofile\...)
    if lower_path.contains("\\config\\systemprofile\\") {
        return None;
    }

    for rule in SENSITIVE_FILE_RULES {
        let matched = if rule.exact_suffix {
            lower_path.ends_with(rule.pattern)
                || lower_path.ends_with(&format!("{}.sav", rule.pattern))
                || lower_path.ends_with(&format!("{}.log", rule.pattern))
                || lower_path.ends_with(&format!("{}.log1", rule.pattern))
                || lower_path.ends_with(&format!("{}.log2", rule.pattern))
        } else {
            lower_path.contains(rule.pattern)
        };

        if matched {
            if rule.trusted_owners.contains(&lower_proc.as_str()) {
                return None;
            }
            // For browser User Data folders, ONLY alert on actual secret files (Login Data, Local State, Cookies, Web Data)
            if rule.pattern.contains("\\user data\\") || rule.pattern.contains("\\opera software\\")
            {
                let is_secret = lower_path.ends_with("\\login data")
                    || lower_path.ends_with("\\local state")
                    || lower_path.ends_with("\\network\\cookies")
                    || lower_path.ends_with("\\cookies")
                    || lower_path.ends_with("\\web data");
                if !is_secret {
                    return None;
                }
            }
            if rule.pattern.contains("firefox\\profiles")
                && !(lower_path.ends_with("logins.json")
                    || lower_path.ends_with("key4.db")
                    || lower_path.ends_with("cookies.sqlite")
                    || lower_path.ends_with("cert9.db"))
            {
                return None;
            }
            return Some((rule.label, rule.is_credential));
        }
    }

    None
}
