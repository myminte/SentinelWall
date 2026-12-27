use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tracing::{info, warn};

const IPSUM_IPS_URL: &str = "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt";
const URLHAUS_DOMAINS_URL: &str =
    "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-domains.txt";
const PHISHING_DOMAINS_URL: &str =
    "https://malware-filter.gitlab.io/malware-filter/phishing-filter-domains.txt";

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct PersistedFeed {
    last_updated: Option<DateTime<Utc>>,
    ips: Vec<String>,
    domains: Vec<String>,
}

pub struct ThreatFeedStore {
    ips: RwLock<HashSet<String>>,
    domains: RwLock<HashSet<String>>,
    last_updated: RwLock<Option<DateTime<Utc>>>,
    updating: AtomicBool,
}

impl ThreatFeedStore {
    pub fn new() -> Arc<Self> {
        let store = Arc::new(Self {
            ips: RwLock::new(HashSet::new()),
            domains: RwLock::new(HashSet::new()),
            last_updated: RwLock::new(None),
            updating: AtomicBool::new(false),
        });
        store.load_from_disk();
        store
    }

    fn cache_path() -> PathBuf {
        if let Ok(pd) = std::env::var("PROGRAMDATA") {
            let dir = PathBuf::from(pd).join("SentinelWall");
            if std::fs::create_dir_all(&dir).is_ok() {
                return dir.join("threat_feeds.json");
            }
        }
        PathBuf::from("threat_feeds.json")
    }

    fn load_from_disk(&self) {
        let path = Self::cache_path();
        if let Ok(txt) = std::fs::read_to_string(&path) {
            if let Ok(pf) = serde_json::from_str::<PersistedFeed>(&txt) {
                *self.ips.write().unwrap() = pf.ips.into_iter().collect();
                *self.domains.write().unwrap() = pf.domains.into_iter().collect();
                *self.last_updated.write().unwrap() = pf.last_updated;
                info!(
                    "Loaded cached threat feed: {} IPs, {} domains",
                    self.ips_count(),
                    self.domains_count()
                );
            }
        }
    }

    fn save_to_disk(&self) {
        let pf = PersistedFeed {
            last_updated: *self.last_updated.read().unwrap(),
            ips: self.ips.read().unwrap().iter().cloned().collect(),
            domains: self.domains.read().unwrap().iter().cloned().collect(),
        };
        if let Ok(json) = serde_json::to_string(&pf) {
            let _ = std::fs::write(Self::cache_path(), json);
        }
    }

    pub fn ips_count(&self) -> usize {
        self.ips.read().unwrap().len()
    }

    pub fn domains_count(&self) -> usize {
        self.domains.read().unwrap().len()
    }

    pub fn last_updated(&self) -> Option<DateTime<Utc>> {
        *self.last_updated.read().unwrap()
    }

    pub fn is_updating(&self) -> bool {
        self.updating.load(Ordering::Relaxed)
    }

    pub fn check_ip(&self, ip: &str) -> bool {
        self.ips.read().unwrap().contains(ip)
    }

    pub fn check_domain(&self, domain: &str) -> bool {
        let low = domain.trim().trim_end_matches('.').to_lowercase();
        if low.is_empty() {
            return false;
        }
        let guard = self.domains.read().unwrap();
        if guard.contains(&low) {
            return true;
        }
        // Check parent domain match (e.g. sub.evil.com -> evil.com)
        let mut rest = low.as_str();
        while let Some(pos) = rest.find('.') {
            rest = &rest[pos + 1..];
            if rest.contains('.') && guard.contains(rest) {
                return true;
            }
        }
        false
    }

    pub async fn refresh_now(self: &Arc<Self>) -> Result<(usize, usize), String> {
        if self
            .updating
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err("กำลังอัปเดตฐานข้อมูลอยู่แล้ว".into());
        }

        let result = self.fetch_all_feeds().await;
        self.updating.store(false, Ordering::SeqCst);
        result
    }

    async fn fetch_all_feeds(&self) -> Result<(usize, usize), String> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(25))
            .user_agent("SentinelWall/1.0")
            .build()
            .map_err(|e| format!("HTTP client error: {}", e))?;

        let mut new_ips: HashSet<String> = HashSet::new();
        let mut new_domains: HashSet<String> = HashSet::new();
        let mut any_ok = false;

        // 1. IPsum Level 3+ (Verified Malicious / C2 / Botnet IPs — updated daily)
        if let Ok(resp) = client.get(IPSUM_IPS_URL).send().await {
            if resp.status().is_success() {
                if let Ok(text) = resp.text().await {
                    any_ok = true;
                    for line in text.lines() {
                        let l = line.trim();
                        if l.is_empty() || l.starts_with('#') {
                            continue;
                        }
                        if l.parse::<IpAddr>().is_ok() {
                            new_ips.insert(l.to_string());
                        }
                    }
                }
            }
        } else {
            warn!("Failed to fetch IPsum malicious IP list");
        }

        // 2. URLhaus Malware Filter Domains (updated hourly)
        if let Ok(resp) = client.get(URLHAUS_DOMAINS_URL).send().await {
            if resp.status().is_success() {
                if let Ok(text) = resp.text().await {
                    any_ok = true;
                    for line in text.lines() {
                        let l = line.trim().to_lowercase();
                        if l.is_empty() || l.starts_with('#') || l.starts_with('!') || !l.contains('.') || l.contains(' ') {
                            continue;
                        }
                        new_domains.insert(l);
                    }
                }
            }
        } else {
            warn!("Failed to fetch URLhaus domain list");
        }

        // 3. Phishing / Credential Stealer Domains (updated daily)
        if let Ok(resp) = client.get(PHISHING_DOMAINS_URL).send().await {
            if resp.status().is_success() {
                if let Ok(text) = resp.text().await {
                    any_ok = true;
                    for line in text.lines() {
                        let l = line.trim().to_lowercase();
                        if l.is_empty() || l.starts_with('#') || l.starts_with('!') || !l.contains('.') || l.contains(' ') {
                            continue;
                        }
                        new_domains.insert(l);
                    }
                }
            }
        } else {
            warn!("Failed to fetch Phishing domain list");
        }

        if !any_ok {
            return Err("ไม่สามารถเชื่อมต่อแหล่งฐานข้อมูลภัยคุกคามได้ (ตรวจสอบอินเทอร์เน็ต)".into());
        }

        let ip_cnt = new_ips.len();
        let dom_cnt = new_domains.len();
        *self.ips.write().unwrap() = new_ips;
        *self.domains.write().unwrap() = new_domains;
        *self.last_updated.write().unwrap() = Some(Utc::now());
        self.save_to_disk();

        info!(
            "Threat feed updated successfully: {} malicious IPs, {} malicious domains",
            ip_cnt, dom_cnt
        );
        Ok((ip_cnt, dom_cnt))
    }

    pub fn spawn_auto_updater(self: Arc<Self>) {
        tokio::spawn(async move {
            // Short initial delay so network is ready after boot
            tokio::time::sleep(Duration::from_secs(5)).await;
            loop {
                let needs_update = match self.last_updated() {
                    None => true,
                    Some(ts) => (Utc::now() - ts).num_hours() >= 24,
                };
                if needs_update {
                    if let Err(e) = self.refresh_now().await {
                        warn!("Auto threat-feed update failed: {}", e);
                    }
                }
                // Re-check every 6 hours (updates once per 24h)
                tokio::time::sleep(Duration::from_secs(6 * 3600)).await;
            }
        });
    }
}
