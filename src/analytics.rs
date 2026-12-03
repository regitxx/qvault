use std::collections::{BTreeMap, HashMap};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalyticsEvent {
    pub timestamp_utc: String,
    pub event_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chain_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tree_depth: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vault_prefix: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tx_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub referer: Option<String>,
}

pub struct AnalyticsStore {
    file_path: Option<PathBuf>,
    admin_token: Option<String>,
    lock: Mutex<()>,
    in_memory: Mutex<Vec<AnalyticsEvent>>,
}

impl AnalyticsStore {
    pub fn from_env() -> Self {
        let data_dir = std::env::var("QVAULT_DATA_DIR")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let admin_token = std::env::var("QVAULT_ADMIN_TOKEN")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        Self::new(data_dir, admin_token)
    }

    pub fn new(data_dir: Option<PathBuf>, admin_token: Option<String>) -> Self {
        let file_path = data_dir.and_then(|dir| {
            if fs::create_dir_all(&dir).is_ok() {
                Some(dir.join("events.jsonl"))
            } else {
                None
            }
        });
        Self {
            file_path,
            admin_token,
            lock: Mutex::new(()),
            in_memory: Mutex::new(Vec::new()),
        }
    }

    pub fn has_admin_token(&self) -> bool {
        self.admin_token.is_some()
    }

    pub fn verify_token(&self, presented: &str) -> bool {
        let Some(expected) = &self.admin_token else {
            return false;
        };
        if expected.len() != presented.len() {
            return false;
        }
        let mut diff = 0u8;
        for (a, b) in expected.bytes().zip(presented.bytes()) {
            diff |= a ^ b;
        }
        diff == 0
    }

    pub fn record(&self, ev: AnalyticsEvent) {
        if let Ok(line) = serde_json::to_string(&ev) {
            eprintln!("[analytics] {line}");
            if let Some(path) = &self.file_path {
                if let Ok(_g) = self.lock.lock() {
                    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
                        let _ = writeln!(f, "{line}");
                    }
                }
            }
        }
        if let Ok(mut mem) = self.in_memory.lock() {
            mem.push(ev);
            if mem.len() > 2_000 {
                let drop_n = mem.len() - 2_000;
                mem.drain(0..drop_n);
            }
        }
    }

    pub fn read_all(&self) -> Vec<AnalyticsEvent> {
        if let Some(path) = &self.file_path {
            if let Ok(_g) = self.lock.lock() {
                if let Ok(f) = fs::File::open(path) {
                    let reader = BufReader::new(f);
                    let mut out = Vec::new();
                    for line in reader.lines().map_while(Result::ok) {
                        if let Ok(ev) = serde_json::from_str::<AnalyticsEvent>(&line) {
                            out.push(ev);
                        }
                    }
                    return out;
                }
            }
        }
        self.in_memory.lock().map(|m| m.clone()).unwrap_or_default()
    }

    pub fn summary_json(&self) -> Value {
        let all = self.read_all();
        let mut by_type: BTreeMap<String, usize> = BTreeMap::new();
        let mut by_chain: BTreeMap<String, usize> = BTreeMap::new();
        let mut onchain_deploys = 0usize;
        let mut onchain_txs = 0usize;
        let mut unique_vaults: HashMap<String, usize> = HashMap::new();

        for ev in &all {
            *by_type.entry(ev.event_type.clone()).or_insert(0) += 1;
            if let Some(cid) = ev.chain_id {
                *by_chain.entry(cid.to_string()).or_insert(0) += 1;
            }
            if ev.event_type == "onchain_deploy" {
                onchain_deploys += 1;
            }
            if ev.event_type.starts_with("onchain_") && ev.event_type != "onchain_deploy" {
                onchain_txs += 1;
            }
            if let Some(vp) = &ev.vault_prefix {
                *unique_vaults.entry(vp.clone()).or_insert(0) += 1;
            }
        }

        let recent: Vec<AnalyticsEvent> = all.iter().rev().take(25).cloned().collect();
        json!({
            "storage_path": self.file_path.as_ref().map(|p| p.display().to_string()).unwrap_or_else(|| "in-memory".to_string()),
            "total_events": all.len(),
            "unique_vaults": unique_vaults.len(),
            "onchain_deploys": onchain_deploys,
            "onchain_txs": onchain_txs,
            "by_type": by_type,
            "by_chain": by_chain,
            "recent_events": recent
        })
    }
}

pub fn now_utc_iso8601() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // Civil date conversion from Unix epoch seconds (Howard Hinnant algorithm)
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}
