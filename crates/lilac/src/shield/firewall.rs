//! IP firewall: blocked IPs are dropped before a single byte is read.

use crate::config::FirewallCfg;
use dashmap::DashMap;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

#[derive(Default, Serialize, Deserialize)]
struct FirewallFile {
    #[serde(default)]
    blocked: Vec<IpAddr>,
    /// IPs that skip the antibot and the firewall.
    #[serde(default)]
    allowed: Vec<IpAddr>,
}

pub struct Firewall {
    /// ip -> expiry (None = until removed)
    blocked: DashMap<IpAddr, Option<Instant>>,
    allowed: DashMap<IpAddr, ()>,
    path: PathBuf,
    cfg: RwLock<FirewallCfg>,
}

impl Firewall {
    pub fn load(path: PathBuf, cfg: FirewallCfg) -> Self {
        let fw = Self {
            blocked: DashMap::new(),
            allowed: DashMap::new(),
            path,
            cfg: RwLock::new(cfg),
        };
        if let Ok(text) = std::fs::read_to_string(&fw.path) {
            match serde_yaml::from_str::<FirewallFile>(&text) {
                Ok(f) => {
                    for ip in f.blocked {
                        fw.blocked.insert(ip, None);
                    }
                    for ip in f.allowed {
                        fw.allowed.insert(ip, ());
                    }
                }
                Err(e) => tracing::warn!("Could not read {}: {e}", fw.path.display()),
            }
        }
        fw
    }

    pub fn set_config(&self, cfg: FirewallCfg) {
        *self.cfg.write() = cfg;
    }

    pub fn is_allowed(&self, ip: &IpAddr) -> bool {
        self.allowed.contains_key(ip)
    }

    pub fn is_blocked(&self, ip: &IpAddr) -> bool {
        if !self.cfg.read().enabled || self.is_allowed(ip) {
            return false;
        }
        let expired = match self.blocked.get(ip) {
            None => return false,
            Some(e) => matches!(*e, Some(until) if until <= Instant::now()),
        };
        if expired {
            self.blocked.remove(ip);
            self.run_hook(false, *ip, 0);
            return false;
        }
        true
    }

    /// Block an IP. `seconds = None` blocks until removed and saves it to the file.
    pub fn block(&self, ip: IpAddr, seconds: Option<u64>, reason: &str) {
        if self.is_allowed(&ip) || !self.cfg.read().enabled {
            return;
        }
        let was = self
            .blocked
            .insert(ip, seconds.map(|s| Instant::now() + Duration::from_secs(s)));
        if was.is_none() {
            tracing::info!("Firewall blocked {ip} ({reason})");
            self.run_hook(true, ip, seconds.unwrap_or(0));
        }
        if seconds.is_none() {
            self.save();
        }
    }

    pub fn unblock(&self, ip: &IpAddr) -> bool {
        let removed = self.blocked.remove(ip).is_some();
        if removed {
            self.run_hook(false, *ip, 0);
            self.save();
        }
        removed
    }

    pub fn allow(&self, ip: IpAddr) {
        self.blocked.remove(&ip);
        self.allowed.insert(ip, ());
        self.save();
    }

    pub fn disallow(&self, ip: &IpAddr) -> bool {
        let r = self.allowed.remove(ip).is_some();
        self.save();
        r
    }

    pub fn list(&self) -> Vec<(IpAddr, Option<u64>)> {
        let now = Instant::now();
        let mut v: Vec<_> = self
            .blocked
            .iter()
            .filter(|e| e.value().is_none_or(|u| u > now))
            .map(|e| (*e.key(), e.value().map(|u| (u - now).as_secs())))
            .collect();
        v.sort();
        v
    }

    pub fn allowed_list(&self) -> Vec<IpAddr> {
        let mut v: Vec<_> = self.allowed.iter().map(|e| *e.key()).collect();
        v.sort();
        v
    }

    pub fn blocked_count(&self) -> usize {
        self.blocked.len()
    }

    /// Drop expired entries.
    pub fn sweep(&self) {
        let now = Instant::now();
        let expired: Vec<IpAddr> = self
            .blocked
            .iter()
            .filter(|e| matches!(*e.value(), Some(u) if u <= now))
            .map(|e| *e.key())
            .collect();
        for ip in expired {
            self.blocked.remove(&ip);
            self.run_hook(false, ip, 0);
        }
    }

    fn save(&self) {
        let file = FirewallFile {
            blocked: {
                let mut v: Vec<_> = self
                    .blocked
                    .iter()
                    .filter(|e| e.value().is_none())
                    .map(|e| *e.key())
                    .collect();
                v.sort();
                v
            },
            allowed: self.allowed_list(),
        };
        let text = format!(
            "# Lilac firewall. Blocked IPs are dropped on connect, allowed IPs skip every check.\n{}",
            serde_yaml::to_string(&file).unwrap_or_default()
        );
        if let Err(e) = std::fs::write(&self.path, text) {
            tracing::warn!("Could not save {}: {e}", self.path.display());
        }
    }

    fn run_hook(&self, block: bool, ip: IpAddr, seconds: u64) {
        let cfg = self.cfg.read();
        let template = if block {
            &cfg.on_block
        } else {
            &cfg.on_unblock
        };
        if template.trim().is_empty() {
            return;
        }
        // `IpAddr` only prints digits, hex letters, dots and colons, so it is
        // safe to put into a shell command.
        let cmd = template
            .replace("{ip}", &ip.to_string())
            .replace("{seconds}", &seconds.to_string());
        tokio::spawn(async move {
            match tokio::process::Command::new("sh")
                .arg("-c")
                .arg(&cmd)
                .status()
                .await
            {
                Ok(s) if s.success() => {}
                Ok(s) => tracing::warn!("Firewall command \"{cmd}\" exited with {s}"),
                Err(e) => tracing::warn!("Firewall command \"{cmd}\" failed: {e}"),
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fw() -> Firewall {
        let dir = std::env::temp_dir().join(format!("lilac-fw-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        Firewall::load(
            dir.join("firewall.yml"),
            FirewallCfg {
                enabled: true,
                on_block: String::new(),
                on_unblock: String::new(),
            },
        )
    }

    #[test]
    fn block_expire_and_persist() {
        let f = fw();
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        f.block(ip, None, "test");
        assert!(f.is_blocked(&ip));
        let again = Firewall::load(f.path.clone(), f.cfg.read().clone());
        assert!(again.is_blocked(&ip), "permanent blocks are saved");
        assert!(f.unblock(&ip));
        assert!(!f.is_blocked(&ip));
        let ip2: IpAddr = "::1".parse().unwrap();
        f.blocked
            .insert(ip2, Some(Instant::now() - Duration::from_secs(1)));
        assert!(!f.is_blocked(&ip2), "expired blocks are lifted");
        f.allow(ip);
        f.block(ip, None, "test");
        assert!(!f.is_blocked(&ip), "allowed IPs are never blocked");
    }
}
