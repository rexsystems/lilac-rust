//! VPN, proxy and country checks.
//!
//! Nothing leaves the machine until at least one service is enabled in
//! lilac.yml. Results are cached so each IP is looked up once per period.

use crate::config::{AntiVpn as Cfg, KeyedService};
use anyhow::{Context, Result};
use dashmap::DashMap;
use ipnet::IpNet;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, PartialEq)]
pub enum Verdict {
    Allow,
    Vpn { services: Vec<&'static str> },
    Country(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CacheEntry {
    flagged_by: Vec<String>,
    country: Option<String>,
    /// unix seconds
    checked: u64,
}

#[derive(Default, Serialize, Deserialize)]
struct Lists {
    /// IPs, CIDR ranges or player names that always pass.
    #[serde(default)]
    allow: Vec<String>,
    /// IPs, CIDR ranges or player names that are always blocked as VPN.
    #[serde(default)]
    deny: Vec<String>,
}

pub struct AntiVpn {
    cfg: RwLock<Cfg>,
    http: reqwest::Client,
    cache: DashMap<IpAddr, CacheEntry>,
    lists: RwLock<Lists>,
    geo: RwLock<Option<maxminddb::Reader<Vec<u8>>>>,
    cache_path: PathBuf,
    lists_path: PathBuf,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn matches(entry: &str, ip: &IpAddr, name: &str) -> bool {
    let e = entry.trim();
    if let Ok(net) = e.parse::<IpNet>() {
        return net.contains(ip);
    }
    if let Ok(single) = e.parse::<IpAddr>() {
        return &single == ip;
    }
    e.eq_ignore_ascii_case(name)
}

impl AntiVpn {
    pub fn new(cfg: Cfg, http: reqwest::Client, dir: PathBuf) -> Self {
        let cache_path = dir.join("antivpn-cache.json");
        let lists_path = dir.join("antivpn-lists.yml");
        let s = Self {
            cfg: RwLock::new(cfg),
            http,
            cache: DashMap::new(),
            lists: RwLock::new(Lists::default()),
            geo: RwLock::new(None),
            cache_path,
            lists_path,
        };
        if let Ok(text) = std::fs::read_to_string(&s.cache_path) {
            if let Ok(map) =
                serde_json::from_str::<std::collections::HashMap<IpAddr, CacheEntry>>(&text)
            {
                for (k, v) in map {
                    s.cache.insert(k, v);
                }
            }
        }
        if let Ok(text) = std::fs::read_to_string(&s.lists_path) {
            if let Ok(l) = serde_yaml::from_str(&text) {
                *s.lists.write() = l;
            }
        } else {
            s.save_lists();
        }
        s.load_geo();
        s
    }

    pub fn set_config(&self, cfg: Cfg) {
        *self.cfg.write() = cfg;
        self.load_geo();
    }

    fn load_geo(&self) {
        let path = self.cfg.read().geoip.database.clone();
        let reader = if path.trim().is_empty() {
            None
        } else {
            match maxminddb::Reader::open_readfile(&path) {
                Ok(r) => Some(r),
                Err(e) => {
                    tracing::warn!("Could not open GeoIP database {path}: {e}");
                    None
                }
            }
        };
        *self.geo.write() = reader;
    }

    pub fn enabled_services(&self) -> Vec<&'static str> {
        let c = self.cfg.read();
        let s = &c.services;
        [
            ("proxycheck", &s.proxycheck),
            ("vpnapi", &s.vpnapi),
            ("iphub", &s.iphub),
            ("getipintel", &s.getipintel),
            ("ip-api", &s.ip_api),
            ("iphunter", &s.iphunter),
            ("ipqualityscore", &s.ipqualityscore),
        ]
        .into_iter()
        .filter(|(_, svc)| svc.enabled)
        .map(|(n, _)| n)
        .collect()
    }

    pub fn is_active(&self) -> bool {
        let c = self.cfg.read();
        c.enabled && (!self.enabled_services().is_empty() || self.geo.read().is_some())
    }

    pub fn country(&self, ip: IpAddr) -> Option<String> {
        let geo = self.geo.read();
        let reader = geo.as_ref()?;
        let c: maxminddb::geoip2::Country = reader.lookup(ip).ok()?;
        c.country.and_then(|c| c.iso_code).map(|s| s.to_string())
    }

    /// Check a joining player. Errors from services are logged and ignored, so an
    /// outage of a lookup service never locks real players out.
    pub async fn check(&self, ip: IpAddr, name: &str) -> Verdict {
        let cfg = self.cfg.read().clone();
        if !cfg.enabled || ip.is_loopback() {
            return Verdict::Allow;
        }
        {
            let lists = self.lists.read();
            if lists.allow.iter().any(|e| matches(e, &ip, name)) {
                return Verdict::Allow;
            }
            if lists.deny.iter().any(|e| matches(e, &ip, name)) {
                return Verdict::Vpn {
                    services: vec!["deny-list"],
                };
            }
        }

        if let Some(cc) = self.country(ip) {
            let allow = &cfg.geoip.allow_countries;
            let deny = &cfg.geoip.deny_countries;
            if deny.iter().any(|c| c.eq_ignore_ascii_case(&cc))
                || (!allow.is_empty() && !allow.iter().any(|c| c.eq_ignore_ascii_case(&cc)))
            {
                return Verdict::Country(cc);
            }
        }

        let services = self.enabled_services();
        if services.is_empty() {
            return Verdict::Allow;
        }

        let fresh = self
            .cache
            .get(&ip)
            .filter(|e| now_secs().saturating_sub(e.checked) < cfg.cache_hours * 3600)
            .map(|e| e.clone());
        let flagged_by: Vec<String> = match fresh {
            Some(e) => e.flagged_by,
            None => {
                let mut flagged = Vec::new();
                for svc in &services {
                    match self.query(svc, &cfg, ip).await {
                        Ok(true) => flagged.push(svc.to_string()),
                        Ok(false) => {}
                        Err(e) => tracing::debug!("AntiVPN {svc} failed for {ip}: {e:#}"),
                    }
                    if flagged.len() as u32 >= cfg.flags_to_block {
                        break;
                    }
                }
                self.cache.insert(
                    ip,
                    CacheEntry {
                        flagged_by: flagged.clone(),
                        country: None,
                        checked: now_secs(),
                    },
                );
                self.save_cache();
                flagged
            }
        };
        if flagged_by.len() as u32 >= cfg.flags_to_block.max(1) {
            let services: Vec<&'static str> = services
                .into_iter()
                .filter(|s| flagged_by.iter().any(|f| f == s))
                .collect();
            if !cfg.discord_webhook.is_empty() {
                self.notify(&cfg.discord_webhook, name, ip, &flagged_by.join(", "));
            }
            return Verdict::Vpn { services };
        }
        Verdict::Allow
    }

    async fn get_json(&self, url: &str, header: Option<(&str, &str)>) -> Result<Value> {
        let mut req = self.http.get(url).timeout(Duration::from_secs(4));
        if let Some((k, v)) = header {
            req = req.header(k, v);
        }
        let resp = req.send().await?.error_for_status()?;
        Ok(resp.json().await?)
    }

    async fn query(&self, svc: &str, cfg: &Cfg, ip: IpAddr) -> Result<bool> {
        let s = &cfg.services;
        match svc {
            "proxycheck" => {
                let mut url = format!("https://proxycheck.io/v2/{ip}?vpn=1&risk=1");
                if !s.proxycheck.key.is_empty() {
                    url.push_str(&format!("&key={}", s.proxycheck.key));
                }
                Ok(parse_proxycheck(
                    &self.get_json(&url, None).await?,
                    ip,
                    &s.proxycheck,
                ))
            }
            "vpnapi" => {
                let url = format!("https://vpnapi.io/api/{ip}?key={}", s.vpnapi.key);
                Ok(parse_vpnapi(&self.get_json(&url, None).await?))
            }
            "iphub" => {
                let v = self
                    .get_json(
                        &format!("https://v2.api.iphub.info/ip/{ip}"),
                        Some(("X-Key", &s.iphub.key)),
                    )
                    .await?;
                Ok(v["block"].as_i64().unwrap_or(0) >= s.iphub.block.unwrap_or(1))
            }
            "getipintel" => {
                let url = format!(
                    "https://check.getipintel.net/check.php?ip={ip}&contact={}&flags=m",
                    s.getipintel.contact
                );
                let body = self
                    .http
                    .get(url)
                    .timeout(Duration::from_secs(4))
                    .send()
                    .await?
                    .text()
                    .await?;
                let score: f64 = body
                    .trim()
                    .parse()
                    .context("getipintel returned an error")?;
                if score < 0.0 {
                    anyhow::bail!("getipintel error code {score}");
                }
                Ok(score >= s.getipintel.score.unwrap_or(0.95))
            }
            "ip-api" => {
                let v = self
                    .get_json(
                        &format!("http://ip-api.com/json/{ip}?fields=status,proxy,hosting"),
                        None,
                    )
                    .await?;
                Ok(parse_ip_api(&v))
            }
            "iphunter" => {
                let v = self
                    .get_json(
                        &format!("https://www.iphunter.info:8082/v1/ip/{ip}"),
                        Some(("X-Key", &s.iphunter.key)),
                    )
                    .await?;
                Ok(v["data"]["block"].as_i64().unwrap_or(0) >= s.iphunter.block.unwrap_or(1))
            }
            "ipqualityscore" => {
                let url = format!(
                    "https://ipqualityscore.com/api/json/ip/{}/{ip}",
                    s.ipqualityscore.key
                );
                Ok(parse_ipqs(
                    &self.get_json(&url, None).await?,
                    &s.ipqualityscore,
                ))
            }
            _ => Ok(false),
        }
    }

    fn notify(&self, webhook: &str, name: &str, ip: IpAddr, services: &str) {
        let http = self.http.clone();
        let webhook = webhook.to_string();
        let content =
            format!("Lilac blocked **{name}** ({ip}) as a VPN or proxy. Flagged by: {services}");
        tokio::spawn(async move {
            let body =
                serde_json::json!({ "content": content, "allowed_mentions": { "parse": [] } });
            if let Err(e) = http.post(webhook).json(&body).send().await {
                tracing::debug!("Discord webhook failed: {e}");
            }
        });
    }

    fn save_cache(&self) {
        let map: std::collections::HashMap<IpAddr, CacheEntry> = self
            .cache
            .iter()
            .map(|e| (*e.key(), e.value().clone()))
            .collect();
        if let Ok(text) = serde_json::to_string(&map) {
            let _ = std::fs::write(&self.cache_path, text);
        }
    }

    fn save_lists(&self) {
        let l = self.lists.read();
        let text = format!(
            "# AntiVPN lists. Entries can be IPs, CIDR ranges (1.2.3.0/24) or player names.\n{}",
            serde_yaml::to_string(&*l).unwrap_or_default()
        );
        let _ = std::fs::write(&self.lists_path, text);
    }

    pub fn add_to_list(&self, allow: bool, entry: &str) {
        {
            let mut l = self.lists.write();
            let list = if allow { &mut l.allow } else { &mut l.deny };
            if !list.iter().any(|e| e.eq_ignore_ascii_case(entry)) {
                list.push(entry.to_string());
            }
        }
        self.save_lists();
    }

    pub fn remove_from_lists(&self, entry: &str) -> bool {
        let removed = {
            let mut l = self.lists.write();
            let before = l.allow.len() + l.deny.len();
            l.allow.retain(|e| !e.eq_ignore_ascii_case(entry));
            l.deny.retain(|e| !e.eq_ignore_ascii_case(entry));
            before != l.allow.len() + l.deny.len()
        };
        self.save_lists();
        removed
    }

    /// Every entry on the allow and deny lists.
    pub fn list_entries(&self) -> Vec<String> {
        let l = self.lists.read();
        l.allow.iter().chain(l.deny.iter()).cloned().collect()
    }

    pub fn clear_cache(&self) {
        self.cache.clear();
        self.save_cache();
    }

    pub fn cached(&self, ip: &IpAddr) -> Option<Vec<String>> {
        self.cache.get(ip).map(|e| e.flagged_by.clone())
    }
}

fn truthy(v: &Value) -> bool {
    match v {
        Value::Bool(b) => *b,
        Value::String(s) => s.eq_ignore_ascii_case("yes") || s.eq_ignore_ascii_case("true"),
        Value::Number(n) => n.as_i64().unwrap_or(0) != 0,
        _ => false,
    }
}

fn parse_proxycheck(v: &Value, ip: IpAddr, svc: &KeyedService) -> bool {
    let entry = &v[ip.to_string()];
    let risk = entry["risk"]
        .as_u64()
        .or_else(|| entry["risk"].as_str().and_then(|s| s.parse().ok()))
        .unwrap_or(0);
    truthy(&entry["proxy"]) || risk >= svc.risk.unwrap_or(66) as u64
}

fn parse_vpnapi(v: &Value) -> bool {
    let s = &v["security"];
    truthy(&s["vpn"]) || truthy(&s["proxy"]) || truthy(&s["tor"]) || truthy(&s["relay"])
}

fn parse_ip_api(v: &Value) -> bool {
    v["status"] == "success" && (truthy(&v["proxy"]) || truthy(&v["hosting"]))
}

fn parse_ipqs(v: &Value, svc: &KeyedService) -> bool {
    truthy(&v["vpn"])
        || truthy(&v["proxy"])
        || truthy(&v["tor"])
        || v["fraud_score"].as_i64().unwrap_or(0) >= svc.fraud_score.unwrap_or(85)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn svc() -> KeyedService {
        KeyedService {
            enabled: true,
            key: String::new(),
            contact: String::new(),
            risk: Some(66),
            block: Some(1),
            score: Some(0.95),
            fraud_score: Some(85),
        }
    }

    #[test]
    fn parsers() {
        let ip: IpAddr = "203.0.113.9".parse().unwrap();
        assert!(parse_proxycheck(
            &json!({"status":"ok","203.0.113.9":{"proxy":"yes","risk":10}}),
            ip,
            &svc()
        ));
        assert!(parse_proxycheck(
            &json!({"203.0.113.9":{"proxy":"no","risk":"80"}}),
            ip,
            &svc()
        ));
        assert!(!parse_proxycheck(
            &json!({"203.0.113.9":{"proxy":"no","risk":0}}),
            ip,
            &svc()
        ));
        assert!(parse_vpnapi(
            &json!({"security":{"vpn":true,"proxy":false}})
        ));
        assert!(!parse_vpnapi(
            &json!({"security":{"vpn":false,"proxy":false,"tor":false,"relay":false}})
        ));
        assert!(parse_ip_api(
            &json!({"status":"success","proxy":false,"hosting":true})
        ));
        assert!(!parse_ip_api(&json!({"status":"fail"})));
        assert!(parse_ipqs(
            &json!({"vpn":false,"proxy":false,"fraud_score":90}),
            &svc()
        ));
    }

    #[test]
    fn list_matching() {
        let ip: IpAddr = "192.0.2.77".parse().unwrap();
        assert!(matches("192.0.2.0/24", &ip, "x"));
        assert!(matches("192.0.2.77", &ip, "x"));
        assert!(matches("Alex", &ip, "alex"));
        assert!(!matches("198.51.100.0/24", &ip, "x"));
    }
}
