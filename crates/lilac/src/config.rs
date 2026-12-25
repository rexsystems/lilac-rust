//! lilac.yml: loading, defaults and validation.
//!
//! The user's file is merged on top of the built-in template, so any key
//! that is missing keeps its default value and old files keep working.

use anyhow::{bail, Context, Result};
use serde::Deserialize;
use serde_yaml::Value;
use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::path::Path;

pub const TEMPLATE: &str = include_str!("lilac.default.yml");

static BIND_OVERRIDE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
const DEFAULT_BIND_LINE: &str = "bind: 0.0.0.0:25577";

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct Config {
    pub bind: String,
    pub online_mode: bool,
    pub prevent_proxy_connections: bool,
    pub session_server: String,
    pub motd: Vec<String>,
    pub max_players: i32,
    pub favicon: String,
    pub show_version_range: bool,
    pub compression_threshold: i32,
    pub compression_level: u32,
    pub forwarding: Forwarding,
    pub servers: BTreeMap<String, ServerEntry>,
    pub priorities: Vec<String>,
    #[serde(default)]
    pub forced_hosts: HashMap<String, String>,
    /// Addresses of servers for clients before 1.7.2, by version.
    #[serde(default)]
    pub old_servers: BTreeMap<String, String>,
    pub permissions: Permissions,
    pub commands: Commands,
    pub plugins: Plugins,
    pub antibot: AntiBot,
    pub antivpn: AntiVpn,
    pub firewall: FirewallCfg,
    pub hide_kick_cause: bool,
    pub messages: HashMap<String, String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ForwardingMode {
    None,
    Legacy,
    Bungeeguard,
    Modern,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Forwarding {
    pub mode: ForwardingMode,
    pub secret: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServerEntry {
    pub address: String,
    #[serde(default)]
    pub restricted: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Permissions {
    #[serde(default)]
    pub admins: Vec<String>,
    #[serde(default)]
    pub players: HashMap<String, Vec<String>>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Commands {
    pub server: bool,
    pub glist: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct Plugins {
    pub event_timeout_ms: u64,
    #[cfg_attr(not(feature = "wasm"), allow(dead_code))]
    pub memory_mb: usize,
    #[serde(default)]
    pub required: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct AntiBot {
    pub enabled: bool,
    pub max_connections_per_ip: u32,
    pub connections_per_ip_per_second: u32,
    pub pings_per_ip_per_second: u32,
    pub max_accounts_per_ip: u32,
    pub ban_seconds: u64,
    pub violations_before_ban: u32,
    pub login_timeout_seconds: u64,
    pub attack_mode: AttackMode,
    pub reconnect: Reconnect,
    pub nickname: Nickname,
    pub password: Password,
    pub fast_chat: FastChat,
    pub packets: Packets,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct AttackMode {
    pub trigger_connections_per_second: u32,
    pub calm_seconds: u64,
    pub require_ping: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReconnectMode {
    Always,
    Attack,
    Off,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct Reconnect {
    pub mode: ReconnectMode,
    pub min_delay_ms: u64,
    pub max_delay_seconds: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct Nickname {
    pub enabled: bool,
    pub blacklist: Vec<String>,
    pub block_similar_in_attack: bool,
    pub pattern: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct Password {
    pub enabled: bool,
    pub commands: Vec<String>,
    pub max_players_per_password: u32,
    pub window_seconds: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct FastChat {
    pub enabled: bool,
    pub min_ms_after_join: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct Packets {
    pub enabled: bool,
    pub max_per_second: u32,
    pub max_bytes_per_second: u64,
    pub max_packet_bytes: usize,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct AntiVpn {
    pub enabled: bool,
    pub flags_to_block: u32,
    pub cache_hours: u64,
    pub geoip: GeoIp,
    pub discord_webhook: String,
    pub services: VpnServices,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct GeoIp {
    pub database: String,
    pub allow_countries: Vec<String>,
    pub deny_countries: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct VpnServices {
    pub proxycheck: KeyedService,
    pub vpnapi: KeyedService,
    pub iphub: KeyedService,
    pub getipintel: KeyedService,
    pub ip_api: KeyedService,
    pub iphunter: KeyedService,
    pub ipqualityscore: KeyedService,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct KeyedService {
    pub enabled: bool,
    #[serde(default)]
    pub key: String,
    #[serde(default)]
    pub contact: String,
    /// proxycheck risk threshold
    #[serde(default)]
    pub risk: Option<u32>,
    /// iphub / iphunter block level
    #[serde(default)]
    pub block: Option<i64>,
    /// getipintel probability
    #[serde(default)]
    pub score: Option<f64>,
    #[serde(default)]
    pub fraud_score: Option<i64>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct FirewallCfg {
    pub enabled: bool,
    pub on_block: String,
    pub on_unblock: String,
}

fn merge(base: &mut Value, over: Value) {
    match (base, over) {
        (Value::Mapping(b), Value::Mapping(o)) => {
            for (k, v) in o {
                match b.get_mut(&k) {
                    // Maps the user defines in full (servers, forced hosts, per-player
                    // permissions) replace the template instead of merging into it.
                    Some(existing) if !is_replace_key(&k) => merge(existing, v),
                    _ => {
                        b.insert(k, v);
                    }
                }
            }
        }
        (b, o) => *b = o,
    }
}

fn is_replace_key(k: &Value) -> bool {
    matches!(
        k.as_str(),
        Some("servers" | "forced-hosts" | "players" | "priorities" | "messages-replace")
    )
}

impl Config {
    pub fn parse(text: &str) -> Result<Config> {
        let mut base: Value = serde_yaml::from_str(TEMPLATE).expect("built-in template is valid");
        let user: Value = serde_yaml::from_str(text).context("lilac.yml is not valid YAML")?;
        if !user.is_null() {
            merge(&mut base, user);
        }
        let cfg: Config = serde_yaml::from_value(base).context("lilac.yml has a wrong value")?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Load the file, or create it from the template on first start.
    pub fn load_or_create(path: &Path) -> Result<Config> {
        if !path.exists() {
            let secret = random_secret();
            let mut text = TEMPLATE.replace("%SECRET%", &secret);
            if let Some(bind) = BIND_OVERRIDE.get() {
                text = text.replacen(DEFAULT_BIND_LINE, &format!("bind: {bind}"), 1);
            }
            std::fs::write(path, text)
                .with_context(|| format!("could not write {}", path.display()))?;
            tracing::info!("Created {} with a new forwarding secret", path.display());
        }
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("could not read {}", path.display()))?;
        let mut cfg = Config::parse(&text)?;
        if let Some(bind) = BIND_OVERRIDE.get() {
            cfg.bind = bind.clone();
        }
        Ok(cfg)
    }

    /// Listen on this address whatever lilac.yml says (`--bind`, used by
    /// hosting panels that hand out the port).
    pub fn set_bind_override(bind: String) -> Result<()> {
        bind.parse::<SocketAddr>()
            .with_context(|| format!("--bind \"{bind}\" is not an address:port"))?;
        let _ = BIND_OVERRIDE.set(bind);
        Ok(())
    }

    fn validate(&self) -> Result<()> {
        self.bind
            .parse::<SocketAddr>()
            .with_context(|| format!("bind \"{}\" is not an address:port", self.bind))?;
        for (name, s) in &self.servers {
            if s.address.trim().is_empty() {
                bail!("server {name} has no address");
            }
        }
        for p in &self.priorities {
            if !self.servers.contains_key(p) {
                bail!("priorities lists \"{p}\", which is not in servers");
            }
        }
        for (host, server) in &self.forced_hosts {
            if !self.servers.contains_key(server) {
                bail!("forced host {host} points to unknown server {server}");
            }
        }
        for (key, address) in &self.old_servers {
            if !crate::old::is_server_key(key) {
                bail!(
                    "old-servers has \"{key}\"; use {}",
                    crate::old::server_keys()
                );
            }
            if address.trim().is_empty() {
                bail!("the old server {key} has no address");
            }
        }
        let needs_secret = matches!(
            self.forwarding.mode,
            ForwardingMode::Modern | ForwardingMode::Bungeeguard
        );
        if needs_secret
            && (self.forwarding.secret.is_empty() || self.forwarding.secret == "%SECRET%")
        {
            bail!(
                "forwarding.secret must be set for {:?} forwarding",
                self.forwarding.mode
            );
        }
        regex::Regex::new(&self.antibot.nickname.pattern)
            .context("antibot.nickname.pattern is not a valid regex")?;
        Ok(())
    }

    pub fn message(&self, key: &str) -> String {
        self.messages
            .get(key)
            .cloned()
            .unwrap_or_else(|| key.to_string())
    }

    pub fn compression(&self) -> Option<usize> {
        (self.compression_threshold >= 0).then_some(self.compression_threshold as usize)
    }
}

pub fn random_secret() -> String {
    use rand::distributions::Alphanumeric;
    use rand::Rng;
    rand::thread_rng()
        .sample_iter(&Alphanumeric)
        .take(32)
        .map(char::from)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn template_parses_with_secret() {
        let cfg = Config::parse(&TEMPLATE.replace("%SECRET%", "abc")).unwrap();
        assert_eq!(cfg.forwarding.mode, ForwardingMode::Modern);
        assert!(cfg.servers.contains_key("lobby"));
        assert_eq!(cfg.antibot.max_accounts_per_ip, 3);
    }

    #[test]
    fn partial_file_keeps_defaults() {
        let cfg = Config::parse(
            "bind: 0.0.0.0:25565\nforwarding: { mode: legacy, secret: '' }\nantibot: { max-accounts-per-ip: 1 }\nservers:\n  hub: { address: 127.0.0.1:30000 }\npriorities: [hub]\n",
        )
        .unwrap();
        assert_eq!(cfg.antibot.max_accounts_per_ip, 1);
        assert_eq!(cfg.antibot.connections_per_ip_per_second, 3);
        assert_eq!(cfg.servers.len(), 1, "servers replace the template list");
        assert_eq!(cfg.forwarding.mode, ForwardingMode::Legacy);
    }

    #[test]
    fn old_servers_by_version() {
        let with = |s: &str| Config::parse(&format!("forwarding: {{ secret: x }}\n{s}"));
        assert!(with("").unwrap().old_servers.is_empty());
        let cfg = with("old-servers: { 1.6.4: 'a:1', default: 'b:2' }").unwrap();
        assert_eq!(cfg.old_servers["1.6.4"], "a:1");
        let err = with("old-servers: { 1.7.10: 'a:1' }").unwrap_err();
        assert!(err.to_string().contains("1.7.10"), "{err}");
    }

    #[test]
    fn rejects_unknown_priority() {
        let err = Config::parse("forwarding: { secret: x }\npriorities: [nope]").unwrap_err();
        assert!(err.to_string().contains("nope"), "{err}");
    }
}
