//! Lilac's protection layer: antibot checks, attack mode, lockdown and stats.

pub mod antivpn;
pub mod firewall;

use crate::config::{AntiBot, ReconnectMode};
use dashmap::DashMap;
use parking_lot::{Mutex, RwLock};
use regex::Regex;
use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub use firewall::Firewall;

/// Why a connection was turned away. The string is the message key in lilac.yml.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reject {
    Throttled,
    TooManyAccounts,
    Reconnect,
    BadNickname,
    Lockdown,
    NeedPing,
    BadPassword,
    FastChat,
    PacketAbuse,
}

impl Reject {
    pub fn message_key(self) -> &'static str {
        match self {
            Reject::Throttled => "throttled",
            Reject::TooManyAccounts => "too-many-accounts",
            Reject::Reconnect => "reconnect",
            Reject::BadNickname => "bad-nickname",
            Reject::Lockdown => "lockdown",
            Reject::NeedPing => "need-ping",
            Reject::BadPassword => "bad-password",
            Reject::FastChat => "fast-chat",
            Reject::PacketAbuse => "packet-abuse",
        }
    }

    /// Checks where failing counts toward a firewall ban.
    fn counts_as_violation(self) -> bool {
        matches!(
            self,
            Reject::Throttled
                | Reject::BadNickname
                | Reject::BadPassword
                | Reject::FastChat
                | Reject::PacketAbuse
        )
    }

    /// Kicks that are part of normal verification and should always show their real text.
    pub fn always_show(self) -> bool {
        matches!(
            self,
            Reject::Reconnect | Reject::NeedPing | Reject::Lockdown | Reject::TooManyAccounts
        )
    }
}

#[derive(Default)]
pub struct Stats {
    pub connections: AtomicU64,
    pub pings: AtomicU64,
    pub logins: AtomicU64,
    pub firewall_drops: AtomicU64,
    pub throttled: AtomicU64,
    pub bad_names: AtomicU64,
    pub reconnect_kicks: AtomicU64,
    pub account_limit: AtomicU64,
    pub password_blocks: AtomicU64,
    pub fast_chat: AtomicU64,
    pub packet_abuse: AtomicU64,
    pub invalid_packets: AtomicU64,
    pub vpn_blocks: AtomicU64,
    pub lockdown_kicks: AtomicU64,
    pub attacks: AtomicU64,
}

/// Counts events in the current second and remembers the previous second.
struct Window {
    second: Instant,
    count: u32,
}

impl Window {
    fn hit(&mut self, now: Instant) -> u32 {
        if now.duration_since(self.second) >= Duration::from_secs(1) {
            self.second = now;
            self.count = 0;
        }
        self.count += 1;
        self.count
    }
}

pub struct Shield {
    cfg: RwLock<AntiBot>,
    name_pattern: RwLock<Regex>,
    pub firewall: Arc<Firewall>,
    pub stats: Stats,
    open: DashMap<IpAddr, u32>,
    joins: DashMap<IpAddr, Window>,
    pings: DashMap<IpAddr, Window>,
    pinged: DashMap<IpAddr, Instant>,
    violations: DashMap<IpAddr, (u32, Instant)>,
    first_attempt: DashMap<IpAddr, Instant>,
    verified: DashMap<IpAddr, Instant>,
    recent_names: Mutex<VecDeque<(String, Instant)>>,
    passwords: DashMap<u64, Vec<(String, Instant)>>,
    this_second: AtomicU32,
    last_cps: AtomicU32,
    attack_until: Mutex<Option<Instant>>,
    lockdown: AtomicBool,
}

/// Decrements the per-IP open connection count when dropped.
pub struct ConnGuard {
    shield: Arc<Shield>,
    ip: IpAddr,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        if let Some(mut n) = self.shield.open.get_mut(&self.ip) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                drop(n);
                self.shield.open.remove_if(&self.ip, |_, n| *n == 0);
            }
        }
    }
}

impl Shield {
    pub fn new(cfg: AntiBot, firewall: Arc<Firewall>) -> Arc<Self> {
        let pattern = Regex::new(&cfg.nickname.pattern).expect("validated in config");
        Arc::new(Self {
            cfg: RwLock::new(cfg),
            name_pattern: RwLock::new(pattern),
            firewall,
            stats: Stats::default(),
            open: DashMap::new(),
            joins: DashMap::new(),
            pings: DashMap::new(),
            pinged: DashMap::new(),
            violations: DashMap::new(),
            first_attempt: DashMap::new(),
            verified: DashMap::new(),
            recent_names: Mutex::new(VecDeque::new()),
            passwords: DashMap::new(),
            this_second: AtomicU32::new(0),
            last_cps: AtomicU32::new(0),
            attack_until: Mutex::new(None),
            lockdown: AtomicBool::new(false),
        })
    }

    pub fn set_config(&self, cfg: AntiBot) {
        if let Ok(p) = Regex::new(&cfg.nickname.pattern) {
            *self.name_pattern.write() = p;
        }
        *self.cfg.write() = cfg;
    }

    fn bypass(&self, ip: &IpAddr) -> bool {
        self.firewall.is_allowed(ip)
    }

    /// First thing on every new TCP connection. `None` means drop it silently.
    pub fn on_accept(self: &Arc<Self>, ip: IpAddr) -> Option<ConnGuard> {
        self.stats.connections.fetch_add(1, Ordering::Relaxed);
        self.this_second.fetch_add(1, Ordering::Relaxed);
        if self.firewall.is_blocked(&ip) {
            self.stats.firewall_drops.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let cfg = self.cfg.read();
        let mut open = self.open.entry(ip).or_insert(0);
        if cfg.enabled && !self.bypass(&ip) && *open >= cfg.max_connections_per_ip {
            drop(open);
            drop(cfg);
            self.stats.throttled.fetch_add(1, Ordering::Relaxed);
            self.violation(ip, "too many open connections");
            return None;
        }
        *open += 1;
        Some(ConnGuard {
            shield: self.clone(),
            ip,
        })
    }

    /// A server list ping. Returns false if the IP pings too often.
    pub fn on_ping(&self, ip: IpAddr) -> bool {
        self.stats.pings.fetch_add(1, Ordering::Relaxed);
        let now = Instant::now();
        self.pinged.insert(ip, now);
        let cfg = self.cfg.read();
        if !cfg.enabled || self.bypass(&ip) {
            return true;
        }
        let n = self
            .pings
            .entry(ip)
            .or_insert(Window {
                second: now,
                count: 0,
            })
            .hit(now);
        if n > cfg.pings_per_ip_per_second {
            drop(cfg);
            self.violation(ip, "ping flood");
            return false;
        }
        true
    }

    /// Checks run once the player's name is known, before any authentication.
    pub fn on_login(&self, ip: IpAddr, name: &str, accounts_on_ip: usize) -> Result<(), Reject> {
        self.stats.logins.fetch_add(1, Ordering::Relaxed);
        let bypass = self.bypass(&ip);
        if self.lockdown.load(Ordering::Relaxed) && !bypass {
            self.stats.lockdown_kicks.fetch_add(1, Ordering::Relaxed);
            return Err(Reject::Lockdown);
        }
        let cfg = self.cfg.read().clone();
        if !cfg.enabled || bypass {
            return Ok(());
        }
        let now = Instant::now();
        let attack = self.in_attack();

        let n = self
            .joins
            .entry(ip)
            .or_insert(Window {
                second: now,
                count: 0,
            })
            .hit(now);
        if n > cfg.connections_per_ip_per_second {
            return self.fail(ip, Reject::Throttled);
        }

        if attack && cfg.attack_mode.require_ping {
            let recent = self
                .pinged
                .get(&ip)
                .is_some_and(|t| now.duration_since(*t) < Duration::from_secs(120));
            if !recent {
                return self.fail(ip, Reject::NeedPing);
            }
        }

        if cfg.nickname.enabled {
            let lower = name.to_ascii_lowercase();
            let bad_pattern = !self.name_pattern.read().is_match(name);
            let blacklisted = cfg
                .nickname
                .blacklist
                .iter()
                .any(|b| !b.is_empty() && lower.contains(&b.to_ascii_lowercase()));
            if bad_pattern
                || blacklisted
                || (attack
                    && cfg.nickname.block_similar_in_attack
                    && self.similar_name_burst(&lower, now))
            {
                return self.fail(ip, Reject::BadNickname);
            }
            self.remember_name(lower, now);
        }

        if accounts_on_ip >= cfg.max_accounts_per_ip as usize {
            self.stats.account_limit.fetch_add(1, Ordering::Relaxed);
            return Err(Reject::TooManyAccounts);
        }

        let reconnect = match cfg.reconnect.mode {
            ReconnectMode::Always => true,
            ReconnectMode::Attack => attack,
            ReconnectMode::Off => false,
        };
        if reconnect && !self.verified.contains_key(&ip) {
            let ok = match self.first_attempt.get(&ip).map(|t| *t) {
                Some(first) => {
                    let since = now.duration_since(first);
                    since >= Duration::from_millis(cfg.reconnect.min_delay_ms)
                        && since <= Duration::from_secs(cfg.reconnect.max_delay_seconds)
                }
                None => false,
            };
            if !ok {
                self.first_attempt.insert(ip, now);
                self.stats.reconnect_kicks.fetch_add(1, Ordering::Relaxed);
                return Err(Reject::Reconnect);
            }
            self.first_attempt.remove(&ip);
            self.verified.insert(ip, now);
        }
        Ok(())
    }

    /// Too many names with the same first letters in the last few seconds.
    fn similar_name_burst(&self, name: &str, now: Instant) -> bool {
        let prefix: String = name.chars().take(4).collect();
        if prefix.len() < 4 {
            return false;
        }
        let names = self.recent_names.lock();
        names
            .iter()
            .filter(|(n, t)| {
                now.duration_since(*t) < Duration::from_secs(10) && n.starts_with(&prefix)
            })
            .count()
            >= 3
    }

    fn remember_name(&self, name: String, now: Instant) {
        let mut names = self.recent_names.lock();
        names.push_back((name, now));
        while names.len() > 256
            || names
                .front()
                .is_some_and(|(_, t)| now.duration_since(*t) > Duration::from_secs(30))
        {
            names.pop_front();
        }
    }

    /// Look at a command a player typed. Catches bots that all register with one password.
    pub fn on_command(&self, ip: IpAddr, player: &str, command: &str) -> Result<(), Reject> {
        let cfg = self.cfg.read().clone();
        if !cfg.enabled || !cfg.password.enabled || self.bypass(&ip) {
            return Ok(());
        }
        let mut parts = command.split_whitespace();
        let Some(label) = parts.next() else {
            return Ok(());
        };
        let label = label
            .rsplit(':')
            .next()
            .unwrap_or(label)
            .to_ascii_lowercase();
        if !cfg
            .password
            .commands
            .iter()
            .any(|c| c.eq_ignore_ascii_case(&label))
        {
            return Ok(());
        }
        let Some(password) = parts.next() else {
            return Ok(());
        };
        // Only a hash is kept, never the password itself.
        let key = {
            use std::hash::{Hash, Hasher};
            let mut h = std::collections::hash_map::DefaultHasher::new();
            password.hash(&mut h);
            h.finish()
        };
        let now = Instant::now();
        let window = Duration::from_secs(cfg.password.window_seconds);
        let mut users = self.passwords.entry(key).or_default();
        users.retain(|(_, t)| now.duration_since(*t) < window);
        if !users.iter().any(|(n, _)| n == player) {
            users.push((player.to_string(), now));
        }
        if users.len() > cfg.password.max_players_per_password as usize {
            drop(users);
            self.stats.password_blocks.fetch_add(1, Ordering::Relaxed);
            return self.fail(ip, Reject::BadPassword);
        }
        Ok(())
    }

    /// A player chatted; `since_join` is the time since they entered the game.
    pub fn on_chat(&self, ip: IpAddr, since_join: Duration) -> Result<(), Reject> {
        let cfg = self.cfg.read();
        if !cfg.enabled || !cfg.fast_chat.enabled || self.bypass(&ip) {
            return Ok(());
        }
        if since_join < Duration::from_millis(cfg.fast_chat.min_ms_after_join) {
            drop(cfg);
            self.stats.fast_chat.fetch_add(1, Ordering::Relaxed);
            return self.fail(ip, Reject::FastChat);
        }
        Ok(())
    }

    pub fn packet_abuse(&self, ip: IpAddr) -> Reject {
        self.stats.packet_abuse.fetch_add(1, Ordering::Relaxed);
        let _ = self.fail(ip, Reject::PacketAbuse);
        Reject::PacketAbuse
    }

    /// A connection sent something that is not valid protocol.
    pub fn invalid_packet(&self, ip: IpAddr) {
        self.stats.invalid_packets.fetch_add(1, Ordering::Relaxed);
        if self.cfg.read().enabled {
            self.violation(ip, "invalid packets");
        }
    }

    fn fail(&self, ip: IpAddr, why: Reject) -> Result<(), Reject> {
        match why {
            Reject::Throttled => {
                self.stats.throttled.fetch_add(1, Ordering::Relaxed);
            }
            Reject::BadNickname => {
                self.stats.bad_names.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
        if why.counts_as_violation() {
            self.violation(ip, why.message_key());
        }
        Err(why)
    }

    /// Count a violation and block the IP once it has too many.
    pub fn violation(&self, ip: IpAddr, reason: &str) {
        if self.bypass(&ip) {
            return;
        }
        let cfg = self.cfg.read();
        let now = Instant::now();
        let mut v = self.violations.entry(ip).or_insert((0, now));
        if now.duration_since(v.1) > Duration::from_secs(60) {
            *v = (0, now);
        }
        v.0 += 1;
        if v.0 >= cfg.violations_before_ban {
            let secs = cfg.ban_seconds;
            drop(v);
            drop(cfg);
            self.violations.remove(&ip);
            self.firewall.block(ip, Some(secs), reason);
        }
    }

    pub fn in_attack(&self) -> bool {
        matches!(*self.attack_until.lock(), Some(t) if t > Instant::now())
    }

    pub fn connections_per_second(&self) -> u32 {
        self.last_cps.load(Ordering::Relaxed)
    }

    pub fn set_lockdown(&self, on: bool) {
        self.lockdown.store(on, Ordering::Relaxed);
    }

    pub fn lockdown(&self) -> bool {
        self.lockdown.load(Ordering::Relaxed)
    }

    /// Called once a second: works out attack mode and clears old entries.
    pub fn tick(&self) {
        let cps = self.this_second.swap(0, Ordering::Relaxed);
        self.last_cps.store(cps, Ordering::Relaxed);
        let cfg = self.cfg.read().clone();
        let now = Instant::now();
        if cfg.enabled && cps >= cfg.attack_mode.trigger_connections_per_second {
            let mut until = self.attack_until.lock();
            let was = matches!(*until, Some(t) if t > now);
            *until = Some(now + Duration::from_secs(cfg.attack_mode.calm_seconds));
            if !was {
                self.stats.attacks.fetch_add(1, Ordering::Relaxed);
                tracing::warn!("Attack mode ON: {cps} connections in the last second");
            }
        } else {
            let mut until = self.attack_until.lock();
            if matches!(*until, Some(t) if t <= now) {
                *until = None;
                tracing::info!("Attack mode OFF");
            }
        }
        let old = |t: &Instant, secs: u64| now.duration_since(*t) > Duration::from_secs(secs);
        self.joins.retain(|_, w| !old(&w.second, 5));
        self.pings.retain(|_, w| !old(&w.second, 5));
        self.pinged.retain(|_, t| !old(t, 300));
        self.violations.retain(|_, v| !old(&v.1, 120));
        self.first_attempt
            .retain(|_, t| !old(t, cfg.reconnect.max_delay_seconds + 5));
        self.verified.retain(|_, t| !old(t, 6 * 3600));
        self.passwords.retain(|_, users| {
            users
                .iter()
                .any(|(_, t)| !old(t, cfg.password.window_seconds))
        });
        self.firewall.sweep();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, FirewallCfg, TEMPLATE};

    fn shield(f: impl FnOnce(&mut AntiBot)) -> Arc<Shield> {
        let mut cfg = Config::parse(&TEMPLATE.replace("%SECRET%", "x"))
            .unwrap()
            .antibot;
        f(&mut cfg);
        let dir = std::env::temp_dir().join(format!("lilac-shield-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let fw = Arc::new(Firewall::load(
            dir.join("fw.yml"),
            FirewallCfg {
                enabled: true,
                on_block: String::new(),
                on_unblock: String::new(),
            },
        ));
        Shield::new(cfg, fw)
    }

    fn ip(n: u8) -> IpAddr {
        IpAddr::from([10, 0, 0, n])
    }

    #[test]
    fn open_connection_limit() {
        let s = shield(|c| c.max_connections_per_ip = 2);
        let a = s.on_accept(ip(1)).unwrap();
        let _b = s.on_accept(ip(1)).unwrap();
        assert!(s.on_accept(ip(1)).is_none());
        drop(a);
        assert!(s.on_accept(ip(1)).is_some());
    }

    #[test]
    fn join_rate_and_ban() {
        let s = shield(|c| {
            c.connections_per_ip_per_second = 2;
            c.violations_before_ban = 2;
        });
        assert!(s.on_login(ip(2), "Alex", 0).is_ok());
        assert!(s.on_login(ip(2), "Alex", 0).is_ok());
        assert_eq!(s.on_login(ip(2), "Alex", 0), Err(Reject::Throttled));
        assert_eq!(s.on_login(ip(2), "Alex", 0), Err(Reject::Throttled));
        assert!(s.firewall.is_blocked(&ip(2)), "two violations ban the IP");
        assert!(s.on_accept(ip(2)).is_none());
    }

    #[test]
    fn nicknames() {
        let s = shield(|_| {});
        assert_eq!(s.on_login(ip(3), "a", 0), Err(Reject::BadNickname));
        assert_eq!(
            s.on_login(ip(4), "McStorm_123", 0),
            Err(Reject::BadNickname)
        );
        assert_eq!(s.on_login(ip(5), "bad name!", 0), Err(Reject::BadNickname));
        assert!(s.on_login(ip(6), "Steve", 0).is_ok());
    }

    #[test]
    fn accounts_per_ip() {
        let s = shield(|c| c.max_accounts_per_ip = 2);
        assert!(s.on_login(ip(7), "One", 1).is_ok());
        assert_eq!(s.on_login(ip(7), "Two", 2), Err(Reject::TooManyAccounts));
    }

    #[test]
    fn reconnect_check() {
        let s = shield(|c| {
            c.reconnect.mode = ReconnectMode::Always;
            c.reconnect.min_delay_ms = 0;
        });
        assert_eq!(s.on_login(ip(8), "Steve", 0), Err(Reject::Reconnect));
        assert!(
            s.on_login(ip(8), "Steve", 0).is_ok(),
            "second attempt passes"
        );
        assert!(s.on_login(ip(8), "Steve", 0).is_ok(), "IP stays verified");
    }

    #[test]
    fn shared_password() {
        let s = shield(|c| c.password.max_players_per_password = 2);
        assert!(s.on_command(ip(9), "a", "register hunter2 hunter2").is_ok());
        assert!(s.on_command(ip(9), "b", "register hunter2 hunter2").is_ok());
        assert_eq!(
            s.on_command(ip(9), "c", "authme:register hunter2 hunter2"),
            Err(Reject::BadPassword)
        );
        assert!(s.on_command(ip(9), "d", "register other other").is_ok());
        assert!(s.on_command(ip(9), "e", "say hunter2").is_ok());
    }

    #[test]
    fn lockdown_and_attack_mode() {
        let s = shield(|c| c.attack_mode.trigger_connections_per_second = 5);
        s.set_lockdown(true);
        assert_eq!(s.on_login(ip(10), "Steve", 0), Err(Reject::Lockdown));
        s.set_lockdown(false);
        for i in 0..6 {
            let _ = s.on_accept(IpAddr::from([10, 1, 0, i]));
        }
        s.tick();
        assert!(s.in_attack());
    }
}
