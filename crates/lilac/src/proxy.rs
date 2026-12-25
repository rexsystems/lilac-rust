//! State shared by every connection.

use crate::auth::KeyPair;
use crate::config::Config;
use crate::plugins::{PluginHost, Side};
use crate::shield::antivpn::AntiVpn;
use crate::shield::{Firewall, Reject, Shield};
use dashmap::DashMap;
use lilac_protocol::minimessage;
use lilac_protocol::packets::{BossBar, Property};
use lilac_protocol::text::Component;
use lilac_protocol::ProtocolVersion;
use parking_lot::RwLock;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::{mpsc, Notify};
use uuid::Uuid;

/// Things other tasks can ask a player's session to do.
#[derive(Debug)]
pub enum SessionCmd {
    Connect(String),
    Message(Component),
    Kick(Component),
    ActionBar(Component),
    Title {
        title: Component,
        subtitle: Component,
        /// Fade in, stay and fade out, in ticks.
        times: (i32, i32, i32),
    },
    /// Show, change or (`None`) hide a plugin's boss bar. Ids are private to the plugin.
    BossBar {
        plugin: String,
        id: String,
        bar: Option<BossBar>,
    },
    /// The plugin is gone; so are its boss bars.
    ClearBossBars(String),
    PluginMessage {
        to: Side,
        channel: String,
        data: Vec<u8>,
    },
    /// The answer to a tab completion that took a while.
    Suggestions(Vec<u8>),
}

/// Everything known about a player once they logged in.
#[derive(Debug, Clone)]
pub struct PlayerInfo {
    pub name: String,
    pub uuid: Uuid,
    pub ip: IpAddr,
    pub version: ProtocolVersion,
    /// Host the player typed, without port or mod markers.
    pub host: String,
    /// 26.4+ connection properties ("?key=value"), passed on to the backend.
    pub host_suffix: String,
    pub properties: Vec<Property>,
    /// The account was checked with Mojang.
    pub premium: bool,
}

pub struct PlayerHandle {
    pub info: PlayerInfo,
    pub server: RwLock<Option<String>>,
    pub tx: mpsc::UnboundedSender<SessionCmd>,
}

impl PlayerHandle {
    pub fn send(&self, cmd: SessionCmd) {
        let _ = self.tx.send(cmd);
    }

    pub fn server(&self) -> Option<String> {
        self.server.read().clone()
    }
}

/// A player on a client before 1.7.2.
pub struct OldPlayer {
    pub name: String,
    pub ip: IpAddr,
    pub version: &'static str,
    pub kick: Arc<Notify>,
}

pub struct Proxy {
    config: RwLock<Arc<Config>>,
    pub config_path: PathBuf,
    pub shield: Arc<Shield>,
    pub antivpn: AntiVpn,
    pub keys: KeyPair,
    pub http: reqwest::Client,
    pub players: DashMap<Uuid, Arc<PlayerHandle>>,
    /// Players on clients before 1.7.2, by lowercase name. Lilac only passes their bytes on.
    pub old_players: DashMap<String, OldPlayer>,
    favicon: RwLock<Option<String>>,
    pub started: Instant,
    plugins: PluginHost,
}

impl Proxy {
    pub fn new(
        config: Config,
        config_path: PathBuf,
        data_dir: PathBuf,
    ) -> anyhow::Result<Arc<Self>> {
        std::fs::create_dir_all(&data_dir)?;
        let http = reqwest::Client::builder()
            .user_agent(concat!("Lilac/", env!("CARGO_PKG_VERSION")))
            .timeout(std::time::Duration::from_secs(10))
            .build()?;
        let firewall = Arc::new(Firewall::load(
            data_dir.join("firewall.yml"),
            config.firewall.clone(),
        ));
        let shield = Shield::new(config.antibot.clone(), firewall);
        let antivpn = AntiVpn::new(config.antivpn.clone(), http.clone(), data_dir.clone());
        let plugin_dir = config_path
            .parent()
            .map(|p| p.join("plugins"))
            .unwrap_or_else(|| PathBuf::from("plugins"));
        let keys = KeyPair::generate()?;
        let proxy = Arc::new_cyclic(|weak| Self {
            config: RwLock::new(Arc::new(config)),
            config_path,
            shield,
            antivpn,
            keys,
            http,
            players: DashMap::new(),
            old_players: DashMap::new(),
            favicon: RwLock::new(None),
            started: Instant::now(),
            plugins: PluginHost::new(plugin_dir, weak.clone()),
        });
        proxy.load_favicon();
        Ok(proxy)
    }

    pub fn plugins(&self) -> &PluginHost {
        &self.plugins
    }

    pub fn config(&self) -> Arc<Config> {
        self.config.read().clone()
    }

    pub fn reload(&self) -> anyhow::Result<()> {
        let cfg = Config::load_or_create(&self.config_path)?;
        if cfg.bind != self.config().bind {
            tracing::warn!("The bind address changed; restart Lilac to use it");
        }
        self.shield.set_config(cfg.antibot.clone());
        self.shield.firewall.set_config(cfg.firewall.clone());
        self.antivpn.set_config(cfg.antivpn.clone());
        *self.config.write() = Arc::new(cfg);
        self.load_favicon();
        Ok(())
    }

    fn load_favicon(&self) {
        use base64::Engine;
        let path = self.config().favicon.clone();
        let icon = if path.is_empty() {
            None
        } else {
            std::fs::read(&path).ok().and_then(|png| {
                if png.starts_with(b"\x89PNG") {
                    Some(format!(
                        "data:image/png;base64,{}",
                        base64::engine::general_purpose::STANDARD.encode(png)
                    ))
                } else {
                    tracing::warn!("{path} is not a PNG file");
                    None
                }
            })
        };
        *self.favicon.write() = icon;
    }

    pub fn favicon(&self) -> Option<String> {
        self.favicon.read().clone()
    }

    /// MiniMessage text from lilac.yml, with `{key}` placeholders filled in.
    pub fn text(&self, key: &str, vars: &[(&str, &str)]) -> Component {
        let mut s = self.config().message(key);
        for (k, v) in vars {
            s = s.replace(&format!("{{{k}}}"), &escape(v));
        }
        minimessage::parse(&s)
    }

    /// Same as [`Proxy::text`] with the chat prefix in front.
    pub fn chat(&self, key: &str, vars: &[(&str, &str)]) -> Component {
        let mut c = minimessage::parse(&self.config().message("prefix"));
        c.extra.push(self.text(key, vars));
        c
    }

    /// Kick text for an antibot rejection.
    pub fn reject_text(&self, why: Reject) -> Component {
        if self.config().hide_kick_cause && !why.always_show() {
            self.text("kick-generic", &[])
        } else {
            self.text(why.message_key(), &[])
        }
    }

    pub fn accounts_on_ip(&self, ip: IpAddr) -> usize {
        self.players.iter().filter(|p| p.info.ip == ip).count()
            + self.old_players.iter().filter(|p| p.ip == ip).count()
    }

    /// Everyone online, on old clients too.
    pub fn online(&self) -> usize {
        self.players.len() + self.old_players.len()
    }

    pub fn find_player(&self, name: &str) -> Option<Arc<PlayerHandle>> {
        self.players
            .iter()
            .find(|p| p.info.name.eq_ignore_ascii_case(name))
            .map(|p| p.clone())
    }

    /// Disconnect a player on an old client. False if there is none with this name.
    pub fn kick_old(&self, name: &str) -> bool {
        match self.old_players.get(&name.to_ascii_lowercase()) {
            Some(p) => {
                p.kick.notify_one();
                true
            }
            None => false,
        }
    }

    /// By UUID (with or without dashes) or by name.
    pub fn find(&self, player: &str) -> Option<Arc<PlayerHandle>> {
        if player.len() >= 32 {
            let id = Uuid::parse_str(player).ok()?;
            return self.players.get(&id).map(|p| p.clone());
        }
        self.find_player(player)
    }

    /// Have a player's session do something. False if they are not online.
    pub fn tell(&self, player: &str, cmd: SessionCmd) -> bool {
        match self.find(player) {
            Some(p) => {
                p.send(cmd);
                true
            }
            None => false,
        }
    }

    pub fn players_on(&self, server: &str) -> Vec<String> {
        let mut v: Vec<String> = self
            .players
            .iter()
            .filter(|p| p.server().as_deref() == Some(server))
            .map(|p| p.info.name.clone())
            .collect();
        v.sort_unstable_by_key(|n| n.to_lowercase());
        v
    }

    pub fn has_permission(&self, info: &PlayerInfo, perm: &str) -> bool {
        self.permitted(&info.name, &info.uuid.to_string(), perm)
    }

    /// Permission check by name and UUID, also for players who are not online yet.
    pub fn permitted(&self, name: &str, uuid: &str, perm: &str) -> bool {
        let cfg = self.config();
        if cfg
            .permissions
            .admins
            .iter()
            .any(|a| a.eq_ignore_ascii_case(name) || a.eq_ignore_ascii_case(uuid))
        {
            return true;
        }
        let granted = cfg
            .permissions
            .players
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name) || k.eq_ignore_ascii_case(uuid))
            .flat_map(|(_, v)| v.iter());
        for g in granted {
            if g == "*" || g == "lilac.*" || g.eq_ignore_ascii_case(perm) {
                return true;
            }
            if let Some(prefix) = g.strip_suffix(".*") {
                if perm.starts_with(prefix) {
                    return true;
                }
            }
        }
        false
    }

    /// Message everyone, or everyone with a permission.
    pub fn broadcast(&self, msg: &Component, permission: Option<&str>) {
        for p in self.players.iter() {
            if permission.is_none_or(|perm| self.has_permission(&p.info, perm)) {
                p.send(SessionCmd::Message(msg.clone()));
            }
        }
    }
}

/// Keep player-supplied text from being read as MiniMessage tags.
pub fn escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('<', "\\<")
}
