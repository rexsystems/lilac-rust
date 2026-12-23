//! What happens on the proxy, as plugins see it, and what they may answer.

use crate::proxy::{PlayerHandle, PlayerInfo};
use bytes::Bytes;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EventKind {
    PreLogin,
    Login,
    Joined,
    Left,
    ChooseServer,
    PreConnect,
    Connected,
    Kicked,
    Chat,
    PreCommand,
    Command,
    Ping,
    PluginMessage,
}

impl EventKind {
    pub const ALL: [EventKind; 13] = [
        Self::PreLogin,
        Self::Login,
        Self::Joined,
        Self::Left,
        Self::ChooseServer,
        Self::PreConnect,
        Self::Connected,
        Self::Kicked,
        Self::Chat,
        Self::PreCommand,
        Self::Command,
        Self::Ping,
        Self::PluginMessage,
    ];

    /// Something the proxy asks permission for. When a fail-closed plugin does
    /// not answer one of these, the answer is no. (After a kick there is nothing
    /// to refuse: the move that follows is asked about on its own.)
    pub fn is_decision(self) -> bool {
        !matches!(
            self,
            Self::Joined | Self::Left | Self::Connected | Self::Ping | Self::Kicked
        )
    }
}

#[derive(Debug, Clone)]
pub struct Player {
    pub uuid: Uuid,
    pub name: String,
    pub ip: String,
    pub protocol: i32,
    /// Address the player typed.
    pub host: String,
    /// The account was checked with Mojang.
    pub premium: bool,
    pub server: Option<String>,
}

impl Player {
    pub fn new(info: &PlayerInfo, server: Option<String>) -> Self {
        Self {
            uuid: info.uuid,
            name: info.name.clone(),
            ip: info.ip.to_string(),
            protocol: info.version,
            host: info.host.clone(),
            premium: info.premium,
            server,
        }
    }

    pub fn version_name(&self) -> &'static str {
        lilac_protocol::version::name(self.protocol).unwrap_or("?")
    }
}

impl From<&PlayerHandle> for Player {
    fn from(p: &PlayerHandle) -> Self {
        Self::new(&p.info, p.server())
    }
}

/// What a server list ping shows; plugins may change it.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PingInfo {
    pub ip: String,
    pub version: i32,
    pub motd: String,
    pub version_name: String,
    pub online: i64,
    pub max: i64,
}

#[derive(Debug, Clone)]
pub struct PreLogin {
    pub name: String,
    pub ip: String,
    pub protocol: i32,
    pub host: String,
    /// UUID the client says it has (1.19.1+). Not verified.
    pub claimed_uuid: Option<Uuid>,
    /// Whether the account gets checked with Mojang.
    pub online_mode: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Server,
    Client,
}

#[derive(Debug, Clone)]
pub enum Event {
    PreLogin(PreLogin),
    Login(Player),
    Joined(Player),
    Left(Player),
    ChooseServer {
        player: Player,
        server: Option<String>,
    },
    PreConnect {
        player: Player,
        from: Option<String>,
        to: String,
        /// A plugin changed `to`.
        moved: bool,
    },
    Connected {
        player: Player,
        from: Option<String>,
        to: String,
    },
    Kicked {
        player: Player,
        server: String,
        reason: String,
        /// Where a plugin wants to send them.
        redirect: Option<String>,
    },
    Chat {
        player: Player,
        text: String,
    },
    PreCommand {
        player: Player,
        text: String,
    },
    Command {
        player: Player,
        text: String,
    },
    Ping(PingInfo),
    PluginMessage {
        player: Player,
        source: Side,
        channel: String,
        data: Bytes,
    },
}

impl Event {
    pub fn kind(&self) -> EventKind {
        match self {
            Event::PreLogin(_) => EventKind::PreLogin,
            Event::Login(_) => EventKind::Login,
            Event::Joined(_) => EventKind::Joined,
            Event::Left(_) => EventKind::Left,
            Event::ChooseServer { .. } => EventKind::ChooseServer,
            Event::PreConnect { .. } => EventKind::PreConnect,
            Event::Connected { .. } => EventKind::Connected,
            Event::Kicked { .. } => EventKind::Kicked,
            Event::Chat { .. } => EventKind::Chat,
            Event::PreCommand { .. } => EventKind::PreCommand,
            Event::Command { .. } => EventKind::Command,
            Event::Ping(_) => EventKind::Ping,
            Event::PluginMessage { .. } => EventKind::PluginMessage,
        }
    }

    /// The channel of a plugin message; only plugins that asked for it get the event.
    pub fn channel(&self) -> Option<&str> {
        match self {
            Event::PluginMessage { channel, .. } => Some(channel),
            _ => None,
        }
    }

    /// Take one plugin's answer into account, so the plugins after it see the
    /// change. `Some(text)` ends the event: a plugin said no.
    pub fn apply(&mut self, outcome: Outcome) -> Option<String> {
        match (self, outcome) {
            (Event::Ping(p), Outcome::Ping(new)) => *p = new,
            (Event::Ping(_), _) => {}
            (_, Outcome::Deny(text)) => return Some(text),
            (Event::PreLogin(e), Outcome::Online) => e.online_mode = true,
            (Event::PreLogin(e), Outcome::Offline) => e.online_mode = false,
            (Event::Login(p), Outcome::Uuid(id)) => p.uuid = id,
            (Event::ChooseServer { server, .. }, Outcome::Server(s)) => *server = Some(s),
            (Event::PreConnect { to, moved, .. }, Outcome::Server(s)) => {
                *moved |= *to != s;
                *to = s;
            }
            (Event::Kicked { redirect, .. }, Outcome::Server(s)) => {
                // The first plugin that has an idea wins.
                redirect.get_or_insert(s);
            }
            _ => {}
        }
        None
    }
}

/// A plugin's answer. Answers that make no sense for an event count as `Pass`.
#[derive(Debug, Clone)]
pub enum Outcome {
    Pass,
    Deny(String),
    Online,
    Offline,
    Uuid(Uuid),
    Server(String),
    Ping(PingInfo),
}

#[derive(Debug, Clone)]
pub enum Sender {
    Console,
    Player(Player),
}

#[derive(Debug, Clone)]
pub struct CommandCall {
    pub sender: Sender,
    /// The command's name, also when an alias was typed.
    pub name: String,
    pub args: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct CommandSpec {
    pub name: String,
    pub aliases: Vec<String>,
    pub permission: Option<String>,
}

impl CommandSpec {
    pub fn matches(&self, label: &str) -> bool {
        self.name.eq_ignore_ascii_case(label)
            || self.aliases.iter().any(|a| a.eq_ignore_ascii_case(label))
    }
}
