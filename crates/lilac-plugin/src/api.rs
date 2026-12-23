//! The [`Plugin`] trait and the types its handlers take and return.

use crate::bindings::exports::lilac::plugin::handler as raw;
pub use crate::bindings::exports::lilac::plugin::handler::{ChatEvent, LoginEvent};
pub use crate::bindings::exports::lilac::plugin::handler::{
    ChooseServerEvent, CommandCall, ConnectedEvent, EventKind, KickedEvent, PingInfo,
    PluginMessageEvent, PreConnectEvent, PreLoginEvent, Sender,
};
pub use crate::bindings::lilac::plugin::types::{
    BarColor, BarStyle, BossBar, Player, Server, Side, Title,
};

/// Why something failed. Any error converts into it with `?`.
pub struct Error(pub String);

pub type Result<T, E = Error> = std::result::Result<T, E>;

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::fmt::Debug for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl<E: std::error::Error> From<E> for Error {
    fn from(e: E) -> Self {
        Error(e.to_string())
    }
}

impl Error {
    pub fn new(message: impl Into<String>) -> Self {
        Error(message.into())
    }
}

/// What a plugin listens to, filled in by [`Plugin::init`].
pub struct Registration(pub(crate) raw::Registration);

impl Registration {
    /// Get this event, at priority 0.
    pub fn on(&mut self, event: EventKind) -> &mut Self {
        self.on_priority(event, 0)
    }

    /// Get this event. Higher priorities run first.
    pub fn on_priority(&mut self, event: EventKind, priority: i32) -> &mut Self {
        self.0.events.push(raw::Subscription { event, priority });
        self
    }

    pub fn command(&mut self, name: &str) -> &mut Self {
        self.command_with(name, &[], None)
    }

    pub fn command_with(
        &mut self,
        name: &str,
        aliases: &[&str],
        permission: Option<&str>,
    ) -> &mut Self {
        self.0.commands.push(raw::CommandSpec {
            name: name.into(),
            aliases: aliases.iter().map(|a| a.to_string()).collect(),
            permission: permission.map(Into::into),
        });
        self
    }

    /// Handle plugin messages on this channel (also needs [`EventKind::PluginMessage`]).
    pub fn channel(&mut self, channel: &str) -> &mut Self {
        self.0.channels.push(channel.into());
        self
    }

    /// Deny logins, chat, commands and server moves this plugin listens to when
    /// it crashes or does not answer in time, instead of letting them through.
    pub fn fail_closed(&mut self) -> &mut Self {
        self.0.fail_closed = true;
        self
    }
}

/// Answer to [`Plugin::pre_login`].
#[derive(Debug, Clone, PartialEq, Default)]
pub enum PreLogin {
    /// Follow `online-mode` in lilac.yml.
    #[default]
    Default,
    /// Check the account with Mojang.
    Online,
    /// Let them in without a check, with an offline UUID.
    Offline,
    /// Turn them away with this message.
    Deny(String),
}

/// Answer to [`Plugin::login`].
#[derive(Debug, Clone, PartialEq, Default)]
pub enum Login {
    #[default]
    Allow,
    /// Let them in with this UUID instead.
    WithUuid(String),
    Deny(String),
}

/// Answer to [`Plugin::choose_server`] and [`Plugin::pre_connect`].
#[derive(Debug, Clone, PartialEq, Default)]
pub enum Connect {
    #[default]
    Allow,
    /// Go to this server instead.
    Server(String),
    /// Don't go. Kicks on the first server, otherwise the player stays where
    /// they are and sees the text (nothing if it is empty).
    Deny(String),
}

/// Answer to [`Plugin::kicked`].
#[derive(Debug, Clone, PartialEq, Default)]
pub enum Kicked {
    /// Try the servers in `priorities`.
    #[default]
    Default,
    Server(String),
    /// Disconnect from the proxy with this message.
    Disconnect(String),
}

/// Answer to the chat, command and plugin message handlers.
#[derive(Debug, Clone, PartialEq, Default)]
pub enum Verdict {
    #[default]
    Allow,
    /// Drop it, telling the player nothing.
    Block,
    /// Drop it and send the player this message.
    Deny(String),
}

/// A Lilac plugin. Implement the handlers you need, list the events in
/// [`Plugin::init`] and pass the type to [`export!`](crate::export).
#[allow(async_fn_in_trait, unused_variables)]
pub trait Plugin: Sized + 'static {
    /// Load configuration, open databases, and say which events and commands
    /// the plugin wants. The plugin's folder is the current directory (`/`).
    async fn init(reg: &mut Registration) -> Result<Self>;

    /// Background work, started after `init`. See also [`task`](crate::task).
    async fn run(&self) {}

    async fn pre_login(&self, event: PreLoginEvent) -> PreLogin {
        PreLogin::Default
    }
    async fn login(&self, player: Player) -> Login {
        Login::Allow
    }
    async fn joined(&self, player: Player) {}
    async fn left(&self, player: Player) {}
    async fn choose_server(&self, event: ChooseServerEvent) -> Connect {
        Connect::Allow
    }
    async fn pre_connect(&self, event: PreConnectEvent) -> Connect {
        Connect::Allow
    }
    async fn connected(&self, event: ConnectedEvent) {}
    async fn kicked(&self, event: KickedEvent) -> Kicked {
        Kicked::Default
    }
    async fn chat(&self, player: Player, message: String) -> Verdict {
        Verdict::Allow
    }
    /// Every command a player types (without the slash), before anything handles it.
    async fn pre_command(&self, player: Player, command: String) -> Verdict {
        Verdict::Allow
    }
    /// Commands that go on to the player's server.
    async fn server_command(&self, player: Player, command: String) -> Verdict {
        Verdict::Allow
    }
    /// Change the server list entry.
    async fn ping(&self, ping: PingInfo) -> PingInfo {
        ping
    }
    /// `Verdict::Block` keeps the message from being passed on.
    async fn plugin_message(&self, event: PluginMessageEvent) -> Verdict {
        Verdict::Allow
    }

    /// One of this plugin's commands.
    async fn command(&self, call: CommandCall) {}
    /// Suggestions for the last word in `call.args`.
    async fn suggest(&self, call: CommandCall) -> Vec<String> {
        Vec::new()
    }

    /// The proxy is stopping or reloading plugins.
    async fn shutdown(&self) {}
}

impl Player {
    pub fn message(&self, text: &str) -> bool {
        crate::proxy::message(&self.uuid, text)
    }
    pub fn action_bar(&self, text: &str) -> bool {
        crate::proxy::action_bar(&self.uuid, text)
    }
    pub fn show_title(&self, title: &Title) -> bool {
        crate::proxy::show_title(&self.uuid, title)
    }
    pub fn show_boss_bar(&self, id: &str, bar: &BossBar) -> bool {
        crate::proxy::show_boss_bar(&self.uuid, id, bar)
    }
    pub fn hide_boss_bar(&self, id: &str) -> bool {
        crate::proxy::hide_boss_bar(&self.uuid, id)
    }
    pub fn kick(&self, reason: &str) -> bool {
        crate::proxy::kick(&self.uuid, reason)
    }
    /// Start moving the player; [`Plugin::connected`] tells when they arrive.
    pub fn connect(&self, server: &str) -> bool {
        crate::proxy::connect(&self.uuid, server)
    }
    pub fn has_permission(&self, permission: &str) -> bool {
        crate::proxy::has_permission(&self.name, &self.uuid, permission)
    }
    /// Send a plugin message to the server the player is on.
    pub fn send_to_server(&self, channel: &str, data: &[u8]) -> bool {
        crate::proxy::send_plugin_message(&self.uuid, Side::Server, channel, data)
    }
}

impl Sender {
    /// Answer whoever ran the command.
    pub fn reply(&self, text: &str) {
        match self {
            Sender::Player(p) => {
                p.message(text);
            }
            Sender::Console => {
                crate::proxy::message("CONSOLE", text);
            }
        }
    }

    pub fn player(&self) -> Option<&Player> {
        match self {
            Sender::Player(p) => Some(p),
            Sender::Console => None,
        }
    }

    /// The console has every permission.
    pub fn has_permission(&self, permission: &str) -> bool {
        self.player().is_none_or(|p| p.has_permission(permission))
    }
}
