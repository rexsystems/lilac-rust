//! Plugins: small ones in Lua (`.lua`), big or fast ones in WebAssembly
//! (`.wasm`). Both get the same events and the same services. See PLUGINS.md.
//!
//! The rest of the proxy only talks to [`PluginHost`]. Events that ask a
//! question (`pre_login`, `chat`, ...) go through the plugins one by one, by
//! priority and then by name, and the caller waits for the answer. Events that
//! only tell something (`joined`, `connected`, ...) and plugin commands are put
//! in a queue: they start in order, but nobody waits for them.

mod event;
mod lua;
pub mod services;
#[cfg(test)]
mod tests;
#[cfg(feature = "wasm")]
mod wasm;

pub use event::{
    CommandCall, CommandSpec, Event, EventKind, Outcome, PingInfo, Player, PreLogin, Sender, Side,
};

use crate::proxy::{PlayerHandle, PlayerInfo, Proxy, SessionCmd};
use futures_util::future::BoxFuture;
use futures_util::FutureExt;
use parking_lot::RwLock;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::timeout;

/// Plugins that ship with Lilac and are written to the plugins folder on first start.
pub const BUNDLED: &[(&str, &str)] = &[
    (
        "maintenance.lua",
        include_str!("../../../../plugins/maintenance.lua"),
    ),
    ("hub.lua", include_str!("../../../../plugins/hub.lua")),
    (
        "staffchat.lua",
        include_str!("../../../../plugins/staffchat.lua"),
    ),
    (
        "messages.lua",
        include_str!("../../../../plugins/messages.lua"),
    ),
    (
        "announcer.lua",
        include_str!("../../../../plugins/announcer.lua"),
    ),
    (
        "chatguard.lua",
        include_str!("../../../../plugins/chatguard.lua"),
    ),
    (
        "discordlog.lua",
        include_str!("../../../../plugins/discordlog.lua"),
    ),
];

/// How long a plugin may take to load, connect to its database and so on.
const LOAD_TIMEOUT: Duration = Duration::from_secs(30);
const STOP_TIMEOUT: Duration = Duration::from_secs(5);
/// Server list pings are not worth waiting long for.
const PING_TIMEOUT: Duration = Duration::from_secs(2);
/// Plugins that keep sending a player elsewhere stop being asked after this many turns.
const MAX_REDIRECTS: usize = 5;

/// An answer that may take a while. `Err` is why the plugin could not answer.
type Reply<T> = BoxFuture<'static, Result<T, String>>;

/// One loaded plugin, whatever it is written in.
trait Plugin: Send + Sync {
    fn name(&self) -> &str;
    /// Priority and id of every handler for this event.
    fn handlers(&self, kind: EventKind, channel: Option<&str>) -> Vec<(i32, usize)>;
    fn commands(&self) -> Vec<CommandSpec>;
    fn channels(&self) -> Vec<String>;
    /// Decisions are refused while this plugin can't answer them.
    fn fail_closed(&self) -> bool;
    fn running(&self) -> bool {
        true
    }
    fn event(&self, handler: usize, event: Event) -> Reply<Outcome>;
    fn command(&self, call: CommandCall) -> Reply<()>;
    fn suggest(&self, call: CommandCall) -> Reply<Vec<String>>;
    fn stop(&self) -> BoxFuture<'static, ()>;
}

/// Stands in for a fail-closed plugin that did not come back after a reload.
struct Down {
    name: String,
    handlers: Vec<(EventKind, i32)>,
    channels: Vec<String>,
}

impl Down {
    fn new(old: &dyn Plugin) -> Self {
        let handlers = EventKind::ALL
            .into_iter()
            .filter(|k| *k != EventKind::PluginMessage)
            .flat_map(|k| old.handlers(k, None).into_iter().map(move |(p, _)| (k, p)))
            .collect();
        Self {
            name: old.name().to_string(),
            handlers,
            channels: old.channels(),
        }
    }
}

impl Plugin for Down {
    fn name(&self) -> &str {
        &self.name
    }
    fn handlers(&self, kind: EventKind, channel: Option<&str>) -> Vec<(i32, usize)> {
        if let Some(c) = channel {
            return self
                .channels
                .iter()
                .any(|x| x == c)
                .then_some((0, 0))
                .into_iter()
                .collect();
        }
        self.handlers
            .iter()
            .filter(|(k, _)| *k == kind && kind.is_decision())
            .map(|(_, p)| (*p, 0))
            .collect()
    }
    fn commands(&self) -> Vec<CommandSpec> {
        Vec::new()
    }
    fn channels(&self) -> Vec<String> {
        self.channels.clone()
    }
    fn fail_closed(&self) -> bool {
        true
    }
    fn running(&self) -> bool {
        false
    }
    fn event(&self, _: usize, _: Event) -> Reply<Outcome> {
        async { Err("the plugin failed to load".into()) }.boxed()
    }
    fn command(&self, _: CommandCall) -> Reply<()> {
        async { Err("the plugin failed to load".into()) }.boxed()
    }
    fn suggest(&self, _: CommandCall) -> Reply<Vec<String>> {
        async { Ok(Vec::new()) }.boxed()
    }
    fn stop(&self) -> BoxFuture<'static, ()> {
        async {}.boxed()
    }
}

/// Work that starts in order and that nobody waits for.
enum Job {
    Notify(Event),
    Command(Arc<dyn Plugin>, CommandCall),
    /// Answered once everything before it has started.
    Flush(oneshot::Sender<()>),
}

/// What to do after a server kicked a player.
#[derive(Debug, PartialEq)]
pub enum AfterKick {
    Default,
    Server(String),
    Disconnect(String),
}

pub struct PluginHost(Arc<Inner>);

struct Inner {
    /// In name order.
    plugins: RwLock<Vec<Arc<dyn Plugin>>>,
    dir: PathBuf,
    proxy: Weak<Proxy>,
    jobs: mpsc::UnboundedSender<Job>,
    /// False while plugins are being (re)loaded; events wait for them.
    ready: watch::Sender<bool>,
    reloading: tokio::sync::Mutex<()>,
    #[cfg(feature = "wasm")]
    wasm: std::sync::OnceLock<wasm::Runtime>,
}

impl PluginHost {
    pub fn new(dir: PathBuf, proxy: Weak<Proxy>) -> Self {
        let (jobs, rx) = mpsc::unbounded_channel();
        let inner = Arc::new(Inner {
            plugins: RwLock::new(Vec::new()),
            dir,
            proxy,
            jobs,
            ready: watch::Sender::new(true),
            reloading: tokio::sync::Mutex::new(()),
            #[cfg(feature = "wasm")]
            wasm: std::sync::OnceLock::new(),
        });
        tokio::spawn(start_jobs(Arc::downgrade(&inner), rx));
        Self(inner)
    }

    // ------------------------------------------------------------ loading

    /// Load every plugin in the folder. On the first start the bundled plugins are written out.
    pub async fn load_all(&self) {
        let _one = self.0.reloading.lock().await;
        self.0.write_bundled();
        self.0.load_all().await;
    }

    /// Stop every plugin and load the folder again.
    pub async fn reload(&self) {
        let _one = self.0.reloading.lock().await;
        self.0.load_all().await;
    }

    /// Let every plugin finish. The proxy is stopping.
    pub async fn stop(&self) {
        let _one = self.0.reloading.lock().await;
        // Players just left; plugins should hear about it first.
        let (done, flushed) = oneshot::channel();
        self.0.queue(Job::Flush(done));
        let _ = timeout(STOP_TIMEOUT, flushed).await;
        let all = std::mem::take(&mut *self.0.plugins.write());
        stop_all(all).await;
    }

    pub fn names(&self) -> Vec<String> {
        self.0
            .all()
            .iter()
            .map(|p| {
                if p.running() {
                    p.name().to_string()
                } else {
                    format!("{} (not running)", p.name())
                }
            })
            .collect()
    }

    /// Channels plugins want messages from. Servers are told about them, so
    /// they send on them.
    pub fn channels(&self) -> Vec<String> {
        let mut v: Vec<String> = self.0.all().iter().flat_map(|p| p.channels()).collect();
        v.sort_unstable();
        v.dedup();
        v
    }

    // ------------------------------------------------------------ questions

    /// Whether to check the account with Mojang, or why to turn the player away.
    pub async fn pre_login(&self, event: PreLogin) -> Result<bool, String> {
        if let Some(missing) = self.0.missing_required() {
            tracing::error!("Nobody can log in: the required plugin {missing} is not running");
            return Err(self.0.error_text());
        }
        let mut e = Event::PreLogin(event);
        match self.0.ask(&mut e).await {
            Some(text) => Err(text),
            None => match e {
                Event::PreLogin(e) => Ok(e.online_mode),
                _ => unreachable!(),
            },
        }
    }

    /// The account is known; a plugin may turn it away or change `info.uuid`.
    pub async fn login(&self, info: &mut PlayerInfo) -> Result<(), String> {
        let mut e = Event::Login(Player::new(info, None));
        if let Some(text) = self.0.ask(&mut e).await {
            return Err(text);
        }
        if let Event::Login(p) = e {
            info.uuid = p.uuid;
        }
        Ok(())
    }

    /// The first server after login.
    pub async fn choose_server(
        &self,
        info: &PlayerInfo,
        server: Option<String>,
    ) -> Result<Option<String>, String> {
        let mut e = Event::ChooseServer {
            player: Player::new(info, None),
            server: server.clone(),
        };
        if let Some(text) = self.0.ask(&mut e).await {
            return Err(text);
        }
        match e {
            Event::ChooseServer {
                server: Some(s), ..
            } if self.0.server_exists(&s) => Ok(Some(s)),
            _ => Ok(server),
        }
    }

    /// Before every move, whoever asked for it. The server to go to, or why
    /// the player may not go (empty: say nothing).
    pub async fn pre_connect(
        &self,
        info: &PlayerInfo,
        from: Option<String>,
        to: &str,
    ) -> Result<String, String> {
        let mut to = to.to_string();
        // A plugin that sends the player elsewhere could get them past one that
        // already said yes to the old target, so everybody is asked again.
        for _ in 0..MAX_REDIRECTS {
            let mut e = Event::PreConnect {
                player: Player::new(info, from.clone()),
                from: from.clone(),
                to: to.clone(),
                moved: false,
            };
            if let Some(text) = self.0.ask(&mut e).await {
                return Err(text);
            }
            let Event::PreConnect { to: new, moved, .. } = e else {
                unreachable!()
            };
            if !moved {
                return Ok(to);
            }
            if !self.0.server_exists(&new) {
                return Err(String::new());
            }
            to = new;
        }
        tracing::warn!("Plugins keep sending {} to other servers", info.name);
        Err(String::new())
    }

    pub async fn kicked(&self, player: &PlayerHandle, server: &str, reason: &str) -> AfterKick {
        let mut e = Event::Kicked {
            player: player.into(),
            server: server.to_string(),
            reason: reason.to_string(),
            redirect: None,
        };
        if let Some(text) = self.0.ask(&mut e).await {
            return AfterKick::Disconnect(text);
        }
        match e {
            Event::Kicked {
                redirect: Some(s), ..
            } if self.0.server_exists(&s) => AfterKick::Server(s),
            _ => AfterKick::Default,
        }
    }

    /// `Err` drops the message; the text is for the player, unless it is empty.
    pub async fn chat(&self, player: &PlayerHandle, text: &str) -> Result<(), String> {
        self.0
            .allowed(Event::Chat {
                player: player.into(),
                text: text.to_string(),
            })
            .await
    }

    /// Every command, before anything else handles it.
    pub async fn pre_command(&self, player: &PlayerHandle, text: &str) -> Result<(), String> {
        self.0
            .allowed(Event::PreCommand {
                player: player.into(),
                text: text.to_string(),
            })
            .await
    }

    /// A command that goes on to the player's server.
    pub async fn command(&self, player: &PlayerHandle, text: &str) -> Result<(), String> {
        self.0
            .allowed(Event::Command {
                player: player.into(),
                text: text.to_string(),
            })
            .await
    }

    pub async fn ping(&self, info: PingInfo) -> PingInfo {
        let mut e = Event::Ping(info);
        self.0.ask(&mut e).await;
        match e {
            Event::Ping(p) => p,
            _ => unreachable!(),
        }
    }

    /// Whether a plugin handles messages on this channel.
    pub fn wants_channel(&self, channel: &str) -> bool {
        self.0
            .plugins
            .read()
            .iter()
            .any(|p| p.channels().iter().any(|c| c == channel))
    }

    /// False: do not pass the message on.
    pub async fn plugin_message(
        &self,
        player: &PlayerHandle,
        source: Side,
        channel: &str,
        data: &[u8],
    ) -> bool {
        self.0
            .allowed(Event::PluginMessage {
                player: player.into(),
                source,
                channel: channel.to_string(),
                data: bytes::Bytes::copy_from_slice(data),
            })
            .await
            .is_ok()
    }

    // ------------------------------------------------------------ news

    pub fn joined(&self, player: &PlayerHandle) {
        self.0.queue(Job::Notify(Event::Joined(player.into())));
    }

    pub fn left(&self, player: &PlayerHandle) {
        self.0.queue(Job::Notify(Event::Left(player.into())));
    }

    /// The player is in `to` now. `from` is `None` on the first server.
    pub fn connected(&self, player: &PlayerHandle, from: Option<String>, to: &str) {
        self.0.queue(Job::Notify(Event::Connected {
            player: Player::new(&player.info, Some(to.to_string())),
            from,
            to: to.to_string(),
        }));
    }

    // ------------------------------------------------------------ commands

    fn find_command(&self, label: &str) -> Option<(Arc<dyn Plugin>, CommandSpec)> {
        self.0.all().into_iter().find_map(|p| {
            let c = p.commands().into_iter().find(|c| c.matches(label))?;
            Some((p, c))
        })
    }

    /// Names (with aliases) of plugin commands someone with these permissions may use.
    pub fn command_names(&self, allowed: impl Fn(&str) -> bool) -> Vec<String> {
        let mut out = Vec::new();
        for p in self.0.all() {
            for c in p.commands() {
                if c.permission.as_deref().is_none_or(&allowed) {
                    out.push(c.name);
                    out.extend(c.aliases);
                }
            }
        }
        out
    }

    /// Start a plugin command. `None` if no plugin has it, `Some(false)` if the
    /// player may not use it. `player = None` is the console.
    pub fn run_command(
        &self,
        proxy: &Proxy,
        label: &str,
        player: Option<&PlayerHandle>,
        args: &[String],
    ) -> Option<bool> {
        let (plugin, spec) = self.find_command(label)?;
        if let (Some(perm), Some(pl)) = (&spec.permission, player) {
            if !proxy.has_permission(&pl.info, perm) {
                return Some(false);
            }
        }
        let call = CommandCall {
            sender: player.map_or(Sender::Console, |p| Sender::Player(p.into())),
            name: spec.name,
            args: args.to_vec(),
        };
        self.0.queue(Job::Command(plugin, call));
        Some(true)
    }

    /// Tab completion for a plugin command. `None` if no plugin has the command.
    pub fn complete(
        &self,
        label: &str,
        player: &PlayerHandle,
        args: &[String],
    ) -> Option<BoxFuture<'static, Vec<String>>> {
        let (plugin, spec) = self.find_command(label)?;
        if let (Some(perm), Some(proxy)) = (&spec.permission, self.0.proxy.upgrade()) {
            if !proxy.has_permission(&player.info, perm) {
                return Some(async { Vec::new() }.boxed());
            }
        }
        let reply = plugin.suggest(CommandCall {
            sender: Sender::Player(player.into()),
            name: spec.name,
            args: args.to_vec(),
        });
        let label = label.to_string();
        Some(
            async move {
                match timeout(PING_TIMEOUT, reply).await {
                    Ok(Ok(v)) => v,
                    Ok(Err(e)) => {
                        tracing::warn!("[{}] error suggesting /{label}: {e}", plugin.name());
                        Vec::new()
                    }
                    Err(_) => Vec::new(),
                }
            }
            .boxed(),
        )
    }
}

impl Inner {
    fn all(&self) -> Vec<Arc<dyn Plugin>> {
        self.plugins.read().clone()
    }

    fn queue(&self, job: Job) {
        let _ = self.jobs.send(job);
    }

    fn event_timeout(&self, kind: EventKind) -> Duration {
        if kind == EventKind::Ping {
            return PING_TIMEOUT;
        }
        let ms = self
            .proxy
            .upgrade()
            .map_or(10_000, |p| p.config().plugins.event_timeout_ms);
        Duration::from_millis(ms.max(100))
    }

    /// What a player reads when a fail-closed plugin can't answer.
    fn error_text(&self) -> String {
        self.proxy
            .upgrade()
            .map_or_else(String::new, |p| p.config().message("plugin-error"))
    }

    fn server_exists(&self, server: &str) -> bool {
        let known = self
            .proxy
            .upgrade()
            .is_some_and(|p| p.config().servers.contains_key(server));
        if !known {
            tracing::warn!("A plugin sent a player to \"{server}\", which is not in servers");
        }
        known
    }

    fn missing_required(&self) -> Option<String> {
        let cfg = self.proxy.upgrade()?.config();
        let plugins = self.plugins.read();
        cfg.plugins
            .required
            .iter()
            .find(|r| {
                !plugins
                    .iter()
                    .any(|p| p.name().eq_ignore_ascii_case(r) && p.running())
            })
            .cloned()
    }

    async fn wait_ready(&self) {
        let mut rx = self.ready.subscribe();
        let _ = rx.wait_for(|ready| *ready).await;
    }

    /// Handlers for this event: highest priority first, then by plugin name.
    fn handlers(&self, event: &Event) -> Vec<(Arc<dyn Plugin>, usize)> {
        let kind = event.kind();
        let mut v = Vec::new();
        for p in self.plugins.read().iter() {
            for (priority, id) in p.handlers(kind, event.channel()) {
                v.push((priority, p.clone(), id));
            }
        }
        v.sort_by_key(|(priority, ..)| std::cmp::Reverse(*priority));
        v.into_iter().map(|(_, p, id)| (p, id)).collect()
    }

    /// Ask every plugin in turn; answers are applied to `event`. `Some(text)` if one said no.
    async fn ask(&self, event: &mut Event) -> Option<String> {
        self.wait_ready().await;
        let kind = event.kind();
        let limit = self.event_timeout(kind);
        for (plugin, id) in self.handlers(event) {
            let failure = match timeout(limit, plugin.event(id, event.clone())).await {
                Ok(Ok(outcome)) => {
                    if let Some(text) = event.apply(outcome) {
                        return Some(text);
                    }
                    continue;
                }
                Ok(Err(e)) => e,
                Err(_) => format!("no answer after {limit:?}"),
            };
            // A plugin that is down said why once; don't repeat it for every event.
            if plugin.running() {
                tracing::warn!("[{}] error in {kind:?} handler: {failure}", plugin.name());
            }
            if plugin.fail_closed() && kind.is_decision() {
                return Some(self.error_text());
            }
        }
        None
    }

    async fn allowed(&self, mut event: Event) -> Result<(), String> {
        match self.ask(&mut event).await {
            Some(text) => Err(text),
            None => Ok(()),
        }
    }

    // ------------------------------------------------------------ loading

    fn write_bundled(&self) {
        if self.dir.exists() {
            return;
        }
        if let Err(e) = std::fs::create_dir_all(&self.dir) {
            tracing::warn!("Could not create {}: {e}", self.dir.display());
            return;
        }
        for (file, src) in BUNDLED {
            let _ = std::fs::write(self.dir.join(file), src);
        }
        tracing::info!("Wrote the bundled plugins to {}", self.dir.display());
    }

    async fn load_all(&self) {
        self.ready.send_replace(false);
        let old = self.all();
        let mut guards: Vec<Down> = old
            .iter()
            .filter(|p| p.fail_closed())
            .map(|p| Down::new(&**p))
            .collect();
        stop_all(old).await;

        let mut files: Vec<PathBuf> = std::fs::read_dir(&self.dir)
            .map(|rd| rd.filter_map(|e| e.ok().map(|e| e.path())).collect())
            .unwrap_or_default();
        files.sort();
        let mut loaded: Vec<Arc<dyn Plugin>> = Vec::new();
        for f in files {
            let Some(name) = f.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            let plugin = match f.extension().and_then(|x| x.to_str()) {
                Some("lua") => timeout(LOAD_TIMEOUT, self.load_lua(&f, name)).await,
                Some("wasm") => timeout(LOAD_TIMEOUT, self.load_wasm(&f, name)).await,
                _ => continue,
            };
            let plugin = plugin.unwrap_or_else(|_| Err(anyhow::anyhow!("took too long to load")));
            match plugin {
                Ok(p) => {
                    tracing::info!("Loaded plugin {}", p.name());
                    loaded.push(p);
                }
                Err(e) => {
                    tracing::error!("Plugin {} failed to load: {e:#}", f.display());
                    // The file is still there, so whoever runs this proxy still
                    // counts on it: keep refusing what it used to guard.
                    if let Some(i) = guards.iter().position(|g| g.name == name) {
                        loaded.push(Arc::new(guards.swap_remove(i)));
                    }
                }
            }
        }
        loaded.sort_by(|a, b| a.name().cmp(b.name()));
        *self.plugins.write() = loaded;
        self.ready.send_replace(true);
    }

    async fn load_lua(&self, path: &Path, name: &str) -> anyhow::Result<Arc<dyn Plugin>> {
        lua::load(path, name, &self.dir, self.proxy.clone()).await
    }

    #[cfg(feature = "wasm")]
    async fn load_wasm(&self, path: &Path, name: &str) -> anyhow::Result<Arc<dyn Plugin>> {
        let runtime = match self.wasm.get() {
            Some(r) => r,
            None => {
                let r = wasm::Runtime::new()?;
                self.wasm.get_or_init(|| r)
            }
        };
        runtime
            .load(path, name, &self.dir, self.proxy.clone())
            .await
    }

    #[cfg(not(feature = "wasm"))]
    async fn load_wasm(&self, _: &Path, _: &str) -> anyhow::Result<Arc<dyn Plugin>> {
        anyhow::bail!("this Lilac was built without support for .wasm plugins")
    }
}

async fn stop_all(plugins: Vec<Arc<dyn Plugin>>) {
    let all = plugins.iter().map(|p| timeout(STOP_TIMEOUT, p.stop()));
    futures_util::future::join_all(all).await;
}

/// Starts queued work in order. Whatever does not finish right away goes on in the background.
async fn start_jobs(host: Weak<Inner>, mut jobs: mpsc::UnboundedReceiver<Job>) {
    while let Some(job) = jobs.recv().await {
        let Some(host) = host.upgrade() else {
            return;
        };
        host.wait_ready().await;
        match job {
            Job::Notify(event) => {
                let kind = event.kind();
                for (plugin, id) in host.handlers(&event) {
                    let reply = plugin.event(id, event.clone());
                    start(async move {
                        if let Err(e) = reply.await {
                            if plugin.running() {
                                tracing::warn!(
                                    "[{}] error in {kind:?} handler: {e}",
                                    plugin.name()
                                );
                            }
                        }
                    });
                }
            }
            Job::Flush(done) => {
                let _ = done.send(());
            }
            Job::Command(plugin, call) => {
                let name = call.name.clone();
                let reply = plugin.command(call);
                start(async move {
                    if let Err(e) = reply.await {
                        tracing::warn!("[{}] error in /{name}: {e}", plugin.name());
                    }
                });
            }
        }
    }
}

/// Run a future up to its first wait here, so the order holds, and the rest in the background.
fn start(future: impl std::future::Future<Output = ()> + Send + 'static) {
    let mut future = future.boxed();
    if (&mut future).now_or_never().is_none() {
        tokio::spawn(future);
    }
}

/// Take a plugin's boss bars off everyone's screen.
fn clear_boss_bars(proxy: &Weak<Proxy>, plugin: &str) {
    if let Some(proxy) = proxy.upgrade() {
        for p in proxy.players.iter() {
            p.send(SessionCmd::ClearBossBars(plugin.to_string()));
        }
    }
}
