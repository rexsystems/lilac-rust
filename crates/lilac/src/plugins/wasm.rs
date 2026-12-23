//! WebAssembly plugins.
//!
//! Every `.wasm` file in the plugins folder is a component that implements the
//! `plugin` world of `lilac-plugin/wit/plugin.wit`. Each one runs in its own
//! store, on its own task: it sees only its own folder, has a memory limit, and
//! when it crashes or loops forever only that plugin stops, and starts again.
//!
//! Inside a plugin calls overlap (the component model's async), so a handler
//! that waits for a query does not hold up the next one. The task below takes
//! calls from a channel and starts them in order.

use super::event::{self, CommandCall, CommandSpec, Event, EventKind, Outcome, PingInfo, Sender};
use super::services::{db, http as web, passwords as pw};
use super::{clear_boss_bars, Plugin, Reply, Side};
use crate::proxy::{Proxy, SessionCmd};
use anyhow::{anyhow, Context as _, Result};
use bindings::exports::lilac::plugin::handler as raw;
use bindings::lilac::plugin::{database, http, logging, passwords, proxy as host, timer, types};
use bindings::{Plugin as World, PluginPre};
use futures_util::future::BoxFuture;
use futures_util::FutureExt;
use lilac_protocol::minimessage;
use parking_lot::{Mutex, RwLock};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::task::Poll;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot};
use tokio::task::AbortHandle;
use uuid::Uuid;
use wasmtime::component::{Accessor, Component, HasSelf, Linker, Resource, ResourceTable};
use wasmtime::{Config, Engine, Store, StoreLimits, StoreLimitsBuilder, UpdateDeadline};
use wasmtime_wasi::{FsPerms, WasiCtx, WasiCtxView, WasiView};

mod bindings {
    wasmtime::component::bindgen!({
        path: "../lilac-plugin/wit",
        world: "plugin",
        with: { "lilac:plugin/database.connection": super::Connection },
    });
}

/// How often a running plugin is checked.
const TICK: Duration = Duration::from_millis(10);
/// A plugin that computes for this long without a pause is stuck in a loop.
const MAX_BUSY: Duration = Duration::from_secs(2);
const FIRST_RESTART: Duration = Duration::from_secs(1);
const LAST_RESTART: Duration = Duration::from_secs(60);
/// After running this long, a crash counts as a new problem.
const STABLE: Duration = Duration::from_secs(300);
/// Handlers that are still going when the plugin stops get this long to finish.
const DRAIN: Duration = Duration::from_secs(2);

fn plain(e: wasmtime::Error) -> anyhow::Error {
    anyhow!("{e:#}")
}

// ---------------------------------------------------------------- loading

pub struct Runtime {
    engine: Engine,
    linker: Linker<Ctx>,
}

impl Runtime {
    pub fn new() -> Result<Self> {
        let mut config = Config::new();
        config.epoch_interruption(true);
        let engine = Engine::new(&config).map_err(plain)?;
        let mut linker = Linker::<Ctx>::new(&engine);
        wasmtime_wasi::p2::add_to_linker_async(&mut linker).map_err(plain)?;
        World::add_to_linker::<_, HasSelf<Ctx>>(&mut linker, |c| c).map_err(plain)?;
        let weak = engine.weak();
        std::thread::Builder::new()
            .name("lilac-wasm-clock".into())
            .spawn(move || {
                while let Some(engine) = weak.upgrade() {
                    engine.increment_epoch();
                    drop(engine);
                    std::thread::sleep(TICK);
                }
            })?;
        Ok(Self { engine, linker })
    }

    pub async fn load(
        &self,
        path: &Path,
        name: &str,
        dir: &Path,
        proxy: Weak<Proxy>,
    ) -> Result<Arc<dyn Plugin>> {
        let bytes = std::fs::read(path)?;
        let engine = self.engine.clone();
        let component =
            tokio::task::spawn_blocking(move || Component::from_binary(&engine, &bytes))
                .await?
                .map_err(plain)
                .context("not a plugin this Lilac can run")?;
        let pre = self.linker.instantiate_pre(&component).map_err(plain)?;
        let pre = PluginPre::new(pre)
            .map_err(plain)
            .context("built for another version of the plugin API")?;
        let folder = dir.join(name);
        std::fs::create_dir_all(&folder)?;
        let memory = proxy
            .upgrade()
            .map_or(128, |p| p.config().plugins.memory_mb.clamp(1, 4096));

        let shared = Arc::new(Shared::default());
        let program = Program {
            engine: self.engine.clone(),
            pre,
            name: name.to_string(),
            folder,
            memory: memory * 1024 * 1024,
            proxy: proxy.clone(),
            shared: shared.clone(),
        };
        let (ready, loaded) = oneshot::channel();
        let task = AbortOnDrop(tokio::spawn(program.supervise(ready)).abort_handle());
        loaded.await.context("crashed while loading")??;
        *shared.task.lock() = Some(task);
        Ok(Arc::new(WasmPlugin {
            name: name.to_string(),
            proxy,
            shared,
        }))
    }
}

struct AbortOnDrop(AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// What the plugin asked for in `init`.
#[derive(Default)]
struct Registration {
    events: Vec<(EventKind, i32)>,
    commands: Vec<CommandSpec>,
    channels: Vec<String>,
    fail_closed: bool,
}

impl From<raw::Registration> for Registration {
    fn from(r: raw::Registration) -> Self {
        let mut events: Vec<(EventKind, i32)> = Vec::new();
        for s in r.events {
            let kind = kind(s.event);
            match events.iter_mut().find(|(k, _)| *k == kind) {
                Some((_, p)) => *p = (*p).max(s.priority),
                None => events.push((kind, s.priority)),
            }
        }
        Self {
            events,
            commands: r
                .commands
                .into_iter()
                .map(|c| CommandSpec {
                    name: c.name.to_ascii_lowercase(),
                    aliases: c.aliases.iter().map(|a| a.to_ascii_lowercase()).collect(),
                    permission: c.permission,
                })
                .collect(),
            channels: r.channels,
            fail_closed: r.fail_closed,
        }
    }
}

enum Call {
    Event(raw::Event, oneshot::Sender<raw::Outcome>),
    Command(raw::CommandCall, oneshot::Sender<()>),
    Suggest(raw::CommandCall, oneshot::Sender<Vec<String>>),
    Stop(oneshot::Sender<()>),
}

/// What the plugin's task and the rest of the proxy share.
#[derive(Default)]
struct Shared {
    /// Stays while the plugin restarts, so a fail-closed plugin keeps guarding.
    registration: RwLock<Arc<Registration>>,
    /// `None` while the plugin is not running.
    calls: Mutex<Option<mpsc::UnboundedSender<Call>>>,
    task: Mutex<Option<AbortOnDrop>>,
}

impl Shared {
    /// Hand a call to the plugin right away, so calls start in the order they are made.
    fn call<T: Send + 'static>(&self, make: impl FnOnce(oneshot::Sender<T>) -> Call) -> Reply<T> {
        let (tx, rx) = oneshot::channel();
        let sent = match &*self.calls.lock() {
            Some(calls) => calls.send(make(tx)).is_ok(),
            None => false,
        };
        async move {
            if !sent {
                return Err("the plugin is not running".into());
            }
            rx.await.map_err(|_| "the plugin crashed".into())
        }
        .boxed()
    }
}

struct WasmPlugin {
    name: String,
    proxy: Weak<Proxy>,
    shared: Arc<Shared>,
}

impl Plugin for WasmPlugin {
    fn name(&self) -> &str {
        &self.name
    }

    fn handlers(&self, kind: EventKind, channel: Option<&str>) -> Vec<(i32, usize)> {
        let r = self.shared.registration.read();
        if channel.is_some_and(|c| !r.channels.iter().any(|x| x == c)) {
            return Vec::new();
        }
        r.events
            .iter()
            .filter(|(k, _)| *k == kind)
            .map(|(_, p)| (*p, 0))
            .collect()
    }

    fn commands(&self) -> Vec<CommandSpec> {
        self.shared.registration.read().commands.clone()
    }

    fn channels(&self) -> Vec<String> {
        self.shared.registration.read().channels.clone()
    }

    fn fail_closed(&self) -> bool {
        self.shared.registration.read().fail_closed
    }

    fn running(&self) -> bool {
        self.shared.calls.lock().is_some()
    }

    fn event(&self, _: usize, event: Event) -> Reply<Outcome> {
        let event = raw_event(event);
        let reply = self.shared.call(|tx| Call::Event(event, tx));
        async move { outcome(reply.await?) }.boxed()
    }

    fn command(&self, call: CommandCall) -> Reply<()> {
        self.shared.call(|tx| Call::Command(raw_call(call), tx))
    }

    fn suggest(&self, call: CommandCall) -> Reply<Vec<String>> {
        self.shared.call(|tx| Call::Suggest(raw_call(call), tx))
    }

    fn stop(&self) -> BoxFuture<'static, ()> {
        // Dropping the handle ends the task, also when the plugin does not answer.
        let task = self.shared.task.lock().take();
        let stopped = self.shared.call(Call::Stop);
        let (proxy, name) = (self.proxy.clone(), self.name.clone());
        let shared = self.shared.clone();
        async move {
            let _task = task;
            let _ = stopped.await;
            shared.calls.lock().take();
            clear_boss_bars(&proxy, &name);
        }
        .boxed()
    }
}

// ---------------------------------------------------------------- running

/// Everything needed to start the plugin, as often as necessary.
struct Program {
    engine: Engine,
    pre: PluginPre<Ctx>,
    name: String,
    folder: PathBuf,
    memory: usize,
    proxy: Weak<Proxy>,
    shared: Arc<Shared>,
}

type Ready = oneshot::Sender<Result<()>>;

impl Program {
    async fn supervise(self, ready: Ready) {
        let mut ready = Some(ready);
        let mut wait = FIRST_RESTART;
        loop {
            let started = Instant::now();
            let databases = Arc::default();
            let end = self.run(&mut ready, &databases).await;
            self.shared.calls.lock().take();
            let open: Vec<db::Database> = std::mem::take(&mut *databases.lock());
            for db in open {
                let _ = tokio::time::timeout(DRAIN, db.close()).await;
            }
            let error = match end {
                Ok(()) => return,
                Err(e) => e,
            };
            // It never got going: loading fails, there is nothing to restart.
            if let Some(ready) = ready.take() {
                let _ = ready.send(Err(error));
                return;
            }
            clear_boss_bars(&self.proxy, &self.name);
            if started.elapsed() > STABLE {
                wait = FIRST_RESTART;
            }
            tracing::error!("[{}] crashed: {error:#}", self.name);
            tracing::info!("[{}] starting again in {wait:?}", self.name);
            tokio::time::sleep(wait).await;
            wait = (wait * 2).min(LAST_RESTART);
        }
    }

    /// Start the plugin and run it until it is stopped (`Ok`) or crashes.
    async fn run(
        &self,
        ready: &mut Option<Ready>,
        databases: &Arc<Mutex<Vec<db::Database>>>,
    ) -> Result<()> {
        let mut wasi = WasiCtx::builder();
        wasi.preopened_dir(&self.folder, "/", FsPerms::ReadWrite)
            .map_err(plain)?
            .stdout(output::Lines::new(&self.name, false))
            .stderr(output::Lines::new(&self.name, true));
        let mut store = Store::new(
            &self.engine,
            Ctx {
                wasi: wasi.build(),
                table: ResourceTable::new(),
                limits: StoreLimitsBuilder::new().memory_size(self.memory).build(),
                name: self.name.clone(),
                folder: self.folder.clone(),
                proxy: self.proxy.clone(),
                databases: databases.clone(),
            },
        );
        store.limiter(|c| &mut c.limits);
        let busy = Arc::new(Busy::default());
        store.set_epoch_deadline(1);
        let b = busy.clone();
        store.epoch_deadline_callback(move |_| {
            Ok(if b.too_long() {
                UpdateDeadline::Interrupt
            } else {
                b.paused.store(true, Ordering::Relaxed);
                UpdateDeadline::Yield(1)
            })
        });

        let instance = busy
            .watch(self.pre.instantiate_async(&mut store))
            .await
            .map_err(plain)?;
        let guest = Arc::new(instance);
        let (shared, name) = (&self.shared, &self.name);
        let b = busy.clone();
        let life = store.run_concurrent(async move |a| -> wasmtime::Result<Result<(), String>> {
            let registration = match guest.lilac_plugin_handler().call_init(a).await? {
                Ok(r) => r,
                Err(e) => return Ok(Err(e)),
            };
            let (calls, mut queue) = mpsc::unbounded_channel();
            *shared.registration.write() = Arc::new(registration.into());
            *shared.calls.lock() = Some(calls);
            match ready.take() {
                Some(r) => drop(r.send(Ok(()))),
                None => tracing::info!("[{name}] running again"),
            }
            let g = guest.clone();
            a.spawn(async move |a: &Accessor<Ctx>| g.lilac_plugin_handler().call_run(a).await)?;

            let open = Arc::new(AtomicUsize::new(0));
            while let Some(call) = queue.recv().await {
                if let Call::Stop(done) = call {
                    let until = Instant::now() + DRAIN;
                    while open.load(Ordering::Relaxed) > 0 && Instant::now() < until {
                        tokio::time::sleep(TICK).await;
                    }
                    guest.lilac_plugin_handler().call_shutdown(a).await?;
                    let _ = done.send(());
                    break;
                }
                open.fetch_add(1, Ordering::Relaxed);
                let (g, open, b) = (guest.clone(), open.clone(), b.clone());
                a.spawn(async move |a: &Accessor<Ctx>| {
                    let h = g.lilac_plugin_handler();
                    match call {
                        Call::Event(e, tx) => {
                            let _ = tx.send(h.call_on_event(a, e).await?);
                        }
                        Call::Command(c, tx) => {
                            h.call_on_command(a, c).await?;
                            let _ = tx.send(());
                        }
                        Call::Suggest(c, tx) => {
                            let _ = tx.send(h.call_on_suggest(a, c).await?);
                        }
                        Call::Stop(_) => unreachable!("handled above"),
                    }
                    open.fetch_sub(1, Ordering::Relaxed);
                    b.progress();
                    Ok(())
                })?;
            }
            Ok(Ok(()))
        });
        busy.watch(life)
            .await
            .and_then(|r| r)
            .map_err(plain)?
            .map_err(|e| anyhow!(e))
    }
}

/// Notices a plugin that computes without a pause. The time starts when the
/// plugin is woken up and starts over whenever a call finishes.
#[derive(Default)]
struct Busy {
    since: AtomicU64,
    /// The last pause was ours, to let other tasks run; the plugin was not done.
    paused: AtomicBool,
}

impl Busy {
    fn now() -> u64 {
        static START: OnceLock<Instant> = OnceLock::new();
        START.get_or_init(Instant::now).elapsed().as_millis() as u64
    }

    fn progress(&self) {
        self.since.store(Self::now(), Ordering::Relaxed);
    }

    fn too_long(&self) -> bool {
        Self::now().saturating_sub(self.since.load(Ordering::Relaxed)) > MAX_BUSY.as_millis() as u64
    }

    async fn watch<F: Future>(&self, future: F) -> F::Output {
        let mut future = pin!(future);
        std::future::poll_fn(|cx| {
            if !self.paused.swap(false, Ordering::Relaxed) {
                self.progress();
            }
            match future.as_mut().poll(cx) {
                Poll::Ready(v) => Poll::Ready(v),
                Poll::Pending => Poll::Pending,
            }
        })
        .await
    }
}

// ---------------------------------------------------------------- what the plugin can use

struct Ctx {
    wasi: WasiCtx,
    table: ResourceTable,
    limits: StoreLimits,
    name: String,
    folder: PathBuf,
    proxy: Weak<Proxy>,
    /// To close them properly when the plugin ends.
    databases: Arc<Mutex<Vec<db::Database>>>,
}

pub struct Connection(db::Database);

impl WasiView for Ctx {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi,
            table: &mut self.table,
        }
    }
}

impl types::Host for Ctx {}

impl logging::Host for Ctx {
    fn log(&mut self, level: logging::Level, message: String) {
        let name = &self.name;
        match level {
            logging::Level::Debug => tracing::debug!("[{name}] {message}"),
            logging::Level::Info => tracing::info!("[{name}] {message}"),
            logging::Level::Warn => tracing::warn!("[{name}] {message}"),
            logging::Level::Error => tracing::error!("[{name}] {message}"),
        }
    }
}

impl timer::Host for Ctx {}
impl<T: Send + 'static> timer::HostWithStore<T> for HasSelf<Ctx> {
    async fn sleep(_: &Accessor<T, Self>, ms: u64) {
        tokio::time::sleep(Duration::from_millis(ms)).await
    }
}

impl passwords::Host for Ctx {}
impl<T: Send + 'static> passwords::HostWithStore<T> for HasSelf<Ctx> {
    async fn hash(
        _: &Accessor<T, Self>,
        password: String,
        algorithm: passwords::Algorithm,
    ) -> Result<String, String> {
        let algorithm = match algorithm {
            passwords::Algorithm::Bcrypt(cost) => pw::Algorithm::Bcrypt(cost),
            passwords::Algorithm::Argon2id => pw::Algorithm::Argon2id,
        };
        pw::hash(password, algorithm).await
    }
    async fn verify(_: &Accessor<T, Self>, password: String, hash: String) -> Result<bool, String> {
        pw::verify(password, hash).await
    }
}

impl http::Host for Ctx {}
impl<T: Send + 'static> http::HostWithStore<T> for HasSelf<Ctx> {
    async fn send(a: &Accessor<T, Self>, r: http::Request) -> Result<http::Response, String> {
        let client = a
            .with(|mut c| c.get().proxy.upgrade())
            .map(|p| p.http.clone())
            .ok_or("the proxy is stopping")?;
        let request = web::Request {
            method: r.method,
            url: r.url,
            headers: r.headers,
            body: r.body,
            timeout: Duration::from_millis(r.timeout_ms.into()),
        };
        let r = web::send(&client, request).await?;
        Ok(http::Response {
            status: r.status,
            headers: r.headers,
            body: r.body,
        })
    }
}

impl database::Host for Ctx {}
impl database::HostConnection for Ctx {
    fn drop(&mut self, r: Resource<Connection>) -> wasmtime::Result<()> {
        self.table.delete(r)?;
        Ok(())
    }
}

fn db_error(e: db::Error) -> database::Error {
    database::Error {
        kind: match e.kind {
            db::ErrorKind::UniqueViolation => database::ErrorKind::UniqueViolation,
            db::ErrorKind::Connection => database::ErrorKind::Connection,
            db::ErrorKind::Other => database::ErrorKind::Other,
        },
        message: e.message,
    }
}

fn statement(s: database::Statement) -> db::Statement {
    let value = |v| match v {
        database::Value::Null => db::Value::Null,
        database::Value::Integer(i) => db::Value::Integer(i),
        database::Value::Real(r) => db::Value::Real(r),
        database::Value::Text(t) => db::Value::Text(t),
        database::Value::Blob(b) => db::Value::Blob(b),
    };
    db::Statement {
        sql: s.sql,
        params: s.params.into_iter().map(value).collect(),
    }
}

fn connection<T: Send + 'static>(
    a: &Accessor<T, HasSelf<Ctx>>,
    r: Resource<Connection>,
) -> Result<db::Database, database::Error> {
    a.with(|mut c| c.get().table.get(&r).map(|c| c.0.clone()))
        .map_err(|e| database::Error {
            kind: database::ErrorKind::Other,
            message: e.to_string(),
        })
}

impl<T: Send + 'static> database::HostConnectionWithStore<T> for HasSelf<Ctx> {
    async fn open(
        a: &Accessor<T, Self>,
        url: String,
    ) -> Result<Resource<Connection>, database::Error> {
        let folder = a.with(|mut c| c.get().folder.clone());
        let db = db::Database::open(&url, &folder).await.map_err(db_error)?;
        a.with(|mut c| {
            let c = c.get();
            c.databases.lock().push(db.clone());
            c.table.push(Connection(db))
        })
        .map_err(|e| database::Error {
            kind: database::ErrorKind::Other,
            message: e.to_string(),
        })
    }

    async fn query(
        a: &Accessor<T, Self>,
        r: Resource<Connection>,
        s: database::Statement,
    ) -> Result<database::Rows, database::Error> {
        let rows = connection(a, r)?
            .query(statement(s))
            .await
            .map_err(db_error)?;
        let value = |v| match v {
            db::Value::Null => database::Value::Null,
            db::Value::Integer(i) => database::Value::Integer(i),
            db::Value::Real(r) => database::Value::Real(r),
            db::Value::Text(t) => database::Value::Text(t),
            db::Value::Blob(b) => database::Value::Blob(b),
        };
        Ok(database::Rows {
            columns: rows.columns,
            rows: rows
                .rows
                .into_iter()
                .map(|r| r.into_iter().map(value).collect())
                .collect(),
        })
    }

    async fn execute(
        a: &Accessor<T, Self>,
        r: Resource<Connection>,
        s: database::Statement,
    ) -> Result<u64, database::Error> {
        connection(a, r)?
            .execute(statement(s))
            .await
            .map_err(db_error)
    }

    async fn transaction(
        a: &Accessor<T, Self>,
        r: Resource<Connection>,
        all: Vec<database::Statement>,
    ) -> Result<Vec<u64>, database::Error> {
        connection(a, r)?
            .transaction(all.into_iter().map(statement).collect())
            .await
            .map_err(db_error)
    }
}

impl Ctx {
    fn tell(&self, player: &str, cmd: SessionCmd) -> bool {
        self.proxy.upgrade().is_some_and(|p| p.tell(player, cmd))
    }
}

impl host::Host for Ctx {
    fn version(&mut self) -> String {
        env!("CARGO_PKG_VERSION").into()
    }

    fn players(&mut self) -> Vec<types::Player> {
        let Some(p) = self.proxy.upgrade() else {
            return Vec::new();
        };
        p.players
            .iter()
            .map(|p| raw_player(event::Player::from(&**p)))
            .collect()
    }

    fn find_player(&mut self, player: String) -> Option<types::Player> {
        let p = self.proxy.upgrade()?.find(&player)?;
        Some(raw_player(event::Player::from(&*p)))
    }

    fn servers(&mut self) -> Vec<types::Server> {
        let Some(p) = self.proxy.upgrade() else {
            return Vec::new();
        };
        let cfg = p.config();
        cfg.servers
            .iter()
            .map(|(name, s)| types::Server {
                name: name.clone(),
                restricted: s.restricted,
                online: p.players_on(name).len() as u32,
            })
            .collect()
    }

    fn has_permission(&mut self, name: String, uuid: String, permission: String) -> bool {
        self.proxy
            .upgrade()
            .is_some_and(|p| p.permitted(&name, &uuid, &permission))
    }

    fn message(&mut self, player: String, text: String) -> bool {
        if player == "CONSOLE" {
            println!("{}", minimessage::strip(&text));
            return true;
        }
        self.tell(&player, SessionCmd::Message(minimessage::parse(&text)))
    }

    fn action_bar(&mut self, player: String, text: String) -> bool {
        self.tell(&player, SessionCmd::ActionBar(minimessage::parse(&text)))
    }

    fn show_title(&mut self, player: String, t: types::Title) -> bool {
        let ticks = |n: u32| n.min(i32::MAX as u32) as i32;
        self.tell(
            &player,
            SessionCmd::Title {
                title: minimessage::parse(&t.title),
                subtitle: minimessage::parse(&t.subtitle),
                times: (ticks(t.fade_in), ticks(t.stay), ticks(t.fade_out)),
            },
        )
    }

    fn show_boss_bar(&mut self, player: String, id: String, bar: types::BossBar) -> bool {
        let bar = lilac_protocol::packets::BossBar {
            text: minimessage::parse(&bar.text),
            progress: if bar.progress.is_finite() {
                bar.progress.clamp(0.0, 1.0)
            } else {
                0.0
            },
            color: bar.color as u8,
            style: bar.style as u8,
        };
        self.tell(
            &player,
            SessionCmd::BossBar {
                plugin: self.name.clone(),
                id,
                bar: Some(bar),
            },
        )
    }

    fn hide_boss_bar(&mut self, player: String, id: String) -> bool {
        self.tell(
            &player,
            SessionCmd::BossBar {
                plugin: self.name.clone(),
                id,
                bar: None,
            },
        )
    }

    fn broadcast(&mut self, text: String, permission: Option<String>) {
        if let Some(p) = self.proxy.upgrade() {
            p.broadcast(&minimessage::parse(&text), permission.as_deref());
        }
    }

    fn kick(&mut self, player: String, reason: String) -> bool {
        self.tell(&player, SessionCmd::Kick(minimessage::parse(&reason)))
    }

    fn connect(&mut self, player: String, server: String) -> bool {
        self.proxy.upgrade().is_some_and(|p| {
            p.config().servers.contains_key(&server) && p.tell(&player, SessionCmd::Connect(server))
        })
    }

    fn send_plugin_message(
        &mut self,
        player: String,
        to: types::Side,
        channel: String,
        data: Vec<u8>,
    ) -> bool {
        let to = match to {
            types::Side::Server => Side::Server,
            types::Side::Client => Side::Client,
        };
        self.tell(&player, SessionCmd::PluginMessage { to, channel, data })
    }
}

// ---------------------------------------------------------------- conversions

fn kind(k: raw::EventKind) -> EventKind {
    use raw::EventKind as K;
    match k {
        K::PreLogin => EventKind::PreLogin,
        K::Login => EventKind::Login,
        K::Joined => EventKind::Joined,
        K::Left => EventKind::Left,
        K::ChooseServer => EventKind::ChooseServer,
        K::PreConnect => EventKind::PreConnect,
        K::Connected => EventKind::Connected,
        K::Kicked => EventKind::Kicked,
        K::Chat => EventKind::Chat,
        K::PreCommand => EventKind::PreCommand,
        K::Command => EventKind::Command,
        K::Ping => EventKind::Ping,
        K::PluginMessage => EventKind::PluginMessage,
    }
}

fn raw_player(p: event::Player) -> types::Player {
    types::Player {
        uuid: p.uuid.to_string(),
        version_name: p.version_name().to_string(),
        name: p.name,
        ip: p.ip,
        protocol: p.protocol,
        host: p.host,
        premium: p.premium,
        server: p.server,
    }
}

fn raw_ping(p: PingInfo) -> raw::PingInfo {
    raw::PingInfo {
        ip: p.ip,
        protocol: p.version,
        version_name: p.version_name,
        motd: p.motd,
        online: p.online,
        max: p.max,
    }
}

fn raw_call(c: CommandCall) -> raw::CommandCall {
    raw::CommandCall {
        sender: match c.sender {
            Sender::Console => raw::Sender::Console,
            Sender::Player(p) => raw::Sender::Player(raw_player(p)),
        },
        name: c.name,
        args: c.args,
    }
}

fn raw_event(e: Event) -> raw::Event {
    let chat = |player, text| raw::ChatEvent {
        player: raw_player(player),
        text,
    };
    match e {
        Event::PreLogin(e) => raw::Event::PreLogin(raw::PreLoginEvent {
            name: e.name,
            ip: e.ip,
            protocol: e.protocol,
            host: e.host,
            claimed_uuid: e.claimed_uuid.map(|u| u.to_string()),
            online_mode: e.online_mode,
        }),
        Event::Login(p) => raw::Event::Login(raw::LoginEvent {
            player: raw_player(p),
        }),
        Event::Joined(p) => raw::Event::Joined(raw_player(p)),
        Event::Left(p) => raw::Event::Left(raw_player(p)),
        Event::ChooseServer { player, server } => {
            raw::Event::ChooseServer(raw::ChooseServerEvent {
                player: raw_player(player),
                server,
            })
        }
        Event::PreConnect {
            player, from, to, ..
        } => raw::Event::PreConnect(raw::PreConnectEvent {
            player: raw_player(player),
            from,
            to,
        }),
        Event::Connected { player, from, to } => raw::Event::Connected(raw::ConnectedEvent {
            player: raw_player(player),
            from,
            to,
        }),
        Event::Kicked {
            player,
            server,
            reason,
            ..
        } => raw::Event::Kicked(raw::KickedEvent {
            player: raw_player(player),
            server,
            reason,
        }),
        Event::Chat { player, text } => raw::Event::Chat(chat(player, text)),
        Event::PreCommand { player, text } => raw::Event::PreCommand(chat(player, text)),
        Event::Command { player, text } => raw::Event::Command(chat(player, text)),
        Event::Ping(p) => raw::Event::Ping(raw_ping(p)),
        Event::PluginMessage {
            player,
            source,
            channel,
            data,
        } => raw::Event::PluginMessage(raw::PluginMessageEvent {
            player: raw_player(player),
            source: match source {
                Side::Server => types::Side::Server,
                Side::Client => types::Side::Client,
            },
            channel,
            data: data.to_vec(),
        }),
    }
}

fn outcome(o: raw::Outcome) -> Result<Outcome, String> {
    Ok(match o {
        raw::Outcome::Pass => Outcome::Pass,
        raw::Outcome::Deny(text) => Outcome::Deny(text),
        raw::Outcome::Online => Outcome::Online,
        raw::Outcome::Offline => Outcome::Offline,
        raw::Outcome::Uuid(id) => {
            Outcome::Uuid(Uuid::parse_str(&id).map_err(|_| format!("\"{id}\" is not a UUID"))?)
        }
        raw::Outcome::Server(s) => Outcome::Server(s),
        raw::Outcome::Ping(p) => Outcome::Ping(PingInfo {
            ip: p.ip,
            version: p.protocol,
            motd: p.motd,
            version_name: p.version_name,
            online: p.online,
            max: p.max,
        }),
    })
}

/// What a plugin prints, and the message when it panics, goes to the log line by line.
mod output {
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::AsyncWrite;
    use wasmtime_wasi::cli::{IsTerminal, StdoutStream};

    const MAX_LINE: usize = 8 * 1024;

    #[derive(Clone)]
    pub struct Lines {
        name: String,
        error: bool,
        line: Vec<u8>,
    }

    impl Lines {
        pub fn new(name: &str, error: bool) -> Self {
            Self {
                name: name.to_string(),
                error,
                line: Vec::new(),
            }
        }

        fn end_line(&mut self) {
            let line = std::mem::take(&mut self.line);
            let text = String::from_utf8_lossy(&line);
            let text = text.trim_end();
            if text.is_empty() {
            } else if self.error {
                tracing::warn!("[{}] {text}", self.name);
            } else {
                tracing::info!("[{}] {text}", self.name);
            }
        }
    }

    impl Drop for Lines {
        fn drop(&mut self) {
            self.end_line();
        }
    }

    impl IsTerminal for Lines {
        fn is_terminal(&self) -> bool {
            false
        }
    }

    impl StdoutStream for Lines {
        fn async_stream(&self) -> Box<dyn AsyncWrite + Send + Sync> {
            Box::new(self.clone())
        }
    }

    impl AsyncWrite for Lines {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            for b in data {
                if *b == b'\n' || self.line.len() >= MAX_LINE {
                    self.end_line();
                }
                if *b != b'\n' {
                    self.line.push(*b);
                }
            }
            Poll::Ready(Ok(data.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
}
