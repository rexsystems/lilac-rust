//! Lua plugins.
//!
//! Every `.lua` file in the plugins folder is a plugin with its own Lua 5.4
//! state. Plugins react to events, add proxy commands, keep a config file and
//! data, and run timers, through the global `lilac` table. See PLUGINS.md.

use crate::proxy::{PlayerHandle, PlayerInfo, Proxy, SessionCmd};
use lilac_protocol::{minimessage, version};
use mlua::{Function, Lua, LuaSerdeExt, Table, Value};
use parking_lot::{Mutex, RwLock};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};
use std::time::Duration;

/// Plugins that ship with Lilac and are written to the plugins folder on first start.
pub const BUNDLED: &[(&str, &str)] = &[
    (
        "maintenance.lua",
        include_str!("../../../plugins/maintenance.lua"),
    ),
    ("hub.lua", include_str!("../../../plugins/hub.lua")),
    (
        "staffchat.lua",
        include_str!("../../../plugins/staffchat.lua"),
    ),
    (
        "messages.lua",
        include_str!("../../../plugins/messages.lua"),
    ),
    (
        "announcer.lua",
        include_str!("../../../plugins/announcer.lua"),
    ),
    (
        "chatguard.lua",
        include_str!("../../../plugins/chatguard.lua"),
    ),
    (
        "discordlog.lua",
        include_str!("../../../plugins/discordlog.lua"),
    ),
];

/// A plugin command found by its name or alias.
struct Found {
    plugin: Arc<Plugin>,
    run: Function,
    suggest: Option<Function>,
    permission: Option<String>,
}

struct Command {
    name: String,
    aliases: Vec<String>,
    permission: Option<String>,
    run: Function,
    suggest: Option<Function>,
}

#[derive(Default)]
struct State {
    handlers: HashMap<String, Vec<Function>>,
    commands: Vec<Command>,
    timers: HashMap<u64, tokio::task::AbortHandle>,
    next_timer: u64,
}

pub struct Plugin {
    pub name: String,
    lua: Lua,
    state: Arc<Mutex<State>>,
}

impl Drop for Plugin {
    fn drop(&mut self) {
        // Stop the timers and let go of the Lua functions, which point back at
        // this plugin's Lua state, so the state is freed on reload.
        let mut st = self.state.lock();
        for (_, t) in st.timers.drain() {
            t.abort();
        }
        st.handlers.clear();
        st.commands.clear();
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

pub struct PluginHost {
    plugins: RwLock<Vec<Arc<Plugin>>>,
    dir: PathBuf,
    proxy: Weak<Proxy>,
}

fn player_value(lua: &Lua, info: &PlayerInfo, server: Option<String>) -> mlua::Result<Value> {
    let t = lua.create_table()?;
    t.set("name", info.name.clone())?;
    t.set("uuid", info.uuid.to_string())?;
    t.set("ip", info.ip.to_string())?;
    t.set("version", info.version)?;
    t.set("version_name", version::name(info.version).unwrap_or("?"))?;
    t.set("server", server)?;
    Ok(Value::Table(t))
}

fn console_value(lua: &Lua) -> mlua::Result<Value> {
    let t = lua.create_table()?;
    t.set("name", "CONSOLE")?;
    t.set("console", true)?;
    Ok(Value::Table(t))
}

impl PluginHost {
    pub fn new(dir: PathBuf, proxy: Weak<Proxy>) -> Self {
        Self {
            plugins: RwLock::new(Vec::new()),
            dir,
            proxy,
        }
    }

    /// Load every plugin in the folder. On the first start the bundled plugins are written out.
    pub fn load_all(&self) {
        if !self.dir.exists() {
            if let Err(e) = std::fs::create_dir_all(&self.dir) {
                tracing::warn!("Could not create {}: {e}", self.dir.display());
                return;
            }
            for (file, src) in BUNDLED {
                let _ = std::fs::write(self.dir.join(file), src);
            }
            tracing::info!("Wrote the bundled plugins to {}", self.dir.display());
        }
        let mut files: Vec<PathBuf> = std::fs::read_dir(&self.dir)
            .map(|rd| {
                rd.filter_map(|e| e.ok().map(|e| e.path()))
                    .filter(|p| p.extension().is_some_and(|x| x == "lua"))
                    .collect()
            })
            .unwrap_or_default();
        files.sort();
        let mut loaded = Vec::new();
        for f in files {
            match self.load(&f) {
                Ok(p) => {
                    tracing::info!("Loaded plugin {}", p.name);
                    loaded.push(p);
                }
                Err(e) => tracing::warn!("Plugin {} failed to load: {e}", f.display()),
            }
        }
        *self.plugins.write() = loaded;
    }

    pub fn reload(&self) {
        self.plugins.write().clear();
        self.load_all();
    }

    pub fn names(&self) -> Vec<String> {
        self.plugins.read().iter().map(|p| p.name.clone()).collect()
    }

    fn load(&self, path: &Path) -> anyhow::Result<Arc<Plugin>> {
        let name = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("plugin")
            .to_string();
        let src = std::fs::read_to_string(path)?;
        let lua = Lua::new();
        let state = Arc::new(Mutex::new(State::default()));
        api::install(&lua, &name, &self.dir, state.clone(), self.proxy.clone())?;
        lua.load(&src)
            .set_name(format!("@{}", path.display()))
            .exec()?;
        Ok(Arc::new(Plugin { name, lua, state }))
    }

    fn each(&self) -> Vec<Arc<Plugin>> {
        self.plugins.read().clone()
    }

    /// Call every handler for `event`; `make_args` builds the arguments in that plugin's Lua.
    fn emit<F>(&self, event: &str, mut make_args: F) -> Vec<(Arc<Plugin>, Value)>
    where
        F: FnMut(&Lua) -> mlua::Result<mlua::MultiValue>,
    {
        let mut results = Vec::new();
        for p in self.each() {
            let handlers = p
                .state
                .lock()
                .handlers
                .get(event)
                .cloned()
                .unwrap_or_default();
            for h in handlers {
                let r = make_args(&p.lua).and_then(|args| h.call::<Value>(args));
                match r {
                    Ok(v) => results.push((p.clone(), v)),
                    Err(e) => tracing::warn!("[{}] error in {event} handler: {e}", p.name),
                }
            }
        }
        results
    }

    pub fn on_join(&self, player: &PlayerHandle) {
        self.emit("join", |lua| {
            (player_value(lua, &player.info, player.server())?,).into_lua_multi(lua)
        });
    }

    pub fn on_leave(&self, player: &PlayerHandle) {
        self.emit("leave", |lua| {
            (player_value(lua, &player.info, player.server())?,).into_lua_multi(lua)
        });
    }

    pub fn on_switch(&self, player: &PlayerHandle, from: Option<&str>, to: &str) {
        self.emit("switch", |lua| {
            (
                player_value(lua, &player.info, Some(to.to_string()))?,
                from.map(str::to_string),
                to.to_string(),
            )
                .into_lua_multi(lua)
        });
    }

    pub fn on_kick(&self, player: &PlayerHandle, server: &str, reason: &str) {
        self.emit("kick", |lua| {
            (
                player_value(lua, &player.info, player.server())?,
                server.to_string(),
                reason.to_string(),
            )
                .into_lua_multi(lua)
        });
    }

    /// A player is logging in. A handler returning a string denies the login with that message.
    pub fn on_login(&self, name: &str, uuid: &str, ip: IpAddr, v: i32) -> Option<String> {
        let results = self.emit("login", |lua| {
            let t = lua.create_table()?;
            t.set("name", name)?;
            t.set("uuid", uuid)?;
            t.set("ip", ip.to_string())?;
            t.set("version", v)?;
            t.set("version_name", version::name(v).unwrap_or("?"))?;
            (t,).into_lua_multi(lua)
        });
        results.into_iter().find_map(|(_, v)| match v {
            Value::String(s) => Some(s.to_string_lossy()),
            _ => None,
        })
    }

    /// A server list ping. Handlers may return a table that changes the fields.
    pub fn on_ping(&self, info: &mut PingInfo) {
        for p in self.each() {
            let handlers = p
                .state
                .lock()
                .handlers
                .get("ping")
                .cloned()
                .unwrap_or_default();
            for h in handlers {
                let r = p.lua.to_value(&*info).and_then(|v| h.call::<Value>(v));
                match r {
                    Ok(Value::Table(t)) => {
                        if let Ok(changed) = p.lua.from_value::<PingInfo>(Value::Table(t)) {
                            *info = changed;
                        }
                    }
                    Ok(_) => {}
                    Err(e) => tracing::warn!("[{}] error in ping handler: {e}", p.name),
                }
            }
        }
    }

    /// Chat or a command that goes to the backend. `false` from a handler cancels it.
    /// Handlers run in plugin order and the first one that returns `false` stops the rest.
    pub fn on_chat(&self, event: &str, player: &PlayerHandle, text: &str) -> bool {
        for p in self.each() {
            let handlers = p
                .state
                .lock()
                .handlers
                .get(event)
                .cloned()
                .unwrap_or_default();
            for h in handlers {
                let r = player_value(&p.lua, &player.info, player.server())
                    .and_then(|pv| h.call::<Value>((pv, text.to_string())));
                match r {
                    Ok(Value::Boolean(false)) => return false,
                    Ok(_) => {}
                    Err(e) => tracing::warn!("[{}] error in {event} handler: {e}", p.name),
                }
            }
        }
        true
    }

    fn find_command(&self, label: &str) -> Option<Found> {
        for p in self.each() {
            let st = p.state.lock();
            for c in &st.commands {
                if c.name.eq_ignore_ascii_case(label)
                    || c.aliases.iter().any(|a| a.eq_ignore_ascii_case(label))
                {
                    return Some(Found {
                        plugin: p.clone(),
                        run: c.run.clone(),
                        suggest: c.suggest.clone(),
                        permission: c.permission.clone(),
                    });
                }
            }
        }
        None
    }

    /// Names (with aliases) of plugin commands this player may use.
    pub fn command_names(&self, _info: &PlayerInfo, allowed: impl Fn(&str) -> bool) -> Vec<String> {
        let mut out = Vec::new();
        for p in self.each() {
            for c in &p.state.lock().commands {
                if c.permission.as_deref().is_none_or(&allowed) {
                    out.push(c.name.clone());
                    out.extend(c.aliases.iter().cloned());
                }
            }
        }
        out
    }

    /// Run a plugin command. `None` if no plugin has it. `player = None` is the console.
    pub fn run_command(
        &self,
        proxy: &Proxy,
        label: &str,
        player: Option<&PlayerHandle>,
        args: &[String],
    ) -> Option<bool> {
        let Found {
            plugin: p,
            run,
            permission: perm,
            ..
        } = self.find_command(label)?;
        if let (Some(perm), Some(pl)) = (&perm, player) {
            if !proxy.has_permission(&pl.info, perm) {
                return Some(false);
            }
        }
        let r = (|| {
            let sender = match player {
                Some(pl) => player_value(&p.lua, &pl.info, pl.server())?,
                None => console_value(&p.lua)?,
            };
            run.call::<()>((sender, args.to_vec()))
        })();
        if let Err(e) = r {
            tracing::warn!("[{}] error in /{label}: {e}", p.name);
        }
        Some(true)
    }

    /// Tab completion for a plugin command.
    pub fn complete(
        &self,
        label: &str,
        player: &PlayerHandle,
        args: &[String],
    ) -> Option<Vec<String>> {
        let Found {
            plugin: p, suggest, ..
        } = self.find_command(label)?;
        let Some(suggest) = suggest else {
            return Some(vec![]);
        };
        let r = (|| {
            let sender = player_value(&p.lua, &player.info, player.server())?;
            suggest.call::<Vec<String>>((sender, args.to_vec()))
        })();
        match r {
            Ok(v) => Some(v),
            Err(e) => {
                tracing::warn!("[{}] error suggesting /{label}: {e}", p.name);
                Some(vec![])
            }
        }
    }
}

use mlua::IntoLuaMulti;

/// The `lilac` table plugins use.
mod api {
    use super::*;

    fn proxy(w: &Weak<Proxy>) -> mlua::Result<Arc<Proxy>> {
        w.upgrade()
            .ok_or_else(|| mlua::Error::runtime("the proxy is shutting down"))
    }

    pub fn install(
        lua: &Lua,
        name: &str,
        dir: &Path,
        state: Arc<Mutex<State>>,
        weak: Weak<Proxy>,
    ) -> mlua::Result<()> {
        let lilac = lua.create_table()?;
        lilac.set("version", env!("CARGO_PKG_VERSION"))?;
        lilac.set("plugin", name)?;

        let st = state.clone();
        lilac.set(
            "on",
            lua.create_function(move |_, (event, f): (String, Function)| {
                const EVENTS: &[&str] = &[
                    "join", "leave", "switch", "kick", "login", "ping", "chat", "command",
                ];
                if !EVENTS.contains(&event.as_str()) {
                    return Err(mlua::Error::runtime(format!(
                        "unknown event \"{event}\"; known: {}",
                        EVENTS.join(", ")
                    )));
                }
                st.lock().handlers.entry(event).or_default().push(f);
                Ok(())
            })?,
        )?;

        let st = state.clone();
        lilac.set(
            "command",
            lua.create_function(move |_, t: Table| {
                let name: String = t.get("name")?;
                let run: Function = t.get("run")?;
                let aliases: Option<Vec<String>> = t.get("aliases")?;
                let permission: Option<String> = t.get("permission")?;
                let suggest: Option<Function> = t.get("suggest")?;
                st.lock().commands.push(Command {
                    name: name.to_ascii_lowercase(),
                    aliases: aliases
                        .unwrap_or_default()
                        .into_iter()
                        .map(|a| a.to_ascii_lowercase())
                        .collect(),
                    permission,
                    run,
                    suggest,
                });
                Ok(())
            })?,
        )?;

        let plugin_name = name.to_string();
        lilac.set(
            "log",
            lua.create_function(move |_, msg: String| {
                tracing::info!("[{plugin_name}] {msg}");
                Ok(())
            })?,
        )?;
        let plugin_name = name.to_string();
        lilac.set(
            "warn",
            lua.create_function(move |_, msg: String| {
                tracing::warn!("[{plugin_name}] {msg}");
                Ok(())
            })?,
        )?;

        // config(defaults): plugins/<name>.yml merged over the defaults, written back with new keys.
        let cfg_path = dir.join(format!("{name}.yml"));
        lilac.set(
            "config",
            lua.create_function(move |lua, defaults: Value| {
                let defaults: serde_json::Value = lua.from_value(defaults)?;
                let mut merged = defaults.clone();
                if let Ok(text) = std::fs::read_to_string(&cfg_path) {
                    match serde_yaml::from_str::<serde_json::Value>(&text) {
                        Ok(user) => merge_json(&mut merged, user),
                        Err(e) => tracing::warn!("{} is not valid YAML: {e}", cfg_path.display()),
                    }
                }
                if let Ok(text) = serde_yaml::to_string(&merged) {
                    let _ = std::fs::write(&cfg_path, text);
                }
                lua.to_value(&merged)
            })?,
        )?;

        // load()/save(table): plugin data kept as JSON in plugins/data/<name>.json.
        let data_path = dir.join("data").join(format!("{name}.json"));
        let p2 = data_path.clone();
        lilac.set(
            "load",
            lua.create_function(move |lua, ()| {
                let v: serde_json::Value = std::fs::read_to_string(&p2)
                    .ok()
                    .and_then(|t| serde_json::from_str(&t).ok())
                    .unwrap_or_else(|| serde_json::json!({}));
                lua.to_value(&v)
            })?,
        )?;
        lilac.set(
            "save",
            lua.create_function(move |lua, v: Value| {
                let v: serde_json::Value = lua.from_value(v)?;
                if let Some(parent) = data_path.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                std::fs::write(
                    &data_path,
                    serde_json::to_string_pretty(&v).unwrap_or_default(),
                )
                .map_err(mlua::Error::external)
            })?,
        )?;

        let w = weak.clone();
        lilac.set(
            "players",
            lua.create_function(move |lua, ()| {
                let p = proxy(&w)?;
                let mut v = Vec::new();
                for pl in p.players.iter() {
                    v.push(player_value(lua, &pl.info, pl.server())?);
                }
                Ok(v)
            })?,
        )?;
        let w = weak.clone();
        lilac.set(
            "player",
            lua.create_function(move |lua, name: String| {
                let p = proxy(&w)?;
                match p.find_player(&name) {
                    Some(pl) => player_value(lua, &pl.info, pl.server()),
                    None => Ok(Value::Nil),
                }
            })?,
        )?;
        let w = weak.clone();
        lilac.set(
            "servers",
            lua.create_function(move |_, ()| {
                Ok(proxy(&w)?
                    .config()
                    .servers
                    .keys()
                    .cloned()
                    .collect::<Vec<_>>())
            })?,
        )?;
        let w = weak.clone();
        lilac.set(
            "server_players",
            lua.create_function(move |_, server: String| Ok(proxy(&w)?.players_on(&server)))?,
        )?;
        let w = weak.clone();
        lilac.set(
            "online",
            lua.create_function(move |_, ()| Ok(proxy(&w)?.players.len()))?,
        )?;

        let w = weak.clone();
        lilac.set(
            "message",
            lua.create_function(move |_, (name, text): (String, String)| {
                if name == "CONSOLE" {
                    println!("{}", minimessage::strip(&text));
                    return Ok(true);
                }
                let p = proxy(&w)?;
                Ok(match p.find_player(&name) {
                    Some(pl) => {
                        pl.send(SessionCmd::Message(minimessage::parse(&text)));
                        true
                    }
                    None => false,
                })
            })?,
        )?;
        let w = weak.clone();
        lilac.set(
            "broadcast",
            lua.create_function(move |_, (text, perm): (String, Option<String>)| {
                let p = proxy(&w)?;
                let msg = minimessage::parse(&text);
                for pl in p.players.iter() {
                    if perm
                        .as_deref()
                        .is_none_or(|perm| p.has_permission(&pl.info, perm))
                    {
                        pl.send(SessionCmd::Message(msg.clone()));
                    }
                }
                Ok(())
            })?,
        )?;
        let w = weak.clone();
        lilac.set(
            "kick",
            lua.create_function(move |_, (name, text): (String, Option<String>)| {
                let p = proxy(&w)?;
                Ok(match p.find_player(&name) {
                    Some(pl) => {
                        pl.send(SessionCmd::Kick(minimessage::parse(
                            &text.unwrap_or_else(|| "<red>Kicked.".into()),
                        )));
                        true
                    }
                    None => false,
                })
            })?,
        )?;
        let w = weak.clone();
        lilac.set(
            "connect",
            lua.create_function(move |_, (name, server): (String, String)| {
                let p = proxy(&w)?;
                if !p.config().servers.contains_key(&server) {
                    return Ok(false);
                }
                Ok(match p.find_player(&name) {
                    Some(pl) => {
                        pl.send(SessionCmd::Connect(server));
                        true
                    }
                    None => false,
                })
            })?,
        )?;
        let w = weak.clone();
        lilac.set(
            "has_permission",
            lua.create_function(move |_, (who, perm): (Value, String)| {
                let p = proxy(&w)?;
                let (name, uuid) = match who {
                    Value::Table(t) => {
                        if t.get::<Option<bool>>("console")?.unwrap_or(false) {
                            return Ok(true);
                        }
                        (t.get::<String>("name")?, t.get::<Option<String>>("uuid")?)
                    }
                    Value::String(s) => (s.to_str()?.to_string(), None),
                    _ => {
                        return Err(mlua::Error::runtime(
                            "has_permission(player or name, permission)",
                        ))
                    }
                };
                if name == "CONSOLE" {
                    return Ok(true);
                }
                let uuid = uuid
                    .or_else(|| p.find_player(&name).map(|pl| pl.info.uuid.to_string()))
                    .unwrap_or_default();
                Ok(p.permitted(&name, &uuid, &perm))
            })?,
        )?;
        lilac.set(
            "strip",
            lua.create_function(|_, text: String| Ok(minimessage::strip(&text)))?,
        )?;
        lilac.set(
            "escape",
            lua.create_function(|_, text: String| Ok(crate::proxy::escape(&text)))?,
        )?;
        lilac.set(
            "time",
            lua.create_function(|_, ()| {
                Ok(std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs_f64())
            })?,
        )?;

        // Timers.
        for (fname, repeat) in [("every", true), ("after", false)] {
            let st = state.clone();
            lilac.set(
                fname,
                lua.create_function(move |_, (seconds, f): (f64, Function)| {
                    let secs = seconds.max(0.05);
                    let mut s = st.lock();
                    s.next_timer += 1;
                    let id = s.next_timer;
                    let st2 = st.clone();
                    let task = tokio::spawn(async move {
                        let period = Duration::from_secs_f64(secs);
                        loop {
                            tokio::time::sleep(period).await;
                            if let Err(e) = f.call::<()>(()) {
                                tracing::warn!("timer error: {e}");
                            }
                            if !repeat {
                                st2.lock().timers.remove(&id);
                                break;
                            }
                        }
                    });
                    s.timers.insert(id, task.abort_handle());
                    Ok(id)
                })?,
            )?;
        }
        let st = state.clone();
        lilac.set(
            "cancel",
            lua.create_function(move |_, id: u64| {
                if let Some(t) = st.lock().timers.remove(&id) {
                    t.abort();
                }
                Ok(())
            })?,
        )?;

        // Fire-and-forget POST with a JSON body (for webhooks the plugin's config names).
        let w = weak.clone();
        lilac.set(
            "http_post",
            lua.create_function(move |lua, (url, body): (String, Value)| {
                let p = proxy(&w)?;
                let body: serde_json::Value = lua.from_value(body)?;
                let http = p.http.clone();
                tokio::spawn(async move {
                    if let Err(e) = http
                        .post(&url)
                        .json(&body)
                        .send()
                        .await
                        .and_then(|r| r.error_for_status())
                    {
                        tracing::warn!("http_post failed: {e}");
                    }
                });
                Ok(())
            })?,
        )?;

        lua.globals().set("lilac", lilac)?;
        Ok(())
    }

    fn merge_json(base: &mut serde_json::Value, over: serde_json::Value) {
        match (base, over) {
            (serde_json::Value::Object(b), serde_json::Value::Object(o)) => {
                for (k, v) in o {
                    match b.get_mut(&k) {
                        Some(existing) if existing.is_object() && v.is_object() => {
                            merge_json(existing, v)
                        }
                        _ => {
                            b.insert(k, v);
                        }
                    }
                }
            }
            (b, o) => *b = o,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::mpsc;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("lilac-plugins-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn player(name: &str) -> PlayerHandle {
        let (tx, _rx) = mpsc::unbounded_channel();
        PlayerHandle {
            info: PlayerInfo {
                name: name.into(),
                uuid: uuid::Uuid::nil(),
                ip: "127.0.0.1".parse().unwrap(),
                version: 47,
                host: "localhost".into(),
                host_suffix: String::new(),
                properties: vec![],
            },
            server: RwLock::new(Some("lobby".into())),
            tx,
        }
    }

    #[tokio::test]
    async fn bundled_plugins_load_cleanly() {
        let d = dir("bundled");
        let host = PluginHost::new(d.clone(), Weak::new());
        host.load_all();
        let mut names = host.names();
        names.sort();
        assert_eq!(
            names,
            [
                "announcer",
                "chatguard",
                "discordlog",
                "hub",
                "maintenance",
                "messages",
                "staffchat"
            ]
        );
        // Their config files were written with the defaults.
        let yml = std::fs::read_to_string(d.join("maintenance.yml")).unwrap();
        assert!(yml.contains("lilac.maintenance.bypass"));
        let p = player("Steve");
        let cmds = host.command_names(&p.info, |_| true);
        for c in [
            "maintenance",
            "hub",
            "lobby",
            "staffchat",
            "sc",
            "msg",
            "r",
            "find",
            "socialspy",
            "ignore",
        ] {
            assert!(cmds.iter().any(|n| n == c), "missing /{c}: {cmds:?}");
        }
        // Without permissions only the open commands show.
        let open = host.command_names(&p.info, |_| false);
        assert!(open.iter().any(|n| n == "msg") && !open.iter().any(|n| n == "maintenance"));
        assert_eq!(
            host.complete("maintenance", &p, &["o".into()]).unwrap(),
            ["on", "off", "add", "remove", "list"]
        );
        let _ = std::fs::remove_dir_all(d);
    }

    #[tokio::test]
    async fn events_commands_config_and_data() {
        let d = dir("api");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("test.yml"), "word: banana\nnested:\n  b: 5\n").unwrap();
        std::fs::write(
            d.join("test.lua"),
            r#"
            local cfg = lilac.config({ word = "apple", nested = { a = 1, b = 2 } })
            assert(cfg.word == "banana" and cfg.nested.a == 1 and cfg.nested.b == 5)
            local data = lilac.load()
            data.count = (data.count or 0) + 1
            lilac.save(data)
            lilac.on("chat", function(p, msg) if msg:find(cfg.word) then return false end end)
            lilac.on("login", function(p) if p.name == "Banned" then return "<red>no" end end)
            lilac.on("ping", function(ping) ping.motd = "hi " .. ping.ip; ping.online = 42; return ping end)
            ran = 0
            lilac.command({ name = "Test", aliases = {"t"}, run = function(s, args) ran = #args end,
                suggest = function(s, args) return { "x" .. args[1] } end })
            "#,
        )
        .unwrap();
        let host = PluginHost::new(d.clone(), Weak::new());
        host.load_all();
        let p = player("Alex");
        assert!(!host.on_chat("chat", &p, "i like banana"));
        assert!(host.on_chat("chat", &p, "i like pears"));
        assert_eq!(
            host.on_login("Banned", "", "1.2.3.4".parse().unwrap(), 47)
                .as_deref(),
            Some("<red>no")
        );
        assert_eq!(
            host.on_login("Alex", "", "1.2.3.4".parse().unwrap(), 47),
            None
        );
        let mut ping = PingInfo {
            ip: "9.9.9.9".into(),
            version: 47,
            motd: "x".into(),
            version_name: "L".into(),
            online: 1,
            max: 10,
        };
        host.on_ping(&mut ping);
        assert_eq!(
            (ping.motd.as_str(), ping.online, ping.max),
            ("hi 9.9.9.9", 42, 10)
        );
        assert_eq!(host.complete("T", &p, &["y".into()]).unwrap(), ["xy"]);
        assert!(host.complete("nope", &p, &[]).is_none());
        let data = std::fs::read_to_string(d.join("data/test.json")).unwrap();
        assert!(data.contains("\"count\": 1"), "{data}");
        // Reloading runs the plugin again with its saved data.
        host.reload();
        let data = std::fs::read_to_string(d.join("data/test.json")).unwrap();
        assert!(data.contains("\"count\": 2"), "{data}");
        let _ = std::fs::remove_dir_all(d);
    }

    #[tokio::test]
    async fn a_broken_plugin_does_not_stop_the_others() {
        let d = dir("broken");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("a.lua"), "this is not lua").unwrap();
        std::fs::write(
            d.join("b.lua"),
            "lilac.on('chat', function() error('boom') end)",
        )
        .unwrap();
        std::fs::write(
            d.join("c.lua"),
            "lilac.on('chat', function() return false end)",
        )
        .unwrap();
        let host = PluginHost::new(d.clone(), Weak::new());
        host.load_all();
        assert_eq!(host.names(), ["b", "c"]);
        assert!(!host.on_chat("chat", &player("x"), "hello"));
        let _ = std::fs::remove_dir_all(d);
    }
}
