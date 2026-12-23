//! Lua plugins.
//!
//! Every `.lua` file in the plugins folder is a plugin with its own Lua 5.4
//! state. Plugins react to events, add proxy commands, keep a config file and
//! data, and run timers, through the global `lilac` table. See PLUGINS.md.
//!
//! Handlers are coroutines: while one waits (`lilac.sleep`, a query, ...) the
//! others go on.

use super::event::{CommandCall, CommandSpec, Event, EventKind, Outcome, PingInfo, Player, Sender};
use super::services::{db, http, passwords};
use super::{clear_boss_bars, Plugin, Reply, Side};
use crate::proxy::{Proxy, SessionCmd};
use futures_util::future::BoxFuture;
use futures_util::FutureExt;
use lilac_protocol::packets::BossBar;
use lilac_protocol::{minimessage, version};
use mlua::{Function, IntoLuaMulti, Lua, LuaSerdeExt, MultiValue, Table, Value, Variadic};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Weak};
use std::time::Duration;
use uuid::Uuid;

/// Event names for `lilac.on`. `switch` is `connected` without the first server.
const EVENTS: &[(&str, EventKind)] = &[
    ("pre_login", EventKind::PreLogin),
    ("login", EventKind::Login),
    ("join", EventKind::Joined),
    ("leave", EventKind::Left),
    ("choose_server", EventKind::ChooseServer),
    ("pre_connect", EventKind::PreConnect),
    ("connected", EventKind::Connected),
    ("switch", EventKind::Connected),
    ("kick", EventKind::Kicked),
    ("chat", EventKind::Chat),
    ("pre_command", EventKind::PreCommand),
    ("command", EventKind::Command),
    ("ping", EventKind::Ping),
    ("plugin_message", EventKind::PluginMessage),
];

#[derive(Clone)]
struct Handler {
    event: &'static str,
    kind: EventKind,
    priority: i32,
    run: Function,
}

struct Command {
    spec: CommandSpec,
    run: Function,
    suggest: Option<Function>,
}

#[derive(Default)]
struct State {
    handlers: Vec<Handler>,
    commands: Vec<Command>,
    channels: Vec<String>,
    fail_closed: bool,
    timers: HashMap<u64, tokio::task::AbortHandle>,
    next_timer: u64,
}

pub struct LuaPlugin {
    name: String,
    lua: Lua,
    state: Arc<Mutex<State>>,
    proxy: Weak<Proxy>,
}

/// Run a plugin's file. The file itself may wait too, for example for its database.
pub async fn load(
    path: &Path,
    name: &str,
    dir: &Path,
    proxy: Weak<Proxy>,
) -> anyhow::Result<Arc<dyn Plugin>> {
    let src = std::fs::read_to_string(path)?;
    let lua = Lua::new();
    let state = Arc::new(Mutex::new(State::default()));
    api::install(&lua, name, dir, state.clone(), proxy.clone())?;
    let plugin = LuaPlugin {
        name: name.to_string(),
        lua,
        state,
        proxy,
    };
    let chunk = plugin
        .lua
        .load(&src)
        .set_name(format!("@{}", path.display()));
    chunk.exec_async().await?;
    Ok(Arc::new(plugin))
}

impl Drop for LuaPlugin {
    fn drop(&mut self) {
        // Stop the timers and let go of the Lua functions, which point back at
        // this plugin's Lua state, so the state is freed on reload.
        self.clear();
    }
}

impl LuaPlugin {
    fn clear(&self) {
        let old = std::mem::take(&mut *self.state.lock());
        for t in old.timers.values() {
            t.abort();
        }
    }

    fn command_function(&self, name: &str) -> Option<(Function, Option<Function>)> {
        let st = self.state.lock();
        let c = st.commands.iter().find(|c| c.spec.name == name)?;
        Some((c.run.clone(), c.suggest.clone()))
    }
}

impl Plugin for LuaPlugin {
    fn name(&self) -> &str {
        &self.name
    }

    fn handlers(&self, kind: EventKind, channel: Option<&str>) -> Vec<(i32, usize)> {
        let st = self.state.lock();
        if channel.is_some_and(|c| !st.channels.iter().any(|x| x == c)) {
            return Vec::new();
        }
        st.handlers
            .iter()
            .enumerate()
            .filter(|(_, h)| h.kind == kind)
            .map(|(i, h)| (h.priority, i))
            .collect()
    }

    fn commands(&self) -> Vec<CommandSpec> {
        let st = self.state.lock();
        st.commands.iter().map(|c| c.spec.clone()).collect()
    }

    fn channels(&self) -> Vec<String> {
        self.state.lock().channels.clone()
    }

    fn fail_closed(&self) -> bool {
        self.state.lock().fail_closed
    }

    fn event(&self, handler: usize, event: Event) -> Reply<Outcome> {
        let handler = self.state.lock().handlers.get(handler).cloned();
        let lua = self.lua.clone();
        async move {
            let Some(h) = handler else {
                return Err("the plugin was unloaded".to_string());
            };
            if h.event == "switch" && matches!(event, Event::Connected { from: None, .. }) {
                return Ok(Outcome::Pass);
            }
            async {
                let args = arguments(&lua, &event)?;
                let answer: MultiValue = h.run.call_async(args).await?;
                outcome(&lua, h.kind, answer)
            }
            .await
            .map_err(|e: mlua::Error| e.to_string())
        }
        .boxed()
    }

    fn command(&self, call: CommandCall) -> Reply<()> {
        let f = self.command_function(&call.name);
        let lua = self.lua.clone();
        async move {
            let (run, _) = f.ok_or("the plugin was unloaded")?;
            let sender = sender_value(&lua, &call.sender).map_err(|e| e.to_string())?;
            run.call_async::<()>((sender, call.args))
                .await
                .map_err(|e| e.to_string())
        }
        .boxed()
    }

    fn suggest(&self, call: CommandCall) -> Reply<Vec<String>> {
        let f = self.command_function(&call.name);
        let lua = self.lua.clone();
        async move {
            let Some((_, Some(suggest))) = f else {
                return Ok(Vec::new());
            };
            let sender = sender_value(&lua, &call.sender).map_err(|e| e.to_string())?;
            suggest
                .call_async::<Vec<String>>((sender, call.args))
                .await
                .map_err(|e| e.to_string())
        }
        .boxed()
    }

    fn stop(&self) -> BoxFuture<'static, ()> {
        self.clear();
        clear_boss_bars(&self.proxy, &self.name);
        async {}.boxed()
    }
}

// ---------------------------------------------------------------- values

fn player_table(lua: &Lua, p: &Player) -> mlua::Result<Table> {
    let t = lua.create_table()?;
    t.set("name", p.name.clone())?;
    t.set("uuid", p.uuid.to_string())?;
    t.set("ip", p.ip.clone())?;
    t.set("version", p.protocol)?;
    t.set("version_name", p.version_name())?;
    t.set("host", p.host.clone())?;
    t.set("premium", p.premium)?;
    t.set("server", p.server.clone())?;
    Ok(t)
}

fn sender_value(lua: &Lua, sender: &Sender) -> mlua::Result<Table> {
    match sender {
        Sender::Player(p) => player_table(lua, p),
        Sender::Console => {
            let t = lua.create_table()?;
            t.set("name", "CONSOLE")?;
            t.set("console", true)?;
            Ok(t)
        }
    }
}

fn arguments(lua: &Lua, event: &Event) -> mlua::Result<MultiValue> {
    let player = |p: &Player| player_table(lua, p);
    match event {
        Event::PreLogin(e) => {
            let t = lua.create_table()?;
            t.set("name", e.name.clone())?;
            t.set("ip", e.ip.clone())?;
            t.set("version", e.protocol)?;
            t.set("version_name", version::name(e.protocol).unwrap_or("?"))?;
            t.set("host", e.host.clone())?;
            t.set("claimed_uuid", e.claimed_uuid.map(|u| u.to_string()))?;
            t.set("online_mode", e.online_mode)?;
            t.into_lua_multi(lua)
        }
        Event::Login(p) | Event::Joined(p) | Event::Left(p) => player(p)?.into_lua_multi(lua),
        Event::ChooseServer { player: p, server } => {
            (player(p)?, server.clone()).into_lua_multi(lua)
        }
        Event::PreConnect {
            player: p,
            from,
            to,
            ..
        }
        | Event::Connected {
            player: p,
            from,
            to,
        } => (player(p)?, from.clone(), to.clone()).into_lua_multi(lua),
        Event::Kicked {
            player: p,
            server,
            reason,
            ..
        } => (player(p)?, server.clone(), reason.clone()).into_lua_multi(lua),
        Event::Chat { player: p, text }
        | Event::PreCommand { player: p, text }
        | Event::Command { player: p, text } => (player(p)?, text.clone()).into_lua_multi(lua),
        Event::Ping(info) => lua.to_value(info)?.into_lua_multi(lua),
        Event::PluginMessage {
            player: p,
            source,
            channel,
            data,
        } => {
            let source = match source {
                Side::Server => "server",
                Side::Client => "client",
            };
            (
                player(p)?,
                channel.clone(),
                lua.create_string(data)?,
                source,
            )
                .into_lua_multi(lua)
        }
    }
}

/// What a handler returned. See the table in PLUGINS.md.
fn outcome(lua: &Lua, kind: EventKind, answer: MultiValue) -> mlua::Result<Outcome> {
    let mut answer = answer.into_iter();
    let first = answer.next().unwrap_or(Value::Nil);
    if kind == EventKind::Ping {
        return Ok(match first {
            Value::Table(t) => match lua.from_value::<PingInfo>(Value::Table(t)) {
                Ok(p) => Outcome::Ping(p),
                Err(_) => Outcome::Pass,
            },
            _ => Outcome::Pass,
        });
    }
    let text = |v: Option<Value>| match v {
        Some(Value::String(s)) => s.to_string_lossy(),
        _ => String::new(),
    };
    Ok(match (kind, first) {
        // `return false` or `return false, "text for the player"`
        (EventKind::Kicked, Value::Boolean(false)) => Outcome::Pass,
        (_, Value::Boolean(false)) => Outcome::Deny(text(answer.next())),
        (EventKind::PreLogin | EventKind::Login, Value::String(s)) => {
            Outcome::Deny(s.to_string_lossy())
        }
        (EventKind::ChooseServer | EventKind::PreConnect | EventKind::Kicked, Value::Table(t))
            if t.contains_key("server")? =>
        {
            Outcome::Server(t.get("server")?)
        }
        (_, Value::Table(t)) => {
            if let Some(text) = t.get::<Option<String>>("deny")? {
                Outcome::Deny(text)
            } else if let (EventKind::PreLogin, Some(online)) =
                (kind, t.get::<Option<bool>>("online_mode")?)
            {
                if online {
                    Outcome::Online
                } else {
                    Outcome::Offline
                }
            } else if let (EventKind::Login, Some(id)) = (kind, t.get::<Option<String>>("uuid")?) {
                Outcome::Uuid(Uuid::parse_str(&id).map_err(mlua::Error::external)?)
            } else {
                Outcome::Pass
            }
        }
        _ => Outcome::Pass,
    })
}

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
            lua.create_function(
                move |_, (event, run, priority): (String, Function, Option<i32>)| {
                    let Some((event, kind)) = EVENTS.iter().find(|(n, _)| *n == event) else {
                        let known: Vec<&str> = EVENTS.iter().map(|(n, _)| *n).collect();
                        return Err(mlua::Error::runtime(format!(
                            "unknown event \"{event}\"; known: {}",
                            known.join(", ")
                        )));
                    };
                    st.lock().handlers.push(Handler {
                        event,
                        kind: *kind,
                        priority: priority.unwrap_or(0),
                        run,
                    });
                    Ok(())
                },
            )?,
        )?;

        let st = state.clone();
        lilac.set(
            "command",
            lua.create_function(move |_, t: Table| {
                let name: String = t.get("name")?;
                let aliases: Option<Vec<String>> = t.get("aliases")?;
                st.lock().commands.push(Command {
                    spec: CommandSpec {
                        name: name.to_ascii_lowercase(),
                        aliases: aliases
                            .unwrap_or_default()
                            .into_iter()
                            .map(|a| a.to_ascii_lowercase())
                            .collect(),
                        permission: t.get("permission")?,
                    },
                    run: t.get("run")?,
                    suggest: t.get("suggest")?,
                });
                Ok(())
            })?,
        )?;

        let st = state.clone();
        lilac.set(
            "channel",
            lua.create_function(move |_, channel: String| {
                st.lock().channels.push(channel);
                Ok(())
            })?,
        )?;
        let st = state.clone();
        lilac.set(
            "fail_closed",
            lua.create_function(move |_, ()| {
                st.lock().fail_closed = true;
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
                    v.push(player_table(lua, &Player::from(&**pl))?);
                }
                Ok(v)
            })?,
        )?;
        let w = weak.clone();
        lilac.set(
            "player",
            lua.create_function(move |lua, name: String| {
                let p = proxy(&w)?;
                match p.find(&name) {
                    Some(pl) => Ok(Some(player_table(lua, &Player::from(&*pl))?)),
                    None => Ok(None),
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
                Ok(proxy(&w)?.tell(&name, SessionCmd::Message(minimessage::parse(&text))))
            })?,
        )?;
        let w = weak.clone();
        lilac.set(
            "action_bar",
            lua.create_function(move |_, (name, text): (String, String)| {
                Ok(proxy(&w)?.tell(&name, SessionCmd::ActionBar(minimessage::parse(&text))))
            })?,
        )?;
        let w = weak.clone();
        lilac.set(
            "title",
            lua.create_function(move |_, (name, t): (String, Table)| {
                let text = |key: &str| -> mlua::Result<_> {
                    let s: Option<String> = t.get(key)?;
                    Ok(minimessage::parse(&s.unwrap_or_default()))
                };
                let ticks = |key: &str, default: f64| -> mlua::Result<i32> {
                    let secs: Option<f64> = t.get(key)?;
                    Ok((secs.unwrap_or(default).clamp(0.0, 1e6) * 20.0) as i32)
                };
                Ok(proxy(&w)?.tell(
                    &name,
                    SessionCmd::Title {
                        title: text("title")?,
                        subtitle: text("subtitle")?,
                        times: (
                            ticks("fade_in", 0.5)?,
                            ticks("stay", 3.5)?,
                            ticks("fade_out", 1.0)?,
                        ),
                    },
                ))
            })?,
        )?;
        let w = weak.clone();
        let plugin = name.to_string();
        lilac.set(
            "boss_bar",
            lua.create_function(move |_, (name, id, t): (String, String, Table)| {
                let color: Option<String> = t.get("color")?;
                let style: Option<String> = t.get("style")?;
                let pick = |names: &[&str], v: Option<String>| -> mlua::Result<u8> {
                    let Some(v) = v else { return Ok(0) };
                    names
                        .iter()
                        .position(|n| *n == v)
                        .map(|i| i as u8)
                        .ok_or_else(|| {
                            mlua::Error::runtime(format!(
                                "\"{v}\" is not one of {}",
                                names.join(", ")
                            ))
                        })
                };
                let bar = BossBar {
                    text: minimessage::parse(&t.get::<String>("text")?),
                    progress: t
                        .get::<Option<f32>>("progress")?
                        .unwrap_or(1.0)
                        .clamp(0.0, 1.0),
                    color: pick(
                        &["pink", "blue", "red", "green", "yellow", "purple", "white"],
                        color,
                    )?,
                    style: pick(
                        &["solid", "notched6", "notched10", "notched12", "notched20"],
                        style,
                    )?,
                };
                Ok(proxy(&w)?.tell(
                    &name,
                    SessionCmd::BossBar {
                        plugin: plugin.clone(),
                        id,
                        bar: Some(bar),
                    },
                ))
            })?,
        )?;
        let w = weak.clone();
        let plugin = name.to_string();
        lilac.set(
            "hide_boss_bar",
            lua.create_function(move |_, (name, id): (String, String)| {
                Ok(proxy(&w)?.tell(
                    &name,
                    SessionCmd::BossBar {
                        plugin: plugin.clone(),
                        id,
                        bar: None,
                    },
                ))
            })?,
        )?;
        for (fname, to) in [
            ("send_to_server", Side::Server),
            ("send_to_client", Side::Client),
        ] {
            let w = weak.clone();
            lilac.set(
                fname,
                lua.create_function(
                    move |_, (name, channel, data): (String, String, mlua::String)| {
                        Ok(proxy(&w)?.tell(
                            &name,
                            SessionCmd::PluginMessage {
                                to,
                                channel,
                                data: data.as_bytes().to_vec(),
                            },
                        ))
                    },
                )?,
            )?;
        }
        let w = weak.clone();
        lilac.set(
            "broadcast",
            lua.create_function(move |_, (text, perm): (String, Option<String>)| {
                proxy(&w)?.broadcast(&minimessage::parse(&text), perm.as_deref());
                Ok(())
            })?,
        )?;
        let w = weak.clone();
        lilac.set(
            "kick",
            lua.create_function(move |_, (name, text): (String, Option<String>)| {
                let text = text.unwrap_or_else(|| "<red>Kicked.".into());
                Ok(proxy(&w)?.tell(&name, SessionCmd::Kick(minimessage::parse(&text))))
            })?,
        )?;
        let w = weak.clone();
        lilac.set(
            "connect",
            lua.create_function(move |_, (name, server): (String, String)| {
                let p = proxy(&w)?;
                Ok(p.config().servers.contains_key(&server)
                    && p.tell(&name, SessionCmd::Connect(server)))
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
                            if let Err(e) = f.call_async::<()>(()).await {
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

        // These wait without holding up anything else.
        lilac.set(
            "sleep",
            lua.create_async_function(|_, seconds: f64| async move {
                tokio::time::sleep(Duration::from_secs_f64(seconds.clamp(0.0, 1e9))).await;
                Ok(())
            })?,
        )?;
        let w = weak.clone();
        lilac.set(
            "http",
            lua.create_async_function(move |lua, t: Table| {
                let client = proxy(&w).map(|p| p.http.clone());
                async move {
                    let request = http_request(&lua, t)?;
                    match http::send(&client?, request).await {
                        Ok(r) => {
                            let headers = lua.create_table()?;
                            for (k, v) in r.headers {
                                headers.set(k.to_ascii_lowercase(), v)?;
                            }
                            let out = lua.create_table()?;
                            out.set("status", r.status)?;
                            out.set("headers", headers)?;
                            out.set("body", lua.create_string(&r.body)?)?;
                            Ok((Some(out), None))
                        }
                        Err(e) => Ok((None, Some(e))),
                    }
                }
            })?,
        )?;
        lilac.set(
            "json_encode",
            lua.create_function(|lua, v: Value| {
                let v: serde_json::Value = lua.from_value(v)?;
                Ok(v.to_string())
            })?,
        )?;
        lilac.set(
            "json_decode",
            lua.create_function(|lua, text: mlua::String| {
                let v: serde_json::Value =
                    serde_json::from_slice(&text.as_bytes()).map_err(mlua::Error::external)?;
                lua.to_value(&v)
            })?,
        )?;
        lilac.set(
            "hash_password",
            lua.create_async_function(
                |_, (password, algorithm): (String, Option<String>)| async move {
                    let algorithm = match algorithm.as_deref() {
                        None | Some("bcrypt") => passwords::Algorithm::Bcrypt(10),
                        Some("argon2id") => passwords::Algorithm::Argon2id,
                        Some(other) => {
                            return Err(mlua::Error::runtime(format!(
                                "\"{other}\" is not bcrypt or argon2id"
                            )))
                        }
                    };
                    passwords::hash(password, algorithm)
                        .await
                        .map_err(mlua::Error::runtime)
                },
            )?,
        )?;
        lilac.set(
            "verify_password",
            lua.create_async_function(|_, (password, hash): (String, String)| async move {
                passwords::verify(password, hash)
                    .await
                    .map_err(mlua::Error::runtime)
            })?,
        )?;
        let folder = dir.join("data").join(name);
        lilac.set(
            "database",
            lua.create_async_function(move |_, url: String| {
                let folder = folder.clone();
                async move {
                    if url.starts_with("sqlite:") {
                        std::fs::create_dir_all(&folder).map_err(mlua::Error::external)?;
                    }
                    let db = db::Database::open(&url, &folder)
                        .await
                        .map_err(mlua::Error::external)?;
                    Ok(LuaDatabase(db))
                }
            })?,
        )?;

        lua.globals().set("lilac", lilac)?;
        Ok(())
    }

    fn http_request(lua: &Lua, t: Table) -> mlua::Result<http::Request> {
        let mut headers: Vec<(String, String)> = Vec::new();
        if let Some(h) = t.get::<Option<Table>>("headers")? {
            for pair in h.pairs::<String, String>() {
                headers.push(pair?);
            }
        }
        let mut body = t
            .get::<Option<mlua::String>>("body")?
            .map(|b| b.as_bytes().to_vec());
        if let Some(json) = t.get::<Option<Value>>("json")? {
            let json: serde_json::Value = lua.from_value(json)?;
            body = Some(json.to_string().into_bytes());
            headers.push(("content-type".into(), "application/json".into()));
        }
        let method: Option<String> = t.get("method")?;
        let default = if body.is_some() { "POST" } else { "GET" };
        Ok(http::Request {
            method: method.unwrap_or_else(|| default.into()),
            url: t.get("url")?,
            headers,
            body,
            timeout: Duration::from_secs_f64(
                t.get::<Option<f64>>("timeout")?
                    .unwrap_or(10.0)
                    .clamp(0.0, 1e6),
            ),
        })
    }

    struct LuaDatabase(db::Database);

    fn statement(sql: String, params: Variadic<Value>) -> mlua::Result<db::Statement> {
        let params = params
            .into_iter()
            .map(|v| {
                Ok(match v {
                    Value::Nil => db::Value::Null,
                    Value::Boolean(b) => db::Value::Integer(b.into()),
                    Value::Integer(i) => db::Value::Integer(i),
                    Value::Number(n) => db::Value::Real(n),
                    Value::String(s) => match s.to_str() {
                        Ok(t) => db::Value::Text(t.to_string()),
                        Err(_) => db::Value::Blob(s.as_bytes().to_vec()),
                    },
                    other => {
                        return Err(mlua::Error::runtime(format!(
                            "a {} can't go into a database",
                            other.type_name()
                        )))
                    }
                })
            })
            .collect::<mlua::Result<_>>()?;
        Ok(db::Statement { sql, params })
    }

    impl mlua::UserData for LuaDatabase {
        fn add_methods<M: mlua::UserDataMethods<Self>>(methods: &mut M) {
            // query(sql, ...) -> list of rows, each a table by column name
            methods.add_async_method("query", |lua, this, (sql, params)| {
                let db = this.0.clone();
                async move {
                    let rows = db
                        .query(statement(sql, params)?)
                        .await
                        .map_err(mlua::Error::external)?;
                    let out = lua.create_table()?;
                    for row in rows.rows {
                        let t = lua.create_table()?;
                        for (column, value) in rows.columns.iter().zip(row) {
                            let value = match value {
                                db::Value::Null => Value::Nil,
                                db::Value::Integer(i) => Value::Integer(i),
                                db::Value::Real(r) => Value::Number(r),
                                db::Value::Text(s) => Value::String(lua.create_string(s)?),
                                db::Value::Blob(b) => Value::String(lua.create_string(b)?),
                            };
                            t.set(column.as_str(), value)?;
                        }
                        out.push(t)?;
                    }
                    Ok(out)
                }
            });
            // execute(sql, ...) -> number of changed rows
            methods.add_async_method("execute", |_, this, (sql, params)| {
                let db = this.0.clone();
                async move {
                    db.execute(statement(sql, params)?)
                        .await
                        .map_err(mlua::Error::external)
                }
            });
            // transaction({ { sql, ... }, { sql, ... } }) -> all of them or none
            methods.add_async_method("transaction", |_, this, list: Vec<Table>| {
                let db = this.0.clone();
                async move {
                    let mut all = Vec::with_capacity(list.len());
                    for t in list {
                        // `n` counts nils at the end too (table.pack).
                        let n: Option<i64> = t.get("n")?;
                        let n = n.unwrap_or(t.raw_len() as i64);
                        let params = (2..=n)
                            .map(|i| t.get(i))
                            .collect::<mlua::Result<Vec<_>>>()?;
                        all.push(statement(t.get(1)?, params.into_iter().collect())?);
                    }
                    db.transaction(all).await.map_err(mlua::Error::external)
                }
            });
            methods.add_async_method("close", |_, this, ()| {
                let db = this.0.clone();
                async move {
                    db.close().await;
                    Ok(())
                }
            });
        }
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
