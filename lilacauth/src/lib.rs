//! LilacAuth for the Lilac proxy.
//!
//! Players with a paid account are checked with Mojang; everyone else registers
//! a password and logs in with it. Until then they stay on a limbo server and
//! can use only a few commands. This is LilacAuth (Java) in Rust: the same
//! configuration, messages, database and messages to the Paper side.

mod commands;
mod config;
mod hash;
mod mojang;
mod profile;
mod staff;
mod totp;

use config::{Settings, UniqueIds};
use lilac_plugin::prelude::*;
use lilac_plugin::Title;
use mojang::Mojang;
use profile::{Profile, Profiles};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

/// LilacAuth on the Paper servers listens here.
const CHANNEL: &str = "lilacauth:state";
/// Guards answer before anything else looks at an event.
const FIRST: i32 = 1000;

struct LilacAuth {
    /// `None` while the configuration or the database does not work. Nobody
    /// gets in until it does.
    auth: RefCell<Option<Rc<Auth>>>,
}

pub(crate) struct Auth {
    settings: RefCell<Rc<Settings>>,
    profiles: Profiles,
    mojang: Mojang,
    /// Between `pre_login` and `login`, by name and address.
    pending: RefCell<HashMap<(String, String), Pending>>,
    /// Players on the proxy, by UUID and address: a second connection that
    /// claims the same account never shares the first one's state.
    online: RefCell<HashMap<(String, String), Rc<Online>>>,
    /// Wrong passwords by address.
    tries: RefCell<HashMap<String, (u32, Instant)>>,
    /// Who tried a paid account's name and failed the check with Mojang, by name and address.
    second_logins: RefCell<HashMap<(String, String), Instant>>,
}

struct Pending {
    /// `None`: made after the check with Mojang (`secondLoginCracked`).
    profile: Option<Profile>,
    at: Instant,
}

pub(crate) struct Online {
    pub name: String,
    pub uuid: String,
    pub address: String,
    pub profile: RefCell<Profile>,
    pub logged: Cell<bool>,
    pub captcha: RefCell<String>,
    since: Instant,
    /// When the player has to be logged in. Set once they are in the game.
    deadline: Cell<Option<Instant>>,
    /// Sent back to the server they were on last time.
    redirected: Cell<bool>,
    /// A password is being checked; one at a time.
    pub busy: Cell<bool>,
    /// What `/confirm` does, and until when.
    pub confirm: RefCell<Option<(commands::Risky, Instant)>>,
}

const PENDING_TIME: Duration = Duration::from_secs(60);
const SECOND_LOGIN_TIME: Duration = Duration::from_secs(300);
const RETRY: Duration = Duration::from_secs(15);

impl LilacAuth {
    fn auth(&self) -> Option<Rc<Auth>> {
        self.auth.borrow().clone()
    }

    async fn online(&self, p: &Player) -> Option<(Rc<Auth>, Rc<Online>)> {
        let auth = self.auth()?;
        // Right after a restart the player may be here already.
        if auth.online(p).is_none() && proxy::find_player(&p.uuid).is_some() {
            auth.adopt(p).await;
        }
        let online = auth.online(p)?;
        Some((auth, online))
    }
}

impl Plugin for LilacAuth {
    async fn init(reg: &mut Registration) -> Result<Self> {
        reg.fail_closed().channel(CHANNEL);
        for e in [
            EventKind::PreLogin,
            EventKind::Login,
            EventKind::Joined,
            EventKind::Left,
            EventKind::ChooseServer,
            EventKind::PreConnect,
            EventKind::Connected,
            EventKind::Kicked,
            EventKind::Chat,
            EventKind::PreCommand,
            EventKind::PluginMessage,
        ] {
            reg.on_priority(e, FIRST);
        }
        // An error here would unload the plugin and leave the door open, so
        // load anyway, refuse everyone, and keep trying.
        let auth = match Auth::open().await {
            Ok(a) => Some(Rc::new(a)),
            Err(e) => {
                log::error(format!("LilacAuth does not work, nobody can log in: {e}"));
                None
            }
        };
        let settings = auth.as_ref().map(|a| a.settings());
        for name in commands::PLAYER.iter().chain(staff::STAFF) {
            let aliases = settings.as_ref().map(|s| s.aliases(name));
            let aliases = aliases.unwrap_or_default();
            let aliases: Vec<&str> = aliases.iter().map(String::as_str).collect();
            let permission = staff::permission(name);
            reg.command_with(name, &aliases, permission.as_deref());
        }
        Ok(LilacAuth {
            auth: RefCell::new(auth),
        })
    }

    async fn run(&self) {
        while self.auth().is_none() {
            task::sleep(RETRY).await;
            match Auth::open().await {
                Ok(a) => {
                    log::info("LilacAuth works again");
                    *self.auth.borrow_mut() = Some(Rc::new(a));
                }
                Err(e) => log::error(format!("LilacAuth still does not work: {e}")),
            }
        }
        let auth = self.auth().expect("checked above");
        // After a restart: get to know the players who are already here.
        for p in proxy::players() {
            auth.adopt(&p).await;
        }
        loop {
            task::sleep(Duration::from_secs(1)).await;
            auth.tick();
        }
    }

    async fn pre_login(&self, e: PreLoginEvent) -> PreLogin {
        let Some(auth) = self.auth() else {
            return PreLogin::Deny(String::new());
        };
        let key = (e.name.to_ascii_lowercase(), e.ip.clone());
        // Another login may have made the same account in the meantime; look again.
        let mut decision = auth.decide(&e).await;
        if matches!(&decision, Err(Refusal::Taken)) {
            decision = auth.decide(&e).await;
        }
        match decision {
            Ok((online, profile)) => {
                let pending = Pending {
                    profile,
                    at: Instant::now(),
                };
                auth.pending.borrow_mut().insert(key, pending);
                if online {
                    PreLogin::Online
                } else {
                    PreLogin::Offline
                }
            }
            Err(Refusal::Because(key, name)) => {
                let name = name.unwrap_or(e.name);
                PreLogin::Deny(auth.settings().message(key, &[("%nickname%", &name)]))
            }
            Err(Refusal::Taken) => PreLogin::Deny(
                auth.settings()
                    .message("preLoginErrorUniqueIdCollision", &[]),
            ),
            Err(Refusal::Broken(why)) => {
                log::error(format!("Could not look up {}: {why}", e.name));
                PreLogin::Deny(
                    auth.settings()
                        .message("preLoginErrorUserCannotBeLoaded", &[]),
                )
            }
        }
    }

    async fn login(&self, p: Player) -> Login {
        let Some(auth) = self.auth() else {
            return Login::Deny(String::new());
        };
        match auth.login(&p).await {
            Ok(id) => Login::WithUuid(id.to_string()),
            Err(key) => Login::Deny(auth.settings().message(key, &[("%nickname%", &p.name)])),
        }
    }

    async fn joined(&self, p: Player) {
        if let Some((auth, online)) = self.online(&p).await {
            auth.welcome(&online).await;
        }
    }

    async fn left(&self, p: Player) {
        let Some(auth) = self.auth() else { return };
        let gone = auth.online.borrow_mut().remove(&key(&p));
        if let Some(online) = gone {
            auth.remember_server(&online, p.server).await;
        }
    }

    async fn choose_server(&self, e: ChooseServerEvent) -> Connect {
        let Some((auth, online)) = self.online(&e.player).await else {
            return Connect::Deny(String::new());
        };
        match auth.first_server(&online).await {
            Some(s) => Connect::Server(s),
            None => Connect::Allow,
        }
    }

    async fn pre_connect(&self, e: PreConnectEvent) -> Connect {
        let Some((auth, online)) = self.online(&e.player).await else {
            return Connect::Deny(String::new());
        };
        let s = auth.settings();
        if online.logged.get() || s.limbo.is_empty() || s.limbo.contains(&e.to) {
            Connect::Allow
        } else {
            Connect::Deny(String::new())
        }
    }

    async fn connected(&self, e: ConnectedEvent) {
        let Some((auth, online)) = self.online(&e.player).await else {
            return;
        };
        if online.redirected.take() {
            auth.tell(&online, "lastServerRedirection");
        }
        auth.send_state(&online);
    }

    async fn kicked(&self, e: KickedEvent) -> Kicked {
        let Some((auth, online)) = self.online(&e.player).await else {
            return Kicked::Default;
        };
        let s = auth.settings();
        if online.redirected.take() {
            auth.tell(&online, "lastServerRedirectionError");
        } else if !s.disconnect_redirection {
            return Kicked::Default;
        }
        let names = if online.logged.get() {
            &s.main
        } else {
            &s.limbo
        };
        let others: Vec<String> = names.iter().filter(|n| **n != e.server).cloned().collect();
        pick_server(&others).map_or(Kicked::Default, Kicked::Server)
    }

    async fn chat(&self, p: Player, _: String) -> Verdict {
        match self.online(&p).await {
            Some((_, o)) if o.logged.get() => Verdict::Allow,
            _ => Verdict::Block,
        }
    }

    async fn pre_command(&self, p: Player, command: String) -> Verdict {
        let Some((auth, online)) = self.online(&p).await else {
            return Verdict::Block;
        };
        if online.logged.get() || auth.settings().works_logged_out(&command) {
            Verdict::Allow
        } else {
            Verdict::Block
        }
    }

    /// The channel is between the proxy and its servers: a client that writes
    /// on it is up to something, and the answers are not for clients.
    async fn plugin_message(&self, _: PluginMessageEvent) -> Verdict {
        Verdict::Block
    }

    async fn command(&self, call: CommandCall) {
        let Some(auth) = self.auth() else {
            call.sender.reply("<red>LilacAuth does not work right now.");
            return;
        };
        let staff = staff::STAFF
            .iter()
            .any(|c| c.eq_ignore_ascii_case(&call.name));
        let done = if staff {
            auth.staff_command(&call).await
        } else {
            auth.player_command(&call).await
        };
        if let Err(e) = done {
            log::error(format!("/{} failed: {e}", call.name));
            call.sender
                .reply("<red>Something went wrong. Try again in a moment.");
        }
    }

    async fn suggest(&self, call: CommandCall) -> Vec<String> {
        // Passwords have no suggestions; staff commands take a player first.
        if call.args.len() == 1 && staff::permission_of(&call.name).is_some() {
            return proxy::players().into_iter().map(|p| p.name).collect();
        }
        Vec::new()
    }
}

/// Why someone may not even start to log in.
enum Refusal {
    /// A message key, and the name it is about if that is not the player's.
    Because(&'static str, Option<String>),
    /// The name or UUID was taken just now.
    Taken,
    Broken(String),
}

impl From<db::DbError> for Refusal {
    fn from(e: db::DbError) -> Self {
        if e.is_unique_violation() {
            Refusal::Taken
        } else {
            Refusal::Broken(e.message)
        }
    }
}

type Decision = std::result::Result<(bool, Option<Profile>), Refusal>;

impl Auth {
    async fn open() -> Result<Self> {
        let settings = Settings::load()?;
        let url = settings.profile_server.clone();
        Ok(Self {
            profiles: Profiles::open().await?,
            settings: RefCell::new(Rc::new(settings)),
            mojang: Mojang::new(url),
            pending: RefCell::default(),
            online: RefCell::default(),
            tries: RefCell::default(),
            second_logins: RefCell::default(),
        })
    }

    pub(crate) fn settings(&self) -> Rc<Settings> {
        self.settings.borrow().clone()
    }

    pub(crate) fn online(&self, p: &Player) -> Option<Rc<Online>> {
        self.online.borrow().get(&key(p)).cloned()
    }

    // ------------------------------------------------------------ before the player is in

    /// Whether the account has to be checked with Mojang, and the profile behind the name.
    async fn decide(&self, e: &PreLoginEvent) -> Decision {
        let s = self.settings();
        let because = |key| Err(Refusal::Because(key, None));
        if !s.is_name_allowed(&e.name) {
            return because("preLoginErrorInvalidNickname");
        }
        if proxy::find_player(&e.name).is_some() {
            return because("preLoginErrorAlreadyOnline");
        }
        let known = self.profiles.by_nickname(&e.name).await?;
        if let Some(mut p) = known.clone().filter(|p| !p.is_premium()) {
            if p.is_bedrock() {
                return because("preLoginErrorBedrockUser");
            }
            // The password belongs to the name as it was typed first.
            if p.nickname.as_ref() != Some(&e.name) {
                return Err(Refusal::Because(
                    "preLoginErrorInvalidNicknameCases",
                    p.nickname,
                ));
            }
            let days = s.unregister_after_days;
            let unused = p
                .last_seen
                .is_some_and(|t| t < now() - days * 24 * 3600 * 1000);
            if days > 0 && p.is_registered() && unused {
                log::info(format!("{} was away for {days} days, unregistered", e.name));
                p.unregister();
                self.profiles.save(&mut p).await?;
            }
            return Ok((false, Some(p)));
        }

        let premium_id = match self.mojang.find(&e.name).await {
            Ok(id) => id,
            Err(why) => {
                log::warn(format!("Could not ask Mojang about {}: {why}", e.name));
                return because("preLoginErrorServersDown");
            }
        };
        let owner = match &premium_id {
            Some(id) => self.profiles.by_premium_id(id).await?,
            None => None,
        };
        // The name moved from one paid account to another, or to none.
        if let Some(mut old) = known {
            if owner.as_ref().is_none_or(|o| o.id != old.id) {
                old.nickname = None;
                self.profiles.save(&mut old).await?;
            }
        }
        if let Some(mut p) = owner {
            if p.nickname.as_ref() != Some(&e.name) {
                let before = p.nickname.as_deref();
                if before.is_some_and(|n| proxy::find_player(n).is_some()) {
                    return because("preLoginErrorAlreadyOnline");
                }
                p.nickname = Some(e.name.clone());
                self.profiles.save(&mut p).await?;
            }
            return Ok((true, Some(p)));
        }

        // Nobody has this name here yet.
        let Some(id) = premium_id else {
            if s.register_on_website {
                return because("preLoginErrorRegisterAtWebsite");
            }
            return Ok((false, Some(self.new_offline(&e.name))));
        };
        let claims_it = e.claimed_uuid.as_deref().map(Uuid::parse_str) == Some(Ok(id));
        let new_premium = || {
            let mut p = Profile::new(self.new_premium_id(&e.name, id), &e.name);
            p.premium_id = Some(id);
            p
        };
        if s.detect_premium_ids && claims_it {
            return Ok((true, Some(new_premium())));
        }
        if !s.register_premium {
            if s.register_on_website {
                return because("preLoginErrorRegisterAtWebsite");
            }
            return Ok((false, Some(self.new_offline(&e.name))));
        }
        if s.second_login_cracked && !s.register_on_website {
            // The first try is checked with Mojang. Who fails it and comes back
            // does not have the paid account and registers.
            let key = (e.name.to_ascii_lowercase(), e.ip.clone());
            let before = self.second_logins.borrow_mut().remove(&key);
            if before.is_some_and(|t| t.elapsed() < SECOND_LOGIN_TIME) {
                let mut p = self.new_offline(&e.name);
                self.profiles.save(&mut p).await?;
                return Ok((false, Some(p)));
            }
            self.second_logins.borrow_mut().insert(key, Instant::now());
            return Ok((true, None));
        }
        Ok((true, Some(new_premium())))
    }

    fn new_offline(&self, name: &str) -> Profile {
        let id = match self.settings().unique_ids {
            UniqueIds::Fixed => random_uuid(),
            _ => offline_uuid(name),
        };
        Profile::new(id, name)
    }

    fn new_premium_id(&self, name: &str, premium_id: Uuid) -> Uuid {
        match self.settings().unique_ids {
            UniqueIds::Real => premium_id,
            UniqueIds::Offline => offline_uuid(name),
            UniqueIds::Fixed => random_uuid(),
        }
    }

    /// The account was checked as `decide` asked for. Returns the UUID to play with.
    async fn login(&self, p: &Player) -> std::result::Result<Uuid, &'static str> {
        let who = (p.name.to_ascii_lowercase(), p.ip.clone());
        let pending = self.pending.borrow_mut().remove(&who);
        let Some(pending) = pending.filter(|w| w.at.elapsed() < PENDING_TIME) else {
            return Err("preLoginErrorUserNotLoaded");
        };
        self.second_logins.borrow_mut().remove(&who);
        let mojang_id = Uuid::parse_str(&p.uuid).unwrap_or_default();
        let mut profile = match pending.profile {
            Some(profile) => profile,
            None => {
                let mut new = Profile::new(self.new_premium_id(&p.name, mojang_id), &p.name);
                new.premium_id = Some(mojang_id);
                new
            }
        };
        // Must hold by now; if not, someone is in with a paid account they did not prove.
        if profile.is_premium() && !(p.premium && profile.premium_id == Some(mojang_id)) {
            log::warn(format!("{} did not prove to own the paid account", p.name));
            return Err("preLoginErrorUserNotLoaded");
        }
        let uuid = profile.id.to_string();
        if proxy::find_player(&uuid).is_some() {
            return Err("preLoginErrorAlreadyOnline");
        }
        let logged = profile.is_premium() || profile.has_session(&p.ip, now());
        let mut changed = false;
        if logged {
            profile.seen(&p.ip, now());
            changed = true;
        } else if profile.session_expires.take().is_some() {
            changed = true;
        }
        if changed {
            if let Err(e) = self.profiles.save(&mut profile).await {
                log::error(format!("Could not save {}: {e}", p.name));
                return Err("preLoginErrorUserCannotBeLoaded");
            }
        }
        let id = profile.id;
        self.add(p, uuid, profile, logged);
        Ok(id)
    }

    fn add(&self, p: &Player, uuid: String, profile: Profile, logged: bool) -> Rc<Online> {
        let online = Rc::new(Online {
            name: p.name.clone(),
            uuid: uuid.clone(),
            address: p.ip.clone(),
            profile: RefCell::new(profile),
            logged: Cell::new(logged),
            captcha: RefCell::new(captcha()),
            since: Instant::now(),
            deadline: Cell::new(None),
            redirected: Cell::new(false),
            busy: Cell::new(false),
            confirm: RefCell::new(None),
        });
        self.online
            .borrow_mut()
            .insert((uuid, p.ip.clone()), online.clone());
        online
    }

    /// A player who joined before this plugin (re)started. A session keeps
    /// them logged in; the others log in again, in limbo.
    async fn adopt(&self, p: &Player) {
        if self.online(p).is_some() {
            return;
        }
        let Ok(id) = Uuid::parse_str(&p.uuid) else {
            return;
        };
        let profile = match self.profiles.by_id(&id).await {
            Ok(Some(profile)) => profile,
            Ok(None) => Profile::new(id, &p.name),
            Err(e) => {
                log::error(format!("Could not look up {}: {e}", p.name));
                p.kick(
                    &self
                        .settings()
                        .message("preLoginErrorUserCannotBeLoaded", &[]),
                );
                return;
            }
        };
        // Someone else may have done this while the database answered.
        if self.online(p).is_some() {
            return;
        }
        let logged = (profile.is_premium() && p.premium) || profile.has_session(&p.ip, now());
        let online = self.add(p, p.uuid.clone(), profile, logged);
        if logged {
            return;
        }
        let s = self.settings();
        let here = p.server.clone().unwrap_or_default();
        if !s.limbo.is_empty() && !s.limbo.contains(&here) {
            if let Some(limbo) = pick_server(&s.limbo) {
                p.connect(&limbo);
            }
        }
        self.send_state(&online);
        self.ask_for_password(&online, &s);
    }

    // ------------------------------------------------------------ in the game

    async fn welcome(&self, online: &Rc<Online>) {
        let s = self.settings();
        if !online.logged.get() {
            online.deadline.set(Some(Instant::now() + s.login_time));
        }
        // Some launchers drop titles that come right after joining.
        task::sleep(s.title_delay).await;
        if !self.is_here(online) {
            return;
        }
        if !online.logged.get() {
            self.ask_for_password(online, &s);
        } else if online.profile.borrow().is_premium() {
            self.title(online, "joinSessionPremium");
        } else if online.since.elapsed() < s.title_delay + Duration::from_secs(5) {
            self.title(online, "joinSessionCracked");
        }
    }

    fn ask_for_password(&self, online: &Online, s: &Settings) {
        if online.deadline.get().is_none() {
            online.deadline.set(Some(Instant::now() + s.login_time));
        }
        let p = online.profile.borrow();
        self.title(
            online,
            if !p.is_registered() {
                "joinRequireRegister"
            } else if p.has_totp() {
                "joinRequireSecurityLogin"
            } else {
                "joinRequireLogin"
            },
        );
    }

    /// Whether this is still the player's connection.
    pub(crate) fn is_here(&self, online: &Rc<Online>) -> bool {
        let who = (online.uuid.clone(), online.address.clone());
        self.online
            .borrow()
            .get(&who)
            .is_some_and(|o| Rc::ptr_eq(o, online))
    }

    /// Once a second: countdowns, and forgetting what is over.
    fn tick(&self) {
        let s = self.settings();
        self.pending
            .borrow_mut()
            .retain(|_, p| p.at.elapsed() < PENDING_TIME);
        self.second_logins
            .borrow_mut()
            .retain(|_, t| t.elapsed() < SECOND_LOGIN_TIME);
        self.tries
            .borrow_mut()
            .retain(|_, (_, t)| t.elapsed() < s.ban_time);
        let all: Vec<Rc<Online>> = self.online.borrow().values().cloned().collect();
        for online in all {
            let here = proxy::find_player(&online.uuid).is_some_and(|p| p.ip == online.address);
            if !here {
                // Logged in, but never made it to a server.
                if online.since.elapsed() > PENDING_TIME {
                    let who = (online.uuid.clone(), online.address.clone());
                    self.online.borrow_mut().remove(&who);
                }
                continue;
            }
            if let (false, Some(deadline)) = (online.logged.get(), online.deadline.get()) {
                self.countdown(&online, &s, deadline);
            }
        }
    }

    fn countdown(&self, online: &Online, s: &Settings, deadline: Instant) {
        let registered = online.profile.borrow().is_registered();
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            self.kick(
                online,
                if registered {
                    "loginErrorTimeElapsed"
                } else {
                    "registerErrorTimeElapsed"
                },
            );
            return;
        }
        let seconds = left.as_secs().to_string();
        let captcha = online.captcha.borrow();
        let vars = [
            ("%nickname%", online.name.as_str()),
            ("%time%", &seconds),
            ("%captcha_code%", &captcha),
        ];
        let (bar, action) = if registered {
            ("loginBossBarTimer", "loginActionBarTimer")
        } else {
            ("registerBossBarTimer", "registerActionBarTimer")
        };
        let text = s.message(&format!("{bar}Title"), &vars);
        if !text.is_empty() {
            let bar = BossBar {
                text,
                progress: left.as_secs_f32() / s.login_time.as_secs_f32(),
                color: s.bar_color(&format!("{bar}Color")),
                style: s.bar_style(&format!("{bar}Division")),
            };
            proxy::show_boss_bar(&online.uuid, "timer", &bar);
        }
        let text = s.message(action, &vars);
        if !text.is_empty() {
            proxy::action_bar(&online.uuid, &text);
        }
    }

    /// The player proved who they are.
    pub(crate) fn let_in(&self, online: &Rc<Online>, title: &str) {
        online.logged.set(true);
        online.deadline.set(None);
        proxy::hide_boss_bar(&online.uuid, "timer");
        if !self
            .settings()
            .message("loginActionBarTimer", &[])
            .is_empty()
        {
            proxy::action_bar(&online.uuid, "");
        }
        self.title(online, title);
        self.send_state(online);
    }

    // ------------------------------------------------------------ servers

    async fn first_server(&self, online: &Online) -> Option<String> {
        let s = self.settings();
        if !online.logged.get() {
            return pick_server(&s.limbo);
        }
        match self.last_server(online).await {
            Some(last) => Some(last),
            None => pick_server(&s.main),
        }
    }

    /// Where the player was when they left, once.
    async fn last_server(&self, online: &Online) -> Option<String> {
        if !self.settings().last_server_redirection {
            return None;
        }
        let last = online.profile.borrow_mut().last_server.take()?;
        self.save(online).await;
        let last = pick_server(&[last])?;
        online.redirected.set(true);
        Some(last)
    }

    /// After logging in: from limbo to where the player wants to be.
    pub(crate) async fn go_on(&self, online: &Rc<Online>) {
        let s = self.settings();
        let here = proxy::find_player(&online.uuid).and_then(|p| p.server);
        let target = match self.last_server(online).await {
            Some(last) => Some(last),
            None if here.as_ref().is_some_and(|h| s.main.contains(h)) => None,
            None => pick_server(&s.main),
        };
        if let Some(t) = target.filter(|t| Some(t) != here.as_ref()) {
            proxy::connect(&online.uuid, &t);
        }
    }

    async fn remember_server(&self, online: &Online, server: Option<String>) {
        let s = self.settings();
        let Some(server) = server else { return };
        if s.last_server_redirection
            && online.logged.get()
            && !s.main.contains(&server)
            && !s.limbo.contains(&server)
        {
            online.profile.borrow_mut().last_server = Some(server);
            self.save(online).await;
        }
    }

    /// Tell LilacAuth on the player's server who they are: four strings, the
    /// way Java's `DataOutputStream.writeUTF` writes them.
    pub(crate) fn send_state(&self, online: &Online) {
        let s = self.settings();
        if s.access_token.is_empty() {
            return;
        }
        let p = online.profile.borrow();
        let state = p.state(online.logged.get()).name();
        let mut data = Vec::new();
        for text in [
            s.access_token.as_str(),
            state,
            &online.captcha.borrow(),
            &p.to_json(),
        ] {
            write_utf(&mut data, text);
        }
        proxy::send_plugin_message(&online.uuid, lilac_plugin::Side::Server, CHANNEL, &data);
    }

    // ------------------------------------------------------------ small things

    pub(crate) async fn save(&self, online: &Online) -> bool {
        let mut p = online.profile.borrow().clone();
        match self.profiles.save(&mut p).await {
            Ok(()) => {
                online.profile.borrow_mut().stored = true;
                true
            }
            Err(e) => {
                log::error(format!("Could not save {}: {e}", online.name));
                false
            }
        }
    }

    fn text(&self, online: &Online, key: &str) -> String {
        let captcha = online.captcha.borrow();
        self.settings().message(
            key,
            &[("%nickname%", &online.name), ("%captcha_code%", &captcha)],
        )
    }

    pub(crate) fn tell(&self, online: &Online, key: &str) {
        let text = self.text(online, key);
        if !text.is_empty() {
            proxy::message(&online.uuid, &text);
        }
    }

    pub(crate) fn kick(&self, online: &Online, key: &str) {
        proxy::kick(&online.uuid, &self.text(online, key));
    }

    pub(crate) fn title(&self, online: &Online, key: &str) {
        let s = self.settings();
        let (title, subtitle) = (
            self.text(online, &format!("{key}Title")),
            self.text(online, &format!("{key}SubTitle")),
        );
        if !title.is_empty() || !subtitle.is_empty() {
            let title = Title {
                title,
                subtitle,
                fade_in: s.ticks(&format!("{key}FadeIn")),
                stay: s.ticks(&format!("{key}Stay")),
                fade_out: s.ticks(&format!("{key}FadeOut")),
            };
            proxy::show_title(&online.uuid, &title);
        }
        self.tell(online, &format!("{key}Chat"));
    }

    /// Wrong passwords from this address. Counted before the check, so many
    /// guesses at once don't slip through.
    pub(crate) fn add_try(&self, address: &str) {
        let mut tries = self.tries.borrow_mut();
        let entry = tries
            .entry(address.to_string())
            .or_insert((0, Instant::now()));
        *entry = (entry.0 + 1, Instant::now());
    }

    pub(crate) fn take_try_back(&self, address: &str) {
        if let Some(entry) = self.tries.borrow_mut().get_mut(address) {
            entry.0 = entry.0.saturating_sub(1);
        }
    }

    pub(crate) fn is_banned(&self, address: &str) -> bool {
        let s = self.settings();
        let tries = self.tries.borrow();
        let count = tries
            .get(address)
            .filter(|(_, t)| t.elapsed() < s.ban_time)
            .map_or(0, |(n, _)| *n);
        s.max_tries > 0 && count >= s.max_tries
    }
}

fn key(p: &Player) -> (String, String) {
    (p.uuid.clone(), p.ip.clone())
}

/// One of these servers that exists, at random.
fn pick_server(names: &[String]) -> Option<String> {
    let known: Vec<String> = proxy::servers()
        .into_iter()
        .map(|s| s.name)
        .filter(|n| names.contains(n))
        .collect();
    if known.is_empty() {
        return None;
    }
    let n = u32::from_le_bytes(random_bytes::<4>()) as usize;
    known.get(n % known.len()).cloned()
}

/// Milliseconds since 1970, like in the database.
pub(crate) fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

pub(crate) fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0; N];
    getrandom::fill(&mut b).expect("the system has random numbers");
    b
}

fn random_from(alphabet: &[u8], length: usize) -> String {
    (0..length)
        .map(|_| {
            // 62 and 10 divide 2^32 closely enough.
            let n = u32::from_le_bytes(random_bytes::<4>()) as usize;
            alphabet[n % alphabet.len()] as char
        })
        .collect()
}

pub(crate) fn random_text(length: usize) -> String {
    random_from(
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
        length,
    )
}

fn captcha() -> String {
    random_from(b"0123456789", 6)
}

fn random_uuid() -> Uuid {
    uuid::Builder::from_random_bytes(random_bytes()).into_uuid()
}

/// Java's `UUID.nameUUIDFromBytes("OfflinePlayer:" + name)`.
fn offline_uuid(name: &str) -> Uuid {
    use md5::{Digest, Md5};
    let hash = Md5::digest(format!("OfflinePlayer:{name}"));
    uuid::Builder::from_md5_bytes(hash.into()).into_uuid()
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Compare without giving away where the first difference is.
pub(crate) fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0, |d, (x, y)| d | (x ^ y)) == 0
}

/// Java's modified UTF-8 with a two-byte length in front.
fn write_utf(out: &mut Vec<u8>, text: &str) {
    let mut b = Vec::with_capacity(text.len());
    for unit in text.encode_utf16() {
        match unit {
            1..=0x7F => b.push(unit as u8),
            0 | 0x80..=0x7FF => b.extend([0xC0 | (unit >> 6) as u8, 0x80 | (unit & 0x3F) as u8]),
            _ => b.extend([
                0xE0 | (unit >> 12) as u8,
                0x80 | (unit >> 6 & 0x3F) as u8,
                0x80 | (unit & 0x3F) as u8,
            ]),
        }
    }
    let len = b.len().min(u16::MAX as usize);
    out.extend((len as u16).to_be_bytes());
    out.extend(&b[..len]);
}

lilac_plugin::export!(LilacAuth);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_uuids_match_vanilla() {
        assert_eq!(
            offline_uuid("Notch").to_string(),
            "b50ad385-829d-3141-a216-7e7d7539ba7f"
        );
        assert_ne!(random_uuid(), random_uuid());
    }

    #[test]
    fn java_strings() {
        let mut out = Vec::new();
        write_utf(&mut out, "aă€\0");
        assert_eq!(out, [0, 8, b'a', 0xC4, 0x83, 0xE2, 0x82, 0xAC, 0xC0, 0x80]);
        let mut out = Vec::new();
        write_utf(&mut out, "😀"); // two halves of three bytes each
        assert_eq!(out, [0, 6, 0xED, 0xA0, 0xBD, 0xED, 0xB8, 0x80]);
    }

    #[test]
    fn small_things() {
        assert_eq!(captcha().len(), 6);
        assert!(captcha().bytes().all(|c| c.is_ascii_digit()));
        assert!(same("abc", "abc") && !same("abc", "abd") && !same("abc", "ab"));
        assert_eq!(hex(&[0, 255]), "00ff");
    }
}
