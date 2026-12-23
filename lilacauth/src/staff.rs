//! Commands for staff and the console. They work on players who are offline too.

use crate::config::Settings;
use crate::profile::Profile;
use crate::{hash, Auth, Online, UniqueIds};
use lilac_plugin::prelude::*;
use std::rc::Rc;
use uuid::Uuid;

pub const STAFF: &[&str] = &[
    "forceLogin",
    "forceRegister",
    "forceUnregister",
    "forceChangePassword",
    "forcePremium",
    "forceCracked",
    "lilacReload",
];

/// `None` for commands everyone may use.
pub fn permission(command: &str) -> Option<String> {
    let name = STAFF.iter().find(|c| c.eq_ignore_ascii_case(command))?;
    let name = if *name == "lilacReload" {
        "reload"
    } else {
        name
    };
    Some(format!("lilacauth.command.{name}"))
}

/// Like [`permission`], for commands that take a player.
pub fn permission_of(command: &str) -> Option<String> {
    permission(command).filter(|p| !p.ends_with(".reload"))
}

/// Whom a command is about.
struct Target {
    /// Set if they are on the proxy right now.
    online: Option<Rc<Online>>,
    profile: Profile,
}

impl Auth {
    pub(crate) async fn staff_command(&self, call: &CommandCall) -> Result<()> {
        if call.name.eq_ignore_ascii_case("lilacReload") {
            return self.reload(call);
        }
        let name = call.args.first().map(String::as_str).unwrap_or_default();
        let target = if name.is_empty() {
            None
        } else {
            self.find(name).await?
        };
        if let (Some(t), Some(_)) = (&target, call.sender.player()) {
            let id = t.profile.id.to_string();
            let s = self.settings();
            if s.protected.iter().any(|p| p.eq_ignore_ascii_case(&id)) {
                self.answer(call, "forceForbiddenProtectedAccount");
                return Ok(());
            }
        }
        let answer = match call.name.to_ascii_lowercase().as_str() {
            "forcelogin" => self.force_login(call, target).await?,
            "forceregister" => self.force_register(call, target).await?,
            "forceunregister" => self.force_unregister(call, target).await?,
            "forcechangepassword" => self.force_change_password(call, target).await?,
            "forcepremium" => self.force_premium(call, target).await?,
            "forcecracked" => self.force_cracked(call, target).await?,
            _ => return Ok(()),
        };
        self.answer(call, answer);
        if answer.contains("Success") {
            let by = call.sender.player().map_or("CONSOLE", |p| &p.name);
            log::info(format!("{by} used /{} on {name}", call.name));
        }
        Ok(())
    }

    fn answer(&self, call: &CommandCall, key: &str) {
        call.sender.reply(&self.settings().message(key, &[]));
    }

    fn reload(&self, call: &CommandCall) -> Result<()> {
        match Settings::load() {
            Ok(s) => {
                *self.settings.borrow_mut() = Rc::new(s);
                call.sender.reply(
                    "<green>Reloaded LilacAuth's files. New command names need <white>/lilac plugins reload</white>.",
                );
            }
            Err(e) => call.sender.reply(&format!(
                "<red>Nothing changed: {}",
                proxy::escape(&e.to_string())
            )),
        }
        Ok(())
    }

    /// By name or UUID.
    async fn find(&self, who: &str) -> Result<Option<Target>> {
        let found = proxy::find_player(who).and_then(|p| self.online(&p));
        if let Some(online) = found {
            let profile = online.profile.borrow().clone();
            return Ok(Some(Target {
                online: Some(online),
                profile,
            }));
        }
        let profile = match Uuid::parse_str(who) {
            Ok(id) => self.profiles.by_id(&id).await?,
            Err(_) => self.profiles.by_nickname(who).await?,
        };
        Ok(profile.map(|profile| Target {
            online: None,
            profile,
        }))
    }

    async fn save_target(&self, mut t: Target) -> Result<()> {
        self.profiles.save(&mut t.profile).await?;
        if let Some(o) = &t.online {
            *o.profile.borrow_mut() = t.profile;
        }
        Ok(())
    }

    async fn force_login(&self, call: &CommandCall, t: Option<Target>) -> Result<&'static str> {
        if call.args.len() != 1 {
            return Ok("forceLoginErrorUsage");
        }
        let Some(t) = t else {
            return Ok("forceLoginErrorUserNotExist");
        };
        let p = &t.profile;
        if p.is_bedrock() {
            return Ok("forceLoginErrorUserBedrock");
        } else if p.is_premium() {
            return Ok("forceLoginErrorUserPremium");
        }
        let Some(online) = t.online else {
            return Ok("forceLoginErrorUserNotOnline");
        };
        if !p.is_registered() {
            return Ok("forceLoginErrorUserNotRegistered");
        } else if online.logged.get() {
            return Ok("forceLoginErrorUserAlreadyLogged");
        }
        self.start_playing(&online);
        self.let_in(&online, "loginSuccessLogged");
        self.save(&online).await;
        self.go_on(&online).await;
        Ok("forceLoginSuccessLogged")
    }

    async fn force_register(&self, call: &CommandCall, t: Option<Target>) -> Result<&'static str> {
        if call.args.len() != 2 {
            return Ok("forceRegisterErrorUsage");
        }
        let Some(mut t) = t else {
            return Ok("forceRegisterErrorUserNotExist");
        };
        if t.profile.is_bedrock() {
            return Ok("forceRegisterErrorUserBedrock");
        } else if t.profile.is_premium() {
            return Ok("forceRegisterErrorUserPremium");
        } else if t.profile.is_registered() {
            return Ok("forceRegisterErrorUserAlreadyRegistered");
        }
        t.profile.password = Some(hash::hash(self.settings().algorithm, &call.args[1]).await?);
        let online = t.online.clone();
        self.save_target(t).await?;
        if let Some(online) = online {
            self.start_playing(&online);
            self.let_in(&online, "registerSuccessRegistered");
            self.save(&online).await;
            self.go_on(&online).await;
        }
        Ok("forceRegisterSuccessRegistered")
    }

    async fn force_unregister(
        &self,
        call: &CommandCall,
        t: Option<Target>,
    ) -> Result<&'static str> {
        if call.args.len() != 1 {
            return Ok("forceUnregisterErrorUsage");
        }
        let Some(mut t) = t else {
            return Ok("forceUnregisterErrorUserNotExist");
        };
        if t.profile.is_bedrock() {
            return Ok("forceUnregisterErrorUserBedrock");
        } else if t.profile.is_premium() {
            return Ok("forceUnregisterErrorUserPremium");
        } else if !t.profile.is_registered() {
            return Ok("forceUnregisterErrorUserNotRegistered");
        }
        t.profile.unregister();
        let online = t.online.clone();
        self.save_target(t).await?;
        if let Some(online) = online {
            online.logged.set(false);
            self.kick(&online, "unregisterSuccessUnregistered");
        }
        Ok("forceUnregisterSuccessUnregistered")
    }

    async fn force_change_password(
        &self,
        call: &CommandCall,
        t: Option<Target>,
    ) -> Result<&'static str> {
        if call.args.len() != 2 {
            return Ok("forceChangePasswordErrorUsage");
        }
        let Some(mut t) = t else {
            return Ok("forceChangePasswordErrorUserNotExist");
        };
        if !t.profile.is_registered() {
            return Ok("forceChangePasswordErrorUserNotRegistered");
        } else if t.profile.password.is_none() {
            return Ok("forceChangePasswordErrorUserHasNotPassword");
        }
        t.profile.password = Some(hash::hash(self.settings().algorithm, &call.args[1]).await?);
        // Whoever knew the old password is not let in by a session any more.
        t.profile.session_expires = None;
        let online = t.online.clone();
        self.save_target(t).await?;
        if let Some(online) = online {
            self.tell(&online, "changePasswordSuccessPasswordChanged");
        }
        Ok("forceChangePasswordSuccessPasswordChanged")
    }

    async fn force_premium(&self, call: &CommandCall, t: Option<Target>) -> Result<&'static str> {
        if self.settings().unique_ids == UniqueIds::Real {
            return Ok("forcePremiumErrorFeatureDisabled");
        }
        if call.args.len() != 1 {
            return Ok("forcePremiumErrorUsage");
        }
        let Some(mut t) = t else {
            return Ok("forcePremiumErrorUserNotExist");
        };
        if t.profile.is_bedrock() {
            return Ok("forcePremiumErrorUserBedrock");
        } else if t.profile.is_premium() {
            return Ok("forcePremiumErrorUserAlreadyPremium");
        } else if !t.profile.is_registered() {
            return Ok("forcePremiumErrorUserNotRegistered");
        } else if t.profile.has_totp() {
            return Ok("forcePremiumErrorSecondFactorActivated");
        }
        let name = t.profile.nickname.clone().unwrap_or_default();
        let id = match self.mojang.find(&name).await {
            Ok(Some(id)) => id,
            Ok(None) => return Ok("forcePremiumErrorUserNotPremium"),
            Err(_) => return Ok("forcePremiumErrorServersDown"),
        };
        if self.profiles.by_premium_id(&id).await?.is_some() {
            return Ok("forcePremiumErrorUserAlreadyExists");
        }
        t.profile.premium_id = Some(id);
        t.profile.session_expires = None;
        let online = t.online.clone();
        self.save_target(t).await?;
        if let Some(online) = online {
            self.kick(&online, "premiumSuccessPremiumTurnedOn");
        }
        Ok("forcePremiumSuccessPremiumTurnedOn")
    }

    async fn force_cracked(&self, call: &CommandCall, t: Option<Target>) -> Result<&'static str> {
        if self.settings().unique_ids == UniqueIds::Real {
            return Ok("forceCrackedErrorFeatureDisabled");
        }
        if call.args.len() != 1 {
            return Ok("forceCrackedErrorUsage");
        }
        let Some(mut t) = t else {
            return Ok("forceCrackedErrorUserNotExist");
        };
        if t.profile.is_bedrock() {
            return Ok("forceCrackedErrorUserBedrock");
        } else if !t.profile.is_premium() {
            return Ok("forceCrackedUserAlreadyCracked");
        } else if t.profile.password.is_none() {
            return Ok("forceCrackedUserHasNotPassword");
        }
        t.profile.premium_id = None;
        t.profile.session_expires = None;
        let online = t.online.clone();
        self.save_target(t).await?;
        if let Some(online) = online {
            self.kick(&online, "crackedSuccessCrackedTurnedOn");
        }
        Ok("forceCrackedSuccessCrackedTurnedOn")
    }
}
