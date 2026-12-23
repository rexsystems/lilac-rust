//! What players type.

use crate::config::Problem;
use crate::{hash, now, same, totp, Auth, Online, UniqueIds};
use lilac_plugin::prelude::*;
use std::rc::Rc;
use std::time::{Duration, Instant};

pub const PLAYER: &[&str] = &[
    "login",
    "register",
    "unregister",
    "changePassword",
    "createPassword",
    "premium",
    "cracked",
    "startSession",
    "destroySession",
    "confirm",
];

/// Commands that are hard to undo wait for `/confirm`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Risky {
    Unregister,
    Premium(uuid::Uuid),
    Cracked,
}

const CONFIRM_TIME: Duration = Duration::from_secs(120);

/// Marks the player as busy until it is dropped.
struct Busy(Rc<Online>);

impl Busy {
    fn new(online: &Rc<Online>) -> Option<Self> {
        (!online.busy.replace(true)).then(|| Self(online.clone()))
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        self.0.busy.set(false);
    }
}

impl Auth {
    pub(crate) async fn player_command(&self, call: &CommandCall) -> Result<()> {
        let Some(player) = call.sender.player() else {
            call.sender.reply(&format!(
                "<red>Only players can use this. See also: /force{}",
                call.name
            ));
            return Ok(());
        };
        let Some(online) = self.online(player) else {
            return Ok(());
        };
        // One at a time: whoever fires off a hundred guesses gets one of them checked.
        let Some(_busy) = Busy::new(&online) else {
            return Ok(());
        };
        let args = &call.args;
        // Every path below ends in one message to the player.
        let answer = match call.name.to_ascii_lowercase().as_str() {
            "login" => self.log_in(&online, args).await?,
            "register" => self.register(&online, args).await?,
            "unregister" => self.unregister(&online, args).await?,
            "changepassword" => self.change_password(&online, args).await?,
            "createpassword" => self.create_password(&online, args).await?,
            "premium" => self.premium(&online, args).await?,
            "cracked" => self.cracked(&online, args).await?,
            "startsession" => self.start_session(&online, args).await?,
            "destroysession" => self.destroy_session(&online, args).await?,
            "confirm" => {
                let waiting = online.confirm.take();
                match waiting.filter(|(_, until)| Instant::now() < *until) {
                    Some((what, _)) => self.do_risky(&online, what).await?,
                    None => "confirmNotWaiting",
                }
            }
            _ => "",
        };
        if !answer.is_empty() {
            self.tell(&online, answer);
        }
        Ok(())
    }

    /// Check the player's own password, counting wrong ones. `None`: too many, kicked.
    async fn check(&self, online: &Rc<Online>, password: &str) -> Result<Option<bool>> {
        if self.is_banned(&online.address) {
            self.kick(online, "loginErrorAddressBanned");
            return Ok(None);
        }
        let stored = online.profile.borrow().password.clone();
        let stored = stored.ok_or_else(|| Error::new("the account has no password"))?;
        self.add_try(&online.address);
        let right = hash::verify(password, &stored).await?;
        if right {
            self.take_try_back(&online.address);
        }
        Ok(Some(right))
    }

    async fn log_in(&self, online: &Rc<Online>, args: &[String]) -> Result<&'static str> {
        let s = self.settings();
        let has_totp = {
            let p = online.profile.borrow();
            if p.is_bedrock() {
                return Ok("loginErrorUserBedrock");
            } else if p.is_premium() {
                return Ok("loginErrorUserPremium");
            } else if !p.is_registered() {
                return Ok("loginErrorUserNotRegistered");
            }
            p.has_totp()
        };
        if online.logged.get() {
            return Ok("loginErrorUserAlreadyLogged");
        }
        if args.len() != if has_totp { 2 } else { 1 } {
            return Ok(if has_totp {
                "loginErrorSecurityUsage"
            } else {
                "loginErrorUsage"
            });
        }
        match self.check(online, &args[0]).await? {
            None => return Ok(""),
            Some(false) => return Ok("loginErrorWrongPassword"),
            Some(true) => {}
        }
        if has_totp {
            let key = online.profile.borrow().totp.clone().unwrap_or_default();
            if !totp::check(&key, &args[1], now() as u64 / 1000) {
                self.add_try(&online.address);
                return Ok("loginErrorWrongCode");
            }
        }
        let stored = online.profile.borrow().password.clone().unwrap_or_default();
        if s.rehash && hash::needs_rehash(s.algorithm, &stored) {
            let new = hash::hash(s.algorithm, &args[0]).await?;
            online.profile.borrow_mut().password = Some(new);
        }
        if !self.is_here(online) {
            return Ok("");
        }
        self.start_playing(online);
        self.let_in(online, "loginSuccessLogged");
        self.save(online).await;
        self.go_on(online).await;
        Ok("")
    }

    /// Note when and from where the player logged in, and open a session.
    pub(crate) fn start_playing(&self, online: &Online) {
        let session = self.settings().automatic_session;
        let mut p = online.profile.borrow_mut();
        p.seen(&online.address, now());
        if !session.is_zero() {
            p.session_expires = Some(now() + session.as_millis() as i64);
        }
    }

    async fn register(&self, online: &Rc<Online>, args: &[String]) -> Result<&'static str> {
        let s = self.settings();
        {
            let p = online.profile.borrow();
            if p.is_bedrock() {
                return Ok("registerErrorUserBedrock");
            } else if p.is_premium() {
                return Ok("registerErrorUserPremium");
            } else if p.is_registered() {
                return Ok("registerErrorUserAlreadyRegistered");
            }
        }
        // /register <password> [password again] [captcha]
        let again = s.confirm_password as usize;
        if args.len() != 1 + again + s.verify_captcha as usize {
            return Ok("registerErrorUsage");
        }
        let password = &args[0];
        if *password != args[again] {
            return Ok("registerErrorDifferentPasswords");
        }
        match s.password_problem(password, &online.name) {
            Some(Problem::Unsafe) => return Ok("registerErrorUnsafePassword"),
            Some(Problem::ContainsName) => return Ok("registerErrorPasswordContainsNickname"),
            Some(Problem::TooWeak) => return Ok("registerErrorPasswordTooWeak"),
            None => {}
        }
        if s.verify_captcha && !same(&online.captcha.borrow(), &args[again + 1]) {
            return Ok("registerErrorWrongCaptchaCode");
        }
        if s.max_per_address > 0
            && self.profiles.count_by_address(&online.address).await? >= s.max_per_address
        {
            return Ok("registerErrorUserHasTooManyAccounts");
        }
        let hash = hash::hash(s.algorithm, password).await?;
        if !self.is_here(online) {
            return Ok("");
        }
        online.profile.borrow_mut().password = Some(hash);
        self.start_playing(online);
        // Only someone whose password was saved is let in with it.
        if !self.save(online).await {
            online.profile.borrow_mut().unregister();
            return Err(Error::new("the account was not saved"));
        }
        self.let_in(online, "registerSuccessRegistered");
        self.go_on(online).await;
        Ok("")
    }

    async fn change_password(&self, online: &Rc<Online>, args: &[String]) -> Result<&'static str> {
        let s = self.settings();
        {
            let p = online.profile.borrow();
            if !p.is_registered() {
                return Ok("changePasswordErrorUserNotRegistered");
            } else if !online.logged.get() {
                return Ok("changePasswordErrorUserNotLogged");
            } else if p.password.is_none() {
                return Ok("changePasswordErrorUserHasNotPassword");
            }
        }
        let again = s.confirm_password as usize;
        if args.len() != 2 + again {
            return Ok("changePasswordErrorUsage");
        }
        let new = &args[1];
        if *new != args[1 + again] {
            return Ok("changePasswordErrorDifferentNewPasswords");
        }
        match s.password_problem(new, &online.name) {
            Some(Problem::Unsafe) => return Ok("changePasswordErrorUnsafeNewPassword"),
            Some(Problem::ContainsName) => {
                return Ok("changePasswordErrorNewPasswordContainsNickname")
            }
            Some(Problem::TooWeak) => return Ok("changePasswordErrorPasswordTooWeak"),
            None => {}
        }
        match self.check(online, &args[0]).await? {
            None => return Ok(""),
            Some(false) => return Ok("changePasswordErrorWrongCurrentPassword"),
            Some(true) => {}
        }
        self.set_password(online, new).await?;
        Ok("changePasswordSuccessPasswordChanged")
    }

    async fn create_password(&self, online: &Rc<Online>, args: &[String]) -> Result<&'static str> {
        let s = self.settings();
        {
            let p = online.profile.borrow();
            if !p.is_registered() {
                return Ok("createPasswordErrorUserNotRegistered");
            } else if !online.logged.get() {
                return Ok("createPasswordErrorUserNotLogged");
            } else if p.password.is_some() {
                return Ok("createPasswordErrorUserAlreadyHasPassword");
            }
        }
        let again = s.confirm_password as usize;
        if args.len() != 1 + again {
            return Ok("createPasswordErrorUsage");
        }
        if args[0] != args[again] {
            return Ok("createPasswordErrorDifferentPasswords");
        }
        match s.password_problem(&args[0], &online.name) {
            Some(Problem::Unsafe) => return Ok("createPasswordErrorUnsafePassword"),
            Some(Problem::ContainsName) => {
                return Ok("createPasswordErrorPasswordContainsNickname")
            }
            Some(Problem::TooWeak) => return Ok("createPasswordErrorPasswordTooWeak"),
            None => {}
        }
        self.set_password(online, &args[0]).await?;
        Ok("createPasswordSuccessPasswordCreated")
    }

    async fn set_password(&self, online: &Online, password: &str) -> Result<()> {
        let new = hash::hash(self.settings().algorithm, password).await?;
        let old = online.profile.borrow_mut().password.replace(new);
        if self.save(online).await {
            return Ok(());
        }
        online.profile.borrow_mut().password = old;
        Err(Error::new("the password was not saved"))
    }

    async fn unregister(&self, online: &Rc<Online>, args: &[String]) -> Result<&'static str> {
        {
            let p = online.profile.borrow();
            if p.is_bedrock() {
                return Ok("unregisterErrorUserBedrock");
            } else if p.is_premium() {
                return Ok("unregisterErrorUserPremium");
            } else if !p.is_registered() {
                return Ok("unregisterErrorUserNotRegistered");
            } else if !online.logged.get() {
                return Ok("unregisterErrorUserNotLogged");
            }
        }
        if args.len() != 1 {
            return Ok("unregisterErrorUsage");
        }
        match self.check(online, &args[0]).await? {
            None => return Ok(""),
            Some(false) => return Ok("unregisterErrorWrongPassword"),
            Some(true) => {}
        }
        if online.profile.borrow().has_totp() {
            return Ok("unregisterErrorSecondFactorActivated");
        }
        self.confirm(online, Risky::Unregister, "unregisterConfirmation")
            .await
    }

    async fn premium(&self, online: &Rc<Online>, args: &[String]) -> Result<&'static str> {
        if self.settings().unique_ids == UniqueIds::Real {
            // The player would get another UUID and lose their things.
            return Ok("premiumErrorFeatureDisabled");
        }
        {
            let p = online.profile.borrow();
            if p.is_bedrock() {
                return Ok("premiumErrorUserBedrock");
            } else if p.is_premium() {
                return Ok("premiumErrorUserAlreadyPremium");
            } else if !p.is_registered() {
                return Ok("premiumErrorUserNotRegistered");
            } else if !online.logged.get() {
                return Ok("premiumErrorUserNotLogged");
            }
        }
        if args.len() != 1 {
            return Ok("premiumErrorUsage");
        }
        match self.check(online, &args[0]).await? {
            None => return Ok(""),
            Some(false) => return Ok("premiumErrorWrongPassword"),
            Some(true) => {}
        }
        if online.profile.borrow().has_totp() {
            return Ok("premiumErrorSecondFactorActivated");
        }
        let id = match self.mojang.find(&online.name).await {
            Ok(Some(id)) => id,
            Ok(None) => return Ok("premiumErrorUserNotPremium"),
            Err(_) => return Ok("premiumErrorServersDown"),
        };
        if self.profiles.by_premium_id(&id).await?.is_some() {
            return Ok("premiumErrorUserAlreadyExists");
        }
        self.confirm(online, Risky::Premium(id), "premiumConfirmation")
            .await
    }

    async fn cracked(&self, online: &Rc<Online>, args: &[String]) -> Result<&'static str> {
        if self.settings().unique_ids == UniqueIds::Real {
            return Ok("crackedErrorFeatureDisabled");
        }
        {
            let p = online.profile.borrow();
            if p.is_bedrock() {
                return Ok("crackedErrorUserBedrock");
            } else if !p.is_premium() {
                return Ok("crackedErrorUserNotPremium");
            } else if p.password.is_none() {
                return Ok("crackedErrorUserHasNotPassword");
            }
        }
        if args.len() != 1 {
            return Ok("crackedErrorUsage");
        }
        match self.check(online, &args[0]).await? {
            None => return Ok(""),
            Some(false) => return Ok("crackedErrorWrongPassword"),
            Some(true) => {}
        }
        self.confirm(online, Risky::Cracked, "crackedConfirmation")
            .await
    }

    async fn confirm(
        &self,
        online: &Rc<Online>,
        what: Risky,
        question: &'static str,
    ) -> Result<&'static str> {
        if !self.settings().confirm_risky {
            return self.do_risky(online, what).await;
        }
        *online.confirm.borrow_mut() = Some((what, Instant::now() + CONFIRM_TIME));
        Ok(question)
    }

    async fn do_risky(&self, online: &Rc<Online>, what: Risky) -> Result<&'static str> {
        let goodbye = {
            let mut p = online.profile.borrow_mut();
            match what {
                Risky::Unregister => {
                    p.unregister();
                    online.logged.set(false);
                    "unregisterSuccessUnregistered"
                }
                Risky::Premium(id) => {
                    p.premium_id = Some(id);
                    p.totp = None;
                    p.session_expires = None;
                    "premiumSuccessPremiumTurnedOn"
                }
                Risky::Cracked => {
                    p.premium_id = None;
                    p.session_expires = None;
                    "crackedSuccessCrackedTurnedOn"
                }
            }
        };
        if !self.save(online).await {
            return Err(Error::new("the change was not saved"));
        }
        // They come back as what they are now.
        self.kick(online, goodbye);
        Ok("")
    }

    async fn start_session(&self, online: &Rc<Online>, args: &[String]) -> Result<&'static str> {
        {
            let p = online.profile.borrow();
            if p.is_bedrock() {
                return Ok("startSessionErrorUserBedrock");
            } else if p.is_premium() {
                return Ok("startSessionErrorUserPremium");
            } else if !p.is_registered() {
                return Ok("startSessionErrorUserNotRegistered");
            } else if !online.logged.get() {
                return Ok("startSessionErrorUserNotLogged");
            }
        }
        if !args.is_empty() {
            return Ok("startSessionErrorUsage");
        }
        // The short session that logging in starts does not count as one here:
        // otherwise nobody could ever ask for the long one.
        let until = now() + self.settings().manual_session.as_millis() as i64;
        let already = online.profile.borrow().session_expires;
        if already.is_some_and(|t| t >= until - 60_000) {
            return Ok("startSessionErrorUserHasAlreadySession");
        }
        {
            let mut p = online.profile.borrow_mut();
            p.last_address = Some(online.address.clone());
            p.session_expires = Some(until);
        }
        if !self.save(online).await {
            return Err(Error::new("the session was not saved"));
        }
        Ok("startSessionSuccessSessionStarted")
    }

    async fn destroy_session(&self, online: &Rc<Online>, args: &[String]) -> Result<&'static str> {
        {
            let p = online.profile.borrow();
            if p.is_bedrock() {
                return Ok("destroySessionErrorUserBedrock");
            } else if p.is_premium() {
                return Ok("destroySessionErrorUserPremium");
            } else if !p.is_registered() {
                return Ok("destroySessionErrorUserNotRegistered");
            } else if !online.logged.get() {
                return Ok("destroySessionErrorUserNotLogged");
            } else if p.session_expires.is_none() {
                return Ok("destroySessionErrorUserHasNotSession");
            }
        }
        if !args.is_empty() {
            return Ok("destroySessionErrorUsage");
        }
        online.profile.borrow_mut().session_expires = None;
        if !self.save(online).await {
            return Err(Error::new("the session was not saved"));
        }
        Ok("destroySessionSuccessSessionDestroyed")
    }
}
