//! configuration.yml, messages.yml and passwords.txt. The files and their keys
//! are the ones LilacAuth uses on Velocity, so existing ones can be copied over.
//! Keys that are missing keep their defaults.

use crate::hash::Algorithm;
use lilac_plugin::{log, proxy, BarColor, BarStyle, Error, Result};
use regex_lite::Regex;
use serde_yaml::{Mapping, Value};
use std::collections::HashSet;
use std::time::Duration;

const CONFIGURATION: &str = include_str!("../resources/configuration.yml");
const MESSAGES: &str = include_str!("../resources/messages.yml");
const PASSWORDS: &str = include_str!("../resources/passwords.txt");
const TOKEN: &str = "{{ACCESS_TOKEN}}";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UniqueIds {
    Real,
    Offline,
    Fixed,
}

pub struct Settings {
    pub access_token: String,
    pub limbo: Vec<String>,
    pub main: Vec<String>,
    pub unique_ids: UniqueIds,
    pub second_login_cracked: bool,
    pub register_on_website: bool,
    pub register_premium: bool,
    pub detect_premium_ids: bool,
    pub disconnect_redirection: bool,
    pub last_server_redirection: bool,
    pub title_delay: Duration,
    pub verify_captcha: bool,
    pub confirm_password: bool,
    pub confirm_risky: bool,
    pub max_tries: u32,
    pub ban_time: Duration,
    pub max_per_address: usize,
    pub login_time: Duration,
    pub manual_session: Duration,
    pub automatic_session: Duration,
    pub unregister_after_days: i64,
    pub algorithm: Algorithm,
    pub rehash: bool,
    safe_password: Regex,
    username: Regex,
    pub protected: Vec<String>,
    pub profile_server: String,
    logged_out_commands: Vec<String>,
    config: Yaml,
    messages: Yaml,
    weak_passwords: HashSet<String>,
}

/// A file's values over the built-in ones.
struct Yaml {
    user: Mapping,
    defaults: Mapping,
}

impl Yaml {
    fn parse(file: &str, text: &str, defaults: &str) -> Result<Self> {
        let user = serde_yaml::from_str::<Option<Mapping>>(text)
            .map_err(|e| Error::new(format!("{file} is not valid YAML: {e}")))?
            .unwrap_or_default();
        let defaults = serde_yaml::from_str(defaults)?;
        Ok(Self { user, defaults })
    }

    fn get(&self, key: &str) -> Option<&Value> {
        let set = self.user.get(key).filter(|v| !v.is_null());
        set.or_else(|| self.defaults.get(key))
    }

    fn string(&self, key: &str) -> Option<String> {
        match self.get(key)? {
            Value::String(s) => Some(s.clone()),
            Value::Number(n) => Some(n.to_string()),
            Value::Bool(b) => Some(b.to_string()),
            _ => None,
        }
    }

    fn bool(&self, key: &str) -> Result<bool> {
        let text = self.string(key).unwrap_or_default().to_ascii_lowercase();
        match text.as_str() {
            "true" | "yes" | "on" => Ok(true),
            "false" | "no" | "off" => Ok(false),
            _ => Err(Error::new(format!("{key} must be true or false"))),
        }
    }

    fn number(&self, key: &str) -> Result<u64> {
        self.string(key)
            .and_then(|s| s.trim().parse().ok())
            .ok_or_else(|| Error::new(format!("{key} must be a whole number, 0 or more")))
    }

    fn list(&self, key: &str) -> Vec<String> {
        match self.get(key) {
            Some(Value::Sequence(v)) => v
                .iter()
                .filter_map(|v| match v {
                    Value::String(s) => Some(s.clone()),
                    Value::Number(n) => Some(n.to_string()),
                    _ => None,
                })
                .collect(),
            Some(Value::String(s)) if !s.is_empty() => vec![s.clone()],
            _ => Vec::new(),
        }
    }

    /// A pattern that has to match the whole text.
    fn pattern(&self, key: &str) -> Result<Regex> {
        let text = self.string(key).unwrap_or_default();
        Regex::new(&format!("^(?:{text})$"))
            .map_err(|e| Error::new(format!("{key} is not a valid pattern: {e}")))
    }
}

/// Read a file from the plugin's folder, writing it out first if it is missing.
fn file(name: &str, default: &str) -> Result<String> {
    let path = format!("/{name}");
    if std::path::Path::new(&path).exists() {
        return std::fs::read_to_string(&path)
            .map_err(|e| Error::new(format!("could not read {name}: {e}")));
    }
    std::fs::write(&path, default)
        .map_err(|e| Error::new(format!("could not write {name}: {e}")))?;
    Ok(default.to_string())
}

impl Settings {
    pub fn load() -> Result<Self> {
        let mut text = file("configuration.yml", CONFIGURATION)?;
        if text.contains(TOKEN) {
            text = text.replace(TOKEN, &crate::random_text(32));
            std::fs::write("/configuration.yml", &text)?;
            log::info(
                "Made a new accessToken in configuration.yml. Copy it to LilacAuth's \
                 configuration.yml on your Paper servers",
            );
        }
        let messages = file("messages.yml", MESSAGES)?;
        let passwords = file("passwords.txt", PASSWORDS)?;
        let s = Self::parse(&text, &messages, &passwords)?;
        s.check_servers();
        Ok(s)
    }

    pub fn parse(config: &str, messages: &str, passwords: &str) -> Result<Self> {
        let c = Yaml::parse("configuration.yml", config, CONFIGURATION)?;
        let messages = Yaml::parse("messages.yml", messages, MESSAGES)?;
        let storage = c.string("storageType").unwrap_or_default();
        if !storage.eq_ignore_ascii_case("SQLITE") {
            return Err(Error::new(format!(
                "storageType {storage} is not supported yet, only SQLITE"
            )));
        }
        let minutes = |key| c.number(key).map(|n| Duration::from_secs(n * 60));
        let word = |key| c.string(key).unwrap_or_default().to_ascii_uppercase();
        Ok(Self {
            access_token: c.string("accessToken").unwrap_or_default(),
            limbo: c.list("limboServerNames"),
            main: c.list("mainServerNames"),
            unique_ids: match word("uniqueIdsType").as_str() {
                "REAL" => UniqueIds::Real,
                "OFFLINE" => UniqueIds::Offline,
                "FIXED" => UniqueIds::Fixed,
                other => {
                    return Err(Error::new(format!(
                        "uniqueIdsType {other} is not REAL, OFFLINE or FIXED"
                    )))
                }
            },
            second_login_cracked: c.bool("secondLoginCracked")?,
            register_on_website: c.bool("registerOnWebsite")?,
            register_premium: c.bool("registerPremiumUsers")?,
            detect_premium_ids: c.bool("detectPremiumUniqueIdsInHandshake")?,
            disconnect_redirection: c.bool("disconnectRedirection")?,
            last_server_redirection: c.bool("lastServerRedirection")?,
            title_delay: Duration::from_millis(c.number("delayTitlesAfterJoinTime")?),
            verify_captcha: c.bool("verifyCaptchaCode")?,
            confirm_password: c.bool("confirmPassword")?,
            confirm_risky: c.bool("riskyCommandsConfirmation")?,
            max_tries: c.number("maximumLoginTriesBeforeDisconnection")? as u32,
            ban_time: minutes("addressBanDuration")?.max(Duration::from_secs(60)),
            max_per_address: c.number("maximumUserProfilesPerAddress")? as usize,
            login_time: Duration::from_secs(c.number("maximumAuthorisationTime")?.max(5)),
            manual_session: minutes("manuallySessionTime")?,
            automatic_session: minutes("automaticSessionTime")?,
            unregister_after_days: c.number("automaticUnregisterTime")? as i64,
            algorithm: Algorithm::from_name(&word("passwordHashingAlgorithm")).ok_or_else(
                || Error::new("passwordHashingAlgorithm must be BCRYPT, SHA256 or SHA512"),
            )?,
            rehash: c.bool("rehashPasswordWhenUsingDifferentAlgorithm")?,
            safe_password: c.pattern("safePasswordPattern")?,
            username: c.pattern("allowedUsernamePattern")?,
            protected: c.list("protectedAccounts"),
            profile_server: c.string("profileServer").unwrap_or_default(),
            logged_out_commands: ["login", "register"]
                .into_iter()
                .flat_map(|n| {
                    let mut all = c.list(&format!("{n}CommandAliases"));
                    all.push(n.to_string());
                    all
                })
                .chain(c.list("logoutUserCommands"))
                .map(|c| c.to_ascii_lowercase())
                .collect(),
            weak_passwords: passwords
                .lines()
                .map(|l| l.trim().to_lowercase())
                .filter(|l| !l.is_empty())
                .collect(),
            config: c,
            messages,
        })
    }

    /// A typo in a server name would leave players nowhere to go; say so early.
    fn check_servers(&self) {
        let known: Vec<String> = proxy::servers().into_iter().map(|s| s.name).collect();
        for (key, names) in [
            ("limboServerNames", &self.limbo),
            ("mainServerNames", &self.main),
        ] {
            for n in names.iter().filter(|n| !known.contains(n)) {
                log::warn(format!("{key} lists {n}, which is not in lilac.yml"));
            }
        }
        if self.limbo.is_empty() {
            log::warn(
                "limboServerNames is empty: players wait on your normal servers until they log in",
            );
        }
        if self.access_token.is_empty() {
            log::warn("accessToken is empty, so your servers are not told who is logged in");
        }
    }

    pub fn aliases(&self, command: &str) -> Vec<String> {
        self.config.list(&format!("{command}CommandAliases"))
    }

    pub fn is_name_allowed(&self, name: &str) -> bool {
        self.username.is_match(name)
    }

    /// Whether players who are not logged in may use this command.
    pub fn works_logged_out(&self, command: &str) -> bool {
        let label = command.split_whitespace().next().unwrap_or_default();
        let label = label.to_ascii_lowercase();
        self.logged_out_commands.contains(&label)
    }

    /// What is wrong with a new password, as the end of a message key.
    pub fn password_problem(&self, password: &str, player: &str) -> Option<Problem> {
        let lower = password.to_lowercase();
        if !self.safe_password.is_match(password) {
            Some(Problem::Unsafe)
        } else if lower.contains(&player.to_lowercase()) {
            Some(Problem::ContainsName)
        } else if self.weak_passwords.contains(&lower) {
            Some(Problem::TooWeak)
        } else {
            None
        }
    }

    // ------------------------------------------------------------ messages

    fn raw_message(&self, key: &str) -> String {
        self.messages
            .string(key)
            .unwrap_or_else(|| format!("<undefined path: {key}>"))
    }

    /// A message as MiniMessage. Empty: the admin turned it off.
    ///
    /// Like in LilacAuth for Velocity, a message that starts with `<` is
    /// MiniMessage and any other has `&` codes.
    pub fn message(&self, key: &str, vars: &[(&str, &str)]) -> String {
        let raw = self.raw_message(key);
        let mut text = if raw.starts_with('<') && !raw.starts_with("<undefined") {
            raw
        } else {
            proxy::escape(&raw)
        };
        for (name, value) in vars {
            text = text.replace(name, &proxy::escape(value));
        }
        text
    }

    pub fn ticks(&self, key: &str) -> u32 {
        self.messages.number(key).unwrap_or(0) as u32
    }

    pub fn bar_color(&self, key: &str) -> BarColor {
        match self.raw_message(key).to_ascii_uppercase().as_str() {
            "PINK" => BarColor::Pink,
            "BLUE" => BarColor::Blue,
            "RED" => BarColor::Red,
            "GREEN" => BarColor::Green,
            "PURPLE" => BarColor::Purple,
            "WHITE" => BarColor::White,
            _ => BarColor::Yellow,
        }
    }

    pub fn bar_style(&self, key: &str) -> BarStyle {
        match self.raw_message(key).to_ascii_uppercase().as_str() {
            "PROGRESS" => BarStyle::Solid,
            "NOTCHED_10" => BarStyle::Notched10,
            "NOTCHED_12" => BarStyle::Notched12,
            "NOTCHED_20" => BarStyle::Notched20,
            _ => BarStyle::Notched6,
        }
    }
}

#[derive(Debug, PartialEq)]
pub enum Problem {
    Unsafe,
    ContainsName,
    TooWeak,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(config: &str) -> Result<Settings> {
        Settings::parse(config, "", PASSWORDS)
    }

    #[test]
    fn defaults_and_overrides() {
        let s = parse("").unwrap();
        assert_eq!(s.limbo, ["limbo"]);
        assert_eq!(s.max_tries, 5);
        assert_eq!(s.aliases("login"), ["l"]);
        assert!(s.works_logged_out("L pass") && s.works_logged_out("register x"));
        assert!(!s.works_logged_out("server lobby") && !s.works_logged_out("x:login a"));
        let s = parse("limboServerNames: [a, b]\nmainServerNames: []\nverifyCaptchaCode: no\nloginCommandAliases: [log]").unwrap();
        assert_eq!(s.limbo, ["a", "b"]);
        assert!(s.main.is_empty() && !s.verify_captcha);
        assert!(s.works_logged_out("log x"));
        for bad in [
            "storageType: MYSQL",
            "uniqueIdsType: X",
            "maximumLoginTriesBeforeDisconnection: -1",
            "safePasswordPattern: '['",
            "a: [",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn password_rules() {
        let s = parse("").unwrap();
        assert_eq!(s.password_problem("abc", "Steve"), Some(Problem::Unsafe));
        assert_eq!(
            s.password_problem("has space", "Steve"),
            Some(Problem::Unsafe)
        );
        assert_eq!(
            s.password_problem("iamSTEVE1", "Steve"),
            Some(Problem::ContainsName)
        );
        assert_eq!(
            s.password_problem("Password", "Steve"),
            Some(Problem::TooWeak)
        );
        assert_eq!(s.password_problem("tr0ub4dor&3", "Steve"), None);
        assert!(s.is_name_allowed("Steve_1") && !s.is_name_allowed("St eve"));
    }

    #[test]
    fn every_message_the_code_uses_exists() {
        let s = parse("").unwrap();
        let code = [
            include_str!("lib.rs"),
            include_str!("commands.rs"),
            include_str!("staff.rs"),
        ]
        .concat();
        let mut found = 0;
        for word in code.split('"') {
            let key = word.starts_with(|c: char| c.is_ascii_lowercase())
                && word.chars().all(|c| c.is_ascii_alphanumeric())
                && word.chars().any(|c| c.is_ascii_uppercase());
            if !key || s.config.get(word).is_some() || word.ends_with("CommandAliases") {
                continue;
            }
            // Commands are camelCase too; titles and bars are the start of several keys.
            let known = s.messages.string(word).is_some()
                || s.messages.string(&format!("{word}Title")).is_some()
                || s.messages.string(&format!("{word}ErrorUsage")).is_some()
                || word == "lilacReload";
            assert!(known, "no message {word}");
            found += 1;
        }
        assert!(found > 60, "{found}");
    }
}
