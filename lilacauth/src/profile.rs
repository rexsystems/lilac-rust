//! Accounts in the `user_profiles` table, laid out like LilacAuth does it on
//! Velocity: UUIDs without dashes, times in milliseconds since 1970.

use lilac_plugin::db::{Database, DbError, Row, Value};
use lilac_plugin::{params, Result};
use uuid::Uuid;

const SCHEMA: &str =
    "CREATE TABLE IF NOT EXISTS user_profiles(uniqueId TEXT NOT NULL, premiumId TEXT, \
     lastNickname TEXT COLLATE NOCASE, hashedPassword TEXT, verificationToken TEXT, \
     mailAddress TEXT, sessionExpire DATETIME, lastServer TEXT, lastAddress TEXT, \
     lastSeen DATETIME, firstAddress TEXT, firstSeen DATETIME, PRIMARY KEY (uniqueId), \
     UNIQUE (premiumId), UNIQUE(lastNickname));";

#[derive(Debug, Clone, PartialEq)]
pub struct Profile {
    pub id: Uuid,
    pub premium_id: Option<Uuid>,
    pub nickname: Option<String>,
    pub email: Option<String>,
    pub password: Option<String>,
    /// Key of the second factor.
    pub totp: Option<String>,
    pub session_expires: Option<i64>,
    pub last_server: Option<String>,
    pub last_address: Option<String>,
    pub last_seen: Option<i64>,
    pub first_address: Option<String>,
    pub first_seen: Option<i64>,
    /// In the database. Names that never register are not written there.
    pub stored: bool,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum State {
    Premium,
    Logged,
    Registered,
    Unregistered,
}

impl State {
    pub fn name(self) -> &'static str {
        match self {
            State::Premium => "PREMIUM",
            State::Logged => "LOGGED",
            State::Registered => "REGISTERED",
            State::Unregistered => "UNREGISTERED",
        }
    }
}

impl Profile {
    pub fn new(id: Uuid, nickname: &str) -> Self {
        Self {
            id,
            premium_id: None,
            nickname: Some(nickname.to_string()),
            email: None,
            password: None,
            totp: None,
            session_expires: None,
            last_server: None,
            last_address: None,
            last_seen: None,
            first_address: None,
            first_seen: None,
            stored: false,
        }
    }

    /// Floodgate gives Bedrock players UUIDs that start with zeros.
    pub fn is_bedrock(&self) -> bool {
        self.id.as_u64_pair().0 == 0
    }
    pub fn is_premium(&self) -> bool {
        self.premium_id.is_some()
    }
    pub fn is_registered(&self) -> bool {
        self.is_bedrock() || self.is_premium() || self.password.is_some()
    }
    pub fn has_totp(&self) -> bool {
        self.totp.as_ref().is_some_and(|t| !t.is_empty())
    }

    pub fn state(&self, logged: bool) -> State {
        if self.is_premium() {
            State::Premium
        } else if logged {
            State::Logged
        } else if self.is_registered() {
            State::Registered
        } else {
            State::Unregistered
        }
    }

    /// A session lets a player in without a password, from the same address only.
    pub fn has_session(&self, address: &str, now: i64) -> bool {
        self.password.is_some()
            && self.session_expires.is_some_and(|t| now < t)
            && self.last_address.as_deref() == Some(address)
    }

    pub fn seen(&mut self, address: &str, now: i64) {
        self.last_address = Some(address.to_string());
        self.last_seen = Some(now);
        self.first_address.get_or_insert_with(|| address.into());
        self.first_seen.get_or_insert(now);
    }

    /// Forget the account but keep the name and UUID.
    pub fn unregister(&mut self) {
        let kept = Profile::new(self.id, "");
        *self = Profile {
            nickname: self.nickname.take(),
            last_server: self.last_server.take(),
            stored: self.stored,
            ..kept
        };
    }

    /// What Paper servers get. The password hash and the key of the second
    /// factor stay here; nothing on the servers needs them.
    pub fn to_json(&self) -> String {
        let mut m = serde_json::Map::new();
        let mut put = |k: &str, v: Option<serde_json::Value>| {
            if let Some(v) = v {
                m.insert(k.into(), v);
            }
        };
        let seconds = |t: Option<i64>| t.map(|t| t.div_euclid(1000).into());
        put("uniqueId", Some(self.id.to_string().into()));
        put("premiumId", self.premium_id.map(|u| u.to_string().into()));
        put("lastNickname", self.nickname.clone().map(Into::into));
        put("emailAddress", self.email.clone().map(Into::into));
        put("sessionExpires", seconds(self.session_expires));
        put("lastServer", self.last_server.clone().map(Into::into));
        put("lastSeen", seconds(self.last_seen));
        put("lastAddress", self.last_address.clone().map(Into::into));
        put("firstSeen", seconds(self.first_seen));
        put("firstAddress", self.first_address.clone().map(Into::into));
        serde_json::Value::Object(m).to_string()
    }
}

fn id_text(id: &Uuid) -> String {
    id.simple().to_string()
}

#[derive(Clone)]
pub struct Profiles(Database);

impl Profiles {
    pub async fn open() -> Result<Self> {
        let db = Database::open("sqlite:database.db").await?;
        db.execute(SCHEMA, params![]).await?;
        Ok(Self(db))
    }

    async fn find(&self, column: &str, value: &str) -> Result<Option<Profile>, DbError> {
        let sql = format!("SELECT * FROM user_profiles WHERE {column} = ?");
        let row = self.0.query_one(&sql, params![value]).await?;
        Ok(row.and_then(|r| read(&r)))
    }

    pub async fn by_id(&self, id: &Uuid) -> Result<Option<Profile>, DbError> {
        self.find("uniqueId", &id_text(id)).await
    }
    pub async fn by_premium_id(&self, id: &Uuid) -> Result<Option<Profile>, DbError> {
        self.find("premiumId", &id_text(id)).await
    }
    /// Upper and lower case count as the same.
    pub async fn by_nickname(&self, name: &str) -> Result<Option<Profile>, DbError> {
        self.find("lastNickname", name).await
    }

    pub async fn count_by_address(&self, address: &str) -> Result<usize> {
        let sql =
            "SELECT COUNT(*) AS n FROM user_profiles WHERE lastAddress = ? OR firstAddress = ?";
        let row = self.0.query_one(sql, params![address, address]).await?;
        Ok(row.map_or(Ok(0), |r| r.get::<i64>("n"))? as usize)
    }

    /// Write the profile. The columns are the same for new and known ones.
    pub async fn save(&self, p: &mut Profile) -> Result<(), DbError> {
        let sql = if p.stored {
            "UPDATE user_profiles SET lastNickname = ?, mailAddress = ?, hashedPassword = ?, \
             verificationToken = ?, lastServer = ?, lastAddress = ?, firstAddress = ?, \
             sessionExpire = ?, lastSeen = ?, firstSeen = ?, premiumId = ? WHERE uniqueId = ?"
        } else {
            "INSERT INTO user_profiles (lastNickname, mailAddress, hashedPassword, \
             verificationToken, lastServer, lastAddress, firstAddress, sessionExpire, \
             lastSeen, firstSeen, premiumId, uniqueId) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
        };
        let values = params![
            p.nickname.clone(),
            p.email.clone(),
            p.password.clone(),
            p.totp.clone(),
            p.last_server.clone(),
            p.last_address.clone(),
            p.first_address.clone(),
            p.session_expires,
            p.last_seen,
            p.first_seen,
            p.premium_id.as_ref().map(id_text),
            id_text(&p.id),
        ];
        self.0.execute(sql, values).await?;
        p.stored = true;
        Ok(())
    }
}

fn read(r: &Row) -> Option<Profile> {
    let text = |c: &str| r.get::<Option<String>>(c).ok().flatten();
    let id = |c: &str| text(c).and_then(|s| Uuid::parse_str(&s).ok());
    let time = |c: &str| match r.value(c) {
        Some(Value::Integer(ms)) => Some(*ms),
        Some(Value::Real(ms)) => Some(*ms as i64),
        Some(Value::Text(s)) => s.parse().ok(),
        _ => None,
    };
    Some(Profile {
        id: id("uniqueId")?,
        premium_id: id("premiumId"),
        nickname: text("lastNickname"),
        email: text("mailAddress"),
        password: text("hashedPassword"),
        totp: text("verificationToken"),
        session_expires: time("sessionExpire"),
        last_server: text("lastServer"),
        last_address: text("lastAddress"),
        last_seen: time("lastSeen"),
        first_address: text("firstAddress"),
        first_seen: time("firstSeen"),
        stored: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_has_no_secrets() {
        let mut p = Profile::new(Uuid::from_u128(1 << 100), "Steve");
        p.password = Some("BCRYPT$10$abc".into());
        p.totp = Some("SECRETKEY".into());
        p.seen("1.2.3.4", 5_999);
        let json = p.to_json();
        assert!(
            !json.contains("BCRYPT") && !json.contains("SECRET"),
            "{json}"
        );
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["lastSeen"], 5);
        assert_eq!(v["uniqueId"], p.id.to_string());
        assert!(v.get("premiumId").is_none());
    }

    #[test]
    fn sessions_need_the_same_address() {
        let mut p = Profile::new(Uuid::from_u128(1 << 100), "Steve");
        p.password = Some("x".into());
        p.seen("1.2.3.4", 1000);
        p.session_expires = Some(2000);
        assert!(p.has_session("1.2.3.4", 1999));
        assert!(!p.has_session("1.2.3.4", 2000));
        assert!(!p.has_session("1.2.3.5", 1999));
        p.unregister();
        assert!(!p.has_session("1.2.3.4", 1999) && !p.is_registered());
        assert_eq!(p.nickname.as_deref(), Some("Steve"));
    }
}
