//! Which Minecraft account, if any, has a name.

use lilac_plugin::{http, Error, Result};
use std::cell::RefCell;
use std::collections::HashMap;
use std::time::{Duration, Instant};
use uuid::Uuid;

const URLS: [&str; 2] = [
    "https://api.mojang.com/users/profiles/minecraft/",
    "https://api.minecraftservices.com/minecraft/profile/lookup/name/",
];
const KEEP: Duration = Duration::from_secs(45 * 60);
const MAX_KEPT: usize = 20_000;

pub struct Mojang {
    known: RefCell<HashMap<String, (Option<Uuid>, Instant)>>,
    urls: Vec<String>,
}

impl Mojang {
    /// `url` with the name at the end answers instead of Mojang, unless it is empty.
    pub fn new(url: String) -> Self {
        Self {
            known: RefCell::default(),
            urls: if url.is_empty() {
                URLS.map(String::from).to_vec()
            } else {
                vec![url]
            },
        }
    }

    pub async fn find(&self, name: &str) -> Result<Option<Uuid>> {
        let key = name.to_ascii_lowercase();
        if let Some((id, at)) = self.known.borrow().get(&key) {
            if at.elapsed() < KEEP {
                return Ok(*id);
            }
        }
        let mut last = Error::new("no address to ask");
        for url in &self.urls {
            match ask(&format!("{url}{key}")).await {
                Ok(id) => {
                    let mut known = self.known.borrow_mut();
                    if known.len() >= MAX_KEPT {
                        known.retain(|_, (_, at)| at.elapsed() < KEEP);
                        if known.len() >= MAX_KEPT {
                            known.clear();
                        }
                    }
                    known.insert(key, (id, Instant::now()));
                    return Ok(id);
                }
                Err(e) => last = e,
            }
        }
        Err(last)
    }
}

async fn ask(url: &str) -> Result<Option<Uuid>> {
    let r = http::send(http::Request {
        method: "GET".into(),
        url: url.into(),
        headers: Vec::new(),
        body: None,
        timeout_ms: 4000,
    })
    .await?;
    match r.status {
        200 => {
            let v: serde_json::Value = serde_json::from_slice(&r.body)?;
            let id = v["id"].as_str().unwrap_or_default();
            Ok(Some(Uuid::parse_str(id)?))
        }
        204 | 404 => Ok(None),
        other => Err(Error::new(format!("status {other}"))),
    }
}
