//! An example plugin: greets players by how often they have been here, shows a
//! countdown in a boss bar and answers /visits.
//!
//!     rustup target add wasm32-wasip2
//!     cargo build --release --target wasm32-wasip2
//!
//! Then copy target/wasm32-wasip2/release/welcome.wasm to Lilac's plugins folder.

use lilac_plugin::prelude::*;
use std::time::Duration;

struct Welcome {
    db: db::Database,
    /// `{name}` and `{visits}` are filled in.
    greeting: String,
}

const DEFAULT_GREETING: &str =
    "<gradient:#c084fc:#f0abfc>Welcome, {name}!</gradient> <gray>Visit number <white>{visits}</white>.";

impl Welcome {
    async fn visits(&self, uuid: &str) -> Result<i64> {
        let row = self
            .db
            .query_one("SELECT visits FROM players WHERE uuid = ?", params![uuid])
            .await?;
        row.map_or(Ok(0), |r| r.get("visits"))
    }

    async fn count_visit(&self, player: &Player) -> Result<i64> {
        self.db
            .execute(
                "INSERT INTO players (uuid, name, visits) VALUES (?, ?, 1)
                 ON CONFLICT (uuid) DO UPDATE SET name = excluded.name, visits = visits + 1",
                params![&player.uuid, &player.name],
            )
            .await?;
        self.visits(&player.uuid).await
    }
}

impl Plugin for Welcome {
    async fn init(reg: &mut Registration) -> Result<Self> {
        // Say what the plugin wants to hear about.
        reg.on(EventKind::Joined)
            .command_with("visits", &["seen"], None);

        // The plugin's own folder is "/": plugins/welcome/ next to lilac.yml.
        let greeting = std::fs::read_to_string("/greeting.txt").unwrap_or_else(|_| {
            let _ = std::fs::write("/greeting.txt", DEFAULT_GREETING);
            DEFAULT_GREETING.into()
        });

        let db = db::Database::open("sqlite:players.db").await?;
        db.execute(
            "CREATE TABLE IF NOT EXISTS players (uuid TEXT PRIMARY KEY, name TEXT, visits INTEGER)",
            params![],
        )
        .await?;
        Ok(Welcome { db, greeting })
    }

    async fn joined(&self, player: Player) {
        match self.count_visit(&player).await {
            Ok(visits) => {
                let text = self
                    .greeting
                    .trim()
                    .replace("{name}", &player.name)
                    .replace("{visits}", &visits.to_string());
                player.message(&text);
            }
            Err(e) => log::warn(format!("could not count {}: {e}", player.name)),
        }
        // Other handlers keep running while this one waits.
        for left in (1..=5).rev() {
            player.show_boss_bar(
                "hello",
                &BossBar {
                    text: "<light_purple>Have fun!".into(),
                    progress: left as f32 / 5.0,
                    color: BarColor::Purple,
                    style: BarStyle::Solid,
                },
            );
            task::sleep(Duration::from_secs(1)).await;
        }
        player.hide_boss_bar("hello");
    }

    async fn command(&self, call: CommandCall) {
        let who = match (call.args.first(), call.sender.player()) {
            (Some(name), _) => proxy::find_player(name),
            (None, Some(p)) => Some(p.clone()),
            (None, None) => None,
        };
        let Some(who) = who else {
            call.sender.reply("<red>Usage: /visits <online player>");
            return;
        };
        match self.visits(&who.uuid).await {
            Ok(n) => call.sender.reply(&format!(
                "<gray>{} was here <white>{n}</white> times.",
                who.name
            )),
            Err(e) => {
                log::error(format!("/visits: {e}"));
                call.sender.reply("<red>That did not work. Try again.");
            }
        }
    }

    async fn suggest(&self, call: CommandCall) -> Vec<String> {
        if call.args.len() > 1 {
            return Vec::new();
        }
        proxy::players().into_iter().map(|p| p.name).collect()
    }
}

lilac_plugin::export!(Welcome);
