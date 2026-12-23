//! Used by crates/lilac/tests/wasm.rs. Every command tries one thing.

use lilac_plugin::prelude::*;
use std::cell::{Cell, RefCell};
use std::time::Duration;

struct Test {
    db: db::Database,
    chats: Cell<u32>,
    log: RefCell<Vec<String>>,
}

impl Test {
    fn note(&self, line: String) {
        self.log.borrow_mut().push(line);
    }
}

impl Plugin for Test {
    async fn init(reg: &mut Registration) -> Result<Self> {
        for e in [
            EventKind::Login,
            EventKind::Joined,
            EventKind::Left,
            EventKind::ChooseServer,
            EventKind::PreConnect,
            EventKind::Connected,
            EventKind::Kicked,
            EventKind::Chat,
            EventKind::PreCommand,
            EventKind::Ping,
            EventKind::PluginMessage,
        ] {
            reg.on(e);
        }
        for c in [
            "log", "crash", "spin", "eat", "ui", "query", "hash", "files", "slow", "hello",
            "bounce",
        ] {
            reg.command(c);
        }
        reg.command_with("secret", &["hidden"], Some("test.secret"));
        reg.channel("test:channel").fail_closed();

        let starts = std::fs::read_to_string("/starts.txt")
            .unwrap_or_default()
            .parse()
            .unwrap_or(0)
            + 1;
        std::fs::write("/starts.txt", starts.to_string())?;
        log::info(format!("start number {starts}"));
        let db = db::Database::open("sqlite:test.db").await?;
        db.execute(
            "CREATE TABLE IF NOT EXISTS t (id INTEGER PRIMARY KEY, name TEXT, raw BLOB)",
            params![],
        )
        .await?;
        Ok(Test {
            db,
            chats: Cell::new(0),
            log: RefCell::default(),
        })
    }

    async fn run(&self) {
        loop {
            task::sleep(Duration::from_millis(100)).await;
        }
    }

    async fn login(&self, player: Player) -> Login {
        match player.name.as_str() {
            "Seven" => Login::WithUuid("00000000-0000-0000-0000-000000000007".into()),
            "Denied" => Login::Deny("<red>not you".into()),
            _ => Login::Allow,
        }
    }

    async fn joined(&self, p: Player) {
        self.note(format!("joined {}", p.name));
    }
    async fn left(&self, p: Player) {
        log::info(format!("left {}", p.name));
    }

    async fn choose_server(&self, e: ChooseServerEvent) -> Connect {
        self.note(format!("choose {:?}", e.server));
        match e.player.name.as_str() {
            "Second" => Connect::Server("b".into()),
            _ => Connect::Allow,
        }
    }

    async fn pre_connect(&self, e: PreConnectEvent) -> Connect {
        self.note(format!("pre_connect {:?} {}", e.from, e.to));
        if e.to == "locked" {
            return Connect::Deny("<red>locked".into());
        }
        Connect::Allow
    }

    async fn connected(&self, e: ConnectedEvent) {
        self.note(format!("connected {:?} {}", e.from, e.to));
        e.player.send_to_server("test:channel", b"hi");
    }

    async fn kicked(&self, e: KickedEvent) -> Kicked {
        self.note(format!("kicked {} {}", e.server, e.reason));
        match e.reason.as_str() {
            "to b" => Kicked::Server("b".into()),
            "to locked" => Kicked::Server("locked".into()),
            _ => Kicked::Default,
        }
    }

    async fn chat(&self, _: Player, message: String) -> Verdict {
        self.chats.set(self.chats.get() + 1);
        if message == "wait" {
            task::sleep(Duration::from_millis(700)).await;
        }
        Verdict::Deny(format!("{message} {}", self.chats.get()))
    }

    async fn pre_command(&self, _: Player, command: String) -> Verdict {
        if command.starts_with("server never") {
            return Verdict::Deny("pre_command said no".into());
        }
        Verdict::Allow
    }

    async fn ping(&self, mut ping: PingInfo) -> PingInfo {
        ping.motd = format!("wasm {}", ping.motd);
        ping.online = 1234;
        ping
    }

    async fn plugin_message(&self, e: PluginMessageEvent) -> Verdict {
        self.note(format!("message {:?} {:?}", e.source, e.data));
        Verdict::Block
    }

    async fn suggest(&self, call: CommandCall) -> Vec<String> {
        task::sleep(Duration::from_millis(50)).await;
        vec![format!("{}-one", call.name), "two".into()]
    }

    async fn command(&self, call: CommandCall) {
        let to = &call.sender;
        match call.name.as_str() {
            "log" => {
                let lines = std::mem::take(&mut *self.log.borrow_mut());
                to.reply(&format!("log: {}", lines.join("; ")));
            }
            "hello" => to.reply(&format!(
                "hello from {} to {:?}, args {:?}",
                proxy::version(),
                to.player().map(|p| (&p.name, p.premium, &p.server)),
                call.args
            )),
            "secret" => to.reply("the secret"),
            "bounce" => {
                let p = to.player().expect("a player");
                p.connect("b");
                p.kick("caught on the way");
            }
            "slow" => {
                task::sleep(Duration::from_millis(600)).await;
                to.reply("slow done");
            }
            "crash" => panic!("asked to crash"),
            "spin" => loop {
                std::hint::black_box(0);
            },
            "eat" => {
                let mut all = Vec::new();
                loop {
                    all.push(vec![1u8; 1 << 20]);
                    std::hint::black_box(&all);
                }
            }
            "ui" => {
                let p = to.player().expect("a player");
                p.show_title(&Title {
                    title: "<red>Big".into(),
                    subtitle: "small".into(),
                    fade_in: 1,
                    stay: 2,
                    fade_out: 3,
                });
                p.action_bar("over the hotbar");
                let mut bar = BossBar {
                    text: "boss".into(),
                    progress: 1.0,
                    color: BarColor::Green,
                    style: BarStyle::Notched10,
                };
                p.show_boss_bar("x", &bar);
                bar.progress = 0.25;
                p.show_boss_bar("x", &bar);
                to.reply("ui done");
            }
            "query" => match self.query().await {
                Ok(s) => to.reply(&s),
                Err(e) => to.reply(&format!("failed: {e}")),
            },
            "hash" => {
                let h = password::bcrypt("hunter22", 4).await.unwrap_or_default();
                let good = password::verify("hunter22", &h).await;
                let bad = password::verify("hunter23", &h).await;
                to.reply(&format!("hash {good:?} {bad:?}"));
            }
            "files" => {
                let outside = std::fs::read_to_string("/../../lilac.yml").is_ok()
                    || std::fs::read_dir("/etc").is_ok()
                    || std::fs::read_to_string("../../lilac.yml").is_ok();
                let names: Vec<String> = std::fs::read_dir("/")
                    .map(|d| {
                        d.flatten()
                            .map(|e| e.file_name().to_string_lossy().into_owned())
                            .collect()
                    })
                    .unwrap_or_default();
                let net = std::net::TcpStream::connect("127.0.0.1:80")
                    .map_err(|e| e.kind())
                    .is_err();
                let db = db::Database::open("sqlite:../out.db").await.is_err();
                to.reply(&format!("files outside={outside} {names:?} {net} {db}"));
            }
            _ => {}
        }
    }

    async fn shutdown(&self) {
        log::info("shutdown");
    }
}

impl Test {
    async fn query(&self) -> Result<String> {
        self.db
            .transaction(vec![
                db::statement("DELETE FROM t", params![]),
                db::statement(
                    "INSERT INTO t VALUES (?, ?, ?)",
                    params![1, "Ana", vec![0u8, 255]],
                ),
                db::statement(
                    "INSERT INTO t VALUES (?, ?, ?)",
                    params![2, None::<String>, None::<String>],
                ),
            ])
            .await?;
        let twice = self
            .db
            .execute("INSERT INTO t (id) VALUES (?)", params![1])
            .await;
        let unique = twice.is_err_and(|e| e.is_unique_violation());
        let rows = self
            .db
            .query("SELECT * FROM t ORDER BY id", params![])
            .await?;
        let name: Option<String> = rows[1].get("name")?;
        let raw: Vec<u8> = rows[0].get("raw")?;
        Ok(format!(
            "query {} {:?} {raw:?} {name:?} unique={unique}",
            rows.len(),
            rows[0].get::<String>("name")?
        ))
    }
}

lilac_plugin::export!(Test);
