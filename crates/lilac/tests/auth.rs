//! LilacAuth on Lilac, from joining to playing: the real binary, the real
//! plugin from `lilacauth/`, scripted players and scripted servers.
#![cfg(feature = "wasm")]

mod common;

use common::game::{Bot, Server};
use common::*;
use sqlx::Row;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn plugin() -> Option<&'static Path> {
    static BUILT: OnceLock<Option<PathBuf>> = OnceLock::new();
    BUILT
        .get_or_init(|| build_plugin("../../lilacauth", "lilacauth"))
        .as_deref()
}

const NOTCH: &str = "069a79f4-44e9-4726-a5be-fca90e38aaf5";

/// Plays Mojang: only Notch has a paid account.
struct Mojang {
    port: u16,
    /// Whether the session server says yes.
    real: Arc<AtomicBool>,
}

impl Mojang {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let real = Arc::new(AtomicBool::new(true));
        let r = real.clone();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let mut buf = vec![0; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                let path = request.split(' ').nth(1).unwrap_or_default().to_string();
                let id = NOTCH.replace('-', "");
                let found = path == "/name/notch"
                    || (path.contains("hasjoined")
                        && path.contains("username=notch")
                        && r.load(Ordering::Relaxed));
                let answer = if found {
                    let body = format!(r#"{{"id":"{id}","name":"Notch","properties":[]}}"#);
                    format!(
                        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    )
                } else if path.starts_with("/name/") {
                    "HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                        .into()
                } else {
                    "HTTP/1.1 204 No Content\r\nconnection: close\r\n\r\n".into()
                };
                let _ = s.write_all(answer.as_bytes()).await;
            }
        });
        Self { port, real }
    }
}

struct Network {
    lilac: Lilac,
    limbo: Server,
    main: Server,
    mojang: Mojang,
}

const TOKEN: &str = "test-token";

impl Network {
    async fn start(auth: &str) -> Option<Self> {
        Self::start_with(auth, |_| {}).await
    }

    /// `prepare` gets the plugin's folder before the start.
    async fn start_with(auth: &str, prepare: impl Fn(&Path)) -> Option<Self> {
        let wasm = plugin()?;
        let (limbo, main) = (Server::start().await, Server::start().await);
        let mojang = Mojang::start().await;
        // `main` comes first on purpose: only LilacAuth keeps players away from it.
        let config = format!(
            "online-mode: true\nsession-server: http://127.0.0.1:{}\nforwarding: {{ mode: none, secret: '' }}\nservers:\n  limbo: {{ address: 127.0.0.1:{} }}\n  main: {{ address: 127.0.0.1:{} }}\npriorities: [main, limbo]\nantibot: {{ connections-per-ip-per-second: 100, max-accounts-per-ip: 50, max-connections-per-ip: 50 }}",
            mojang.port, limbo.port, main.port
        );
        let auth = format!(
            "accessToken: {TOKEN}\nprofileServer: http://127.0.0.1:{}/name/\ndelayTitlesAfterJoinTime: 100\n{auth}\n",
            mojang.port
        );
        let lilac = Lilac::start_with(&config, 0, |dir| {
            let folder = dir.join("plugins/lilacauth");
            std::fs::create_dir_all(&folder).unwrap();
            std::fs::copy(wasm, dir.join("plugins/lilacauth.wasm")).unwrap();
            std::fs::write(folder.join("configuration.yml"), &auth).unwrap();
            prepare(&folder);
        })
        .await;
        lilac.wait_for("Loaded plugin lilacauth").await;
        Some(Self {
            lilac,
            limbo,
            main,
            mojang,
        })
    }

    async fn player(&self, v: i32, name: &str) -> Bot {
        loop {
            let mut bot = Bot::join(self.lilac.port, v, name).await;
            let first = bot.wait_for("").await;
            if first.contains("already") {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
            assert_eq!(first, "game", "{name}");
            tokio::time::sleep(Duration::from_millis(900)).await;
            return bot;
        }
    }

    /// Join and register; the player ends up on `main`.
    async fn register(&self, v: i32, name: &str, password: &str) -> Bot {
        let mut bot = self.player(v, name).await;
        let code = captcha(&mut bot).await;
        bot.chat(&format!("/register {password} {code}"));
        title(&mut bot, v, "Registered").await;
        bot.wait_for("game").await;
        bot
    }

    /// Leave and wait until the proxy noticed.
    async fn leave(&self, bot: Bot, name: &str) {
        let line = format!("{name} left");
        let times = || self.lilac.printed().matches(&line).count();
        // The one from an earlier visit doesn't count.
        let before = times();
        drop(bot);
        for _ in 0..500 {
            if times() > before {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("{name} did not leave");
    }
}

/// Wait for a title, if the client has them (1.8+).
async fn title(bot: &mut Bot, v: i32, text: &str) {
    if v >= V1_8 {
        bot.wait_for(&format!("title {text}")).await;
    }
}

/// The code the player is asked for.
async fn captcha(bot: &mut Bot) -> String {
    let line = bot.wait_for("Register with").await;
    let code = line.rsplit(' ').next().unwrap().to_string();
    assert!(
        code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit()),
        "{line}"
    );
    code
}

const VERSIONS: [i32; 4] = [V1_7_2, V1_7_10, V1_8, V1_20_4];

#[tokio::test]
async fn register_login_and_the_way_between_servers() {
    let Some(net) = Network::start("automaticSessionTime: 0").await else {
        return;
    };
    for (v, name, other) in [
        (V1_7_10, "Finn", "Gina"),
        (V1_8, "Steve", "Alex"),
        (V1_20_4, "Bob", "Carol"),
    ] {
        // A new player waits in limbo, although `main` comes first.
        let mut p = net.player(v, name).await;
        net.limbo.wait_for(&format!("join {name}")).await;
        let code = captcha(&mut p).await;
        if v >= 107 {
            p.wait_for("bossbar add").await;
        }

        // They can't leave it, talk or use other commands.
        p.chat("/server main");
        p.chat("/lilac help");
        p.chat("/limbocommand");
        p.chat("hello?");
        assert!(p.never_sees("Connecting").await);
        assert!(!net.limbo.seen().iter().any(|s| s.starts_with("chat")));

        // What a password has to look like.
        for (try_it, answer) in [
            ("abc", "Usage"),
            (&*format!("abc {code}"), "at least 6"),
            (&*format!("password {code}"), "too weak"),
            (&*format!("my{name}pw {code}"), "contain your nickname"),
            ("good-pw-1 0000000", "wrong captcha"),
        ] {
            p.chat(&format!("/register {try_it}"));
            p.wait_for(answer).await;
        }
        p.chat("/login good-pw-1");
        p.wait_for("not registered").await;

        p.chat(&format!("/register {name}-is-not {code}"));
        p.wait_for("contain your nickname").await;
        p.chat(&format!("/register good-pw-{v} {code}"));
        title(&mut p, v, "Registered").await;
        p.wait_for("game").await;
        net.main.wait_for(&format!("join {name}")).await;
        // Now everything works.
        tokio::time::sleep(Duration::from_millis(300)).await;
        p.chat("hello!");
        net.main.wait_for("chat hello!").await;
        p.chat("/server limbo");
        p.wait_for("game").await;
        p.chat("/server main");
        p.wait_for("game").await;
        net.leave(p, name).await;

        // Coming back takes the password. (Sessions are off in this test.)
        let joined = net.main.seen().len();
        let mut p = net.player(v, name).await;
        p.chat("/server main");
        p.chat("/login wrong-pw");
        p.wait_for("wrong password").await;
        p.chat("/register x y");
        p.wait_for("already registered").await;
        assert_eq!(
            net.main.seen().len(),
            joined,
            "got to main without a password"
        );
        p.chat(&format!("/l good-pw-{v}"));
        title(&mut p, v, "Logged").await;
        p.wait_for("game").await;
        p.chat("/login again");
        p.wait_for("already logged").await;

        // Another player with the same password (allowed) and another name's case.
        let q = net.register(v, other, &format!("good-pw-{v}")).await;
        net.leave(q, other).await;
        let lower = name.to_lowercase();
        let mut q = Bot::join(net.lilac.port, v, &lower).await;
        let why = q.wait_for("kick").await;
        assert!(why.contains("already"), "{why}");
        net.leave(p, name).await;
        let mut q = Bot::join(net.lilac.port, v, &lower).await;
        let why = q.wait_for("kick").await;
        assert!(why.contains(name), "keeps the case of the name: {why}");
    }

    // What the servers were told: four Java strings, and no secrets in them.
    for (server, state) in [(&net.limbo, "UNREGISTERED"), (&net.main, "LOGGED")] {
        let seen = server.seen();
        let line = seen
            .iter()
            .find(|s| s.starts_with("message lilacauth:state") && s.contains(state))
            .unwrap_or_else(|| panic!("no {state} in {seen:?}"));
        assert!(
            line.contains(TOKEN) && line.contains("\"lastNickname\":"),
            "{line}"
        );
        for secret in ["hashedPassword", "BCRYPT", "verificationToken"] {
            assert!(!seen.iter().any(|s| s.contains(secret)), "{secret}");
        }
    }
}

#[tokio::test]
async fn limbo_has_no_back_door() {
    let Some(net) = Network::start("").await else {
        return;
    };
    for (v, a, b) in [
        (V1_7_10, "Gus", "Hal"),
        (V1_8, "Ana", "Ben"),
        (V1_20_4, "Cleo", "Dan"),
    ] {
        // Kicked from limbo: `main` is in priorities, but not for them.
        let mut p = net.player(v, a).await;
        let mut q = net.register(v, b, "good-pw-1").await;
        net.limbo.wait_for(&format!("join {a}")).await;
        net.limbo.kick_everyone("limbo restarts");
        p.wait_for("kick").await;
        // A player who is logged in does fall back, from main to limbo.
        net.main.kick_everyone("main restarts");
        q.wait_for("main restarts").await;
        assert!(q.never_sees("closed").await);
        let back = format!("join {b}");
        let times = net
            .limbo
            .seen()
            .iter()
            .filter(|s| s.starts_with(&back))
            .count();
        assert_eq!(times, 2);
    }
    // The same when limbo crashes.
    let mut p = net.player(V1_20_4, "Eve").await;
    let before = net.main.seen().len();
    net.limbo.crash();
    p.wait_for("kick").await;
    // And with no limbo at all nobody new gets in.
    let mut p = Bot::join(net.lilac.port, V1_20_4, "Fay").await;
    p.wait_for("kick").await;
    assert_eq!(net.main.seen().len(), before);
}

#[tokio::test]
async fn sessions_tries_and_shared_passwords() {
    let Some(mut net) = Network::start("maximumLoginTriesBeforeDisconnection: 3").await else {
        return;
    };
    let v = V1_20_4;
    let mut p = net.register(v, "Steve", "good-pw-1").await;
    p.chat("/startsession");
    p.wait_for("session has been started").await;
    net.leave(p, "Steve").await;

    // The session: straight to main.
    let joins = |s: &Server| {
        s.seen()
            .iter()
            .filter(|l| l.starts_with("join Steve"))
            .count()
    };
    let (limbo, main) = (joins(&net.limbo), joins(&net.main));
    let mut p = net.player(v, "Steve").await;
    p.wait_for("cracked session").await;
    assert_eq!((joins(&net.limbo), joins(&net.main)), (limbo, main + 1));

    // After a reload of the plugin the session still counts.
    net.lilac.console("lilac plugins reload");
    tokio::time::sleep(Duration::from_millis(1500)).await;
    p.chat("still here");
    net.main.wait_for("chat still here").await;

    // Without it the player has to log in again, back in limbo.
    p.chat("/destroysession");
    p.wait_for("session has been destroyed").await;
    net.lilac.console("lilac plugins reload");
    p.wait_for("game").await;
    p.wait_for("/login <password>").await;
    p.chat("/server main");
    assert!(p.never_sees("game").await);

    // Guessing: many at once count too, then the address is out.
    for i in 0..6 {
        p.chat(&format!("/login guess-{i}"));
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    assert!(p.wait_for("kick").await.contains("banned"));
    let mut p = net.player(v, "Steve").await;
    p.chat("/login good-pw-1");
    assert!(p.wait_for("kick").await.contains("banned"));

    // Bots that all register with one password are caught, although the
    // command never reaches a server.
    for (i, name) in ["One", "Two", "Three", "Four"].into_iter().enumerate() {
        let mut p = net.player(v, name).await;
        let code = captcha(&mut p).await;
        p.chat(&format!("/register bot-pw-77 {code}"));
        if i < 3 {
            p.wait_for("title Registered").await;
        } else {
            assert!(p.wait_for("kick").await.contains("different password"));
        }
    }
}

#[tokio::test]
async fn paid_accounts() {
    let Some(net) = Network::start("").await else {
        return;
    };
    for v in VERSIONS {
        // Checked with Mojang: straight to main, with the account's own UUID.
        net.mojang.real.store(true, Ordering::Relaxed);
        let mut p = net.player(v, "Notch").await;
        if v >= V1_8 {
            p.wait_for("premium session").await; // in the title
        }
        p.chat("/login x");
        p.wait_for("premium player").await;
        p.chat("/createpassword good-pw-1");
        p.wait_for("password").await;
        net.leave(p, "Notch").await;
        // Someone else with that name.
        net.mojang.real.store(false, Ordering::Relaxed);
        let mut p = Bot::join(net.lilac.port, v, "Notch").await;
        let why = p.wait_for("kick").await;
        assert!(why.contains("verify"), "{why}");
    }
    let joined: Vec<String> = net.main.seen();
    assert!(
        joined.iter().any(|s| s == &format!("join Notch {NOTCH}")),
        "{joined:?}"
    );
    assert!(!net.limbo.seen().iter().any(|s| s.contains("Notch")));
    // Everyone else registers.
    net.register(V1_20_4, "Steve", "good-pw-1").await;
}

#[tokio::test]
async fn a_database_from_velocity() {
    // Rows as LilacAuth writes them there: UUIDs without dashes, milliseconds.
    let file = std::env::temp_dir().join(format!("lilacauth-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&file);
    let url = format!("sqlite:{}?mode=rwc", file.display());
    let db = sqlx::SqlitePool::connect(&url).await.unwrap();
    sqlx::query("CREATE TABLE user_profiles(uniqueId TEXT NOT NULL, premiumId TEXT, lastNickname TEXT COLLATE NOCASE, hashedPassword TEXT, verificationToken TEXT, mailAddress TEXT, sessionExpire DATETIME, lastServer TEXT, lastAddress TEXT, lastSeen DATETIME, firstAddress TEXT, firstSeen DATETIME, PRIMARY KEY (uniqueId), UNIQUE (premiumId), UNIQUE(lastNickname))")
        .execute(&db).await.unwrap();
    let sha = "SHA256$85b8dc4e03f735cad313f691dfc5daab$f1e080568514a16c083905228f1a4c7779f998d9d6dae8e5503fd27afe66d2cb";
    let bcrypt = "BCRYPT$10$DG6PjeHKsuwniHuIJagZ4OEyQny4bK0MCE89t0ekR0QD5gOpNGTrK";
    let soon = 4_000_000_000_000_i64;
    for (id, name, hash, totp, session) in [
        (
            "11112222333344445555666677778888",
            "OldSha",
            sha,
            None,
            None,
        ),
        (
            "21112222333344445555666677778888",
            "OldBcrypt",
            bcrypt,
            None,
            None,
        ),
        (
            "31112222333344445555666677778888",
            "OldSession",
            bcrypt,
            None,
            Some(soon),
        ),
        (
            "41112222333344445555666677778888",
            "OldTotp",
            bcrypt,
            Some("GEZDGNBVGY3TQOJQ"),
            None,
        ),
    ] {
        sqlx::query("INSERT INTO user_profiles VALUES (?, NULL, ?, ?, ?, 'a@b.ro', ?, NULL, '127.0.0.1', 1700000000000, '9.9.9.9', 1600000000000)")
            .bind(id).bind(name).bind(hash).bind(totp).bind(session)
            .execute(&db).await.unwrap();
    }
    db.close().await;
    let f = file.clone();
    let Some(net) = Network::start_with("automaticSessionTime: 0", move |folder| {
        std::fs::copy(&f, folder.join("database.db")).unwrap();
    })
    .await
    else {
        return;
    };
    for name in ["OldSha", "OldBcrypt"] {
        let mut p = net.player(V1_20_4, name).await;
        p.chat("/login Example123?");
        p.wait_for("wrong password").await;
        p.chat("/login Example123!");
        p.wait_for("title Logged").await;
        p.wait_for("game").await;
    }
    let joined = net.main.wait_for("join OldSha").await;
    assert!(
        joined.ends_with("11112222-3333-4444-5555-666677778888"),
        "{joined}"
    );
    // A session from there is a session here.
    let mut p = net.player(V1_20_4, "OldSession").await;
    p.wait_for("cracked session").await;
    // Accounts with a second factor are not open to whoever has the password.
    let mut p = net.player(V1_20_4, "OldTotp").await;
    p.chat("/login Example123!");
    p.wait_for("<code>").await;
    p.chat("/login Example123! 123456");
    p.wait_for("wrong code").await;

    // What was written back: a bcrypt hash instead of SHA256, the rest untouched.
    let at = net.lilac.dir.join("plugins/lilacauth/database.db");
    let db = sqlx::SqlitePool::connect(&format!("sqlite:{}", at.display()))
        .await
        .unwrap();
    let row = sqlx::query("SELECT * FROM user_profiles WHERE lastNickname = 'oldsha'")
        .fetch_one(&db)
        .await
        .unwrap();
    assert!(row
        .get::<String, _>("hashedPassword")
        .starts_with("BCRYPT$10$"));
    assert_eq!(row.get::<String, _>("mailAddress"), "a@b.ro");
    assert_eq!(row.get::<String, _>("firstAddress"), "9.9.9.9");
    assert_eq!(row.get_unchecked::<i64, _>("firstSeen"), 1_600_000_000_000);
    assert!(row.get_unchecked::<i64, _>("lastSeen") > 1_700_000_000_000);
    let _ = std::fs::remove_file(file);
}

#[tokio::test]
async fn accounts_change_hands_only_with_the_password() {
    let Some(mut net) = Network::start("uniqueIdsType: OFFLINE").await else {
        return;
    };
    let v = V1_20_4;
    let mut p = net.register(v, "Steve", "good-pw-1").await;
    p.chat("/changepassword nope-nope good-pw-2");
    p.wait_for("wrong current password").await;
    p.chat("/changepassword good-pw-1 good-pw-2");
    p.wait_for("has been changed").await;
    p.chat("/premium good-pw-2");
    p.wait_for("do not have a premium account").await;
    p.chat("/confirm");
    p.wait_for("do not have any operations").await;
    p.chat("/unregister good-pw-2");
    p.wait_for("/confirm").await;
    p.chat("/confirm");
    assert!(p.wait_for("kick").await.contains("unregistered"));
    drop(p);
    let mut p = net.player(v, "Steve").await;
    captcha(&mut p).await;
    // Players have no staff commands; the console does.
    p.chat("/forcelogin Steve");
    net.lilac.console("forceregister Steve good-pw-3");
    p.wait_for("title Registered").await;
    p.wait_for("game").await;
    p.chat("/forceunregister Steve");
    p.wait_for("permission").await;
    net.lilac.console("forcechangepassword Steve good-pw-4");
    p.wait_for("has been changed").await;
    net.leave(p, "Steve").await;
    let mut p = net.player(v, "Steve").await;
    p.chat("/login good-pw-4");
    p.wait_for("title Logged").await;
    net.lilac.console("forceunregister Steve");
    p.wait_for("kick").await;
}

#[tokio::test]
async fn nobody_gets_in_while_it_is_broken() {
    // The database can't be opened: its place is taken.
    let Some(mut net) = Network::start_with("", |folder| {
        std::fs::create_dir(folder.join("database.db")).unwrap();
    })
    .await
    else {
        return;
    };
    net.lilac.wait_for("nobody can log in").await;
    let mut p = Bot::join(net.lilac.port, V1_20_4, "Steve").await;
    p.wait_for("kick").await;
    // It keeps trying and works once the problem is gone.
    std::fs::remove_dir(net.lilac.dir.join("plugins/lilacauth/database.db")).unwrap();
    net.lilac.wait_for("LilacAuth works again").await;
    let mut p = net.player(V1_20_4, "Steve").await;

    // The file itself is broken: what it guarded stays shut.
    std::fs::write(net.lilac.dir.join("plugins/lilacauth.wasm"), "broken").unwrap();
    net.lilac.console("lilac plugins reload");
    net.lilac.wait_for("failed to load").await;
    p.chat("/server main");
    p.wait_for("went wrong").await;
    let mut q = Bot::join(net.lilac.port, V1_20_4, "Alex").await;
    assert!(q.wait_for("kick").await.contains("went wrong"));
    assert!(net.main.seen().is_empty(), "{:?}", net.main.seen());
}

#[tokio::test]
async fn too_slow() {
    let Some(net) = Network::start("maximumAuthorisationTime: 5").await else {
        return;
    };
    let mut p = net.player(V1_20_4, "Steve").await;
    p.wait_for("bossbar add").await;
    p.wait_for("bossbar progress").await;
    assert!(p.wait_for("kick").await.contains("time elapsed"));
}
