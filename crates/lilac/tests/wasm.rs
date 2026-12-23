//! `.wasm` plugins, from the outside: the real binary with the plugin in
//! `tests/plugin`, scripted players and scripted servers.
//!
//! Needs `rustup target add wasm32-wasip2`. Without it these tests are skipped,
//! unless LILAC_WASM_TESTS is set (as in CI).
#![cfg(feature = "wasm")]

mod common;

use common::game::{Bot, Server};
use common::*;
use lilac_protocol::buf::Writer;
use lilac_protocol::PacketKind;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// Build the test plugin once. `None`: this machine can't build plugins.
fn plugin() -> Option<&'static Path> {
    static BUILT: OnceLock<Option<PathBuf>> = OnceLock::new();
    BUILT
        .get_or_init(|| {
            let target = "wasm32-wasip2";
            let libs = Command::new("rustc")
                .args(["--print", "target-libdir", "--target", target])
                .output()
                .unwrap();
            let libs = PathBuf::from(String::from_utf8(libs.stdout).unwrap().trim());
            if !libs.exists() {
                assert!(
                    std::env::var_os("LILAC_WASM_TESTS").is_none(),
                    "run rustup target add {target}"
                );
                eprintln!("{target} is not installed, skipping");
                return None;
            }
            let out = Path::new(env!("CARGO_TARGET_TMPDIR")).join("plugin");
            let status = Command::new(env!("CARGO"))
                .args(["build", "--release", "--target", target, "--target-dir"])
                .arg(&out)
                .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/plugin"))
                .status()
                .unwrap();
            assert!(status.success(), "the test plugin does not build");
            Some(out.join(target).join("release/test_plugin.wasm"))
        })
        .as_deref()
}

struct Network {
    lilac: Lilac,
    a: Server,
    b: Server,
}

impl Network {
    async fn start(extra: &str) -> Option<Self> {
        let wasm = plugin()?;
        let (a, b) = (Server::start().await, Server::start().await);
        let config = format!(
            "forwarding: {{ mode: none, secret: '' }}\nservers:\n  a: {{ address: 127.0.0.1:{} }}\n  b: {{ address: 127.0.0.1:{} }}\n  locked: {{ address: 127.0.0.1:{} }}\npriorities: [a, locked]\nantibot: {{ connections-per-ip-per-second: 100, max-accounts-per-ip: 50, max-connections-per-ip: 50 }}\n{extra}",
            a.port, b.port, b.port
        );
        let lilac = Lilac::start_with(&config, 0, |dir| {
            std::fs::create_dir_all(dir.join("plugins")).unwrap();
            std::fs::copy(wasm, dir.join("plugins/test.wasm")).unwrap();
        })
        .await;
        lilac.wait_for("Loaded plugin test").await;
        Some(Self { lilac, a, b })
    }

    async fn player(&self, v: i32, name: &str) -> Bot {
        // The one with this name from the round before may still be leaving.
        loop {
            let mut bot = Bot::join(self.lilac.port, v, name).await;
            let first = bot.wait_for("").await;
            if first.contains("already connected") {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
            assert_eq!(first, "game");
            // Past the antibot's fast-chat window.
            tokio::time::sleep(Duration::from_millis(900)).await;
            return bot;
        }
    }
}

const VERSIONS: [i32; 2] = [V1_8, V1_20_4];

#[tokio::test]
async fn events_and_services() {
    let Some(net) = Network::start("permissions: { players: { Boss: [test.secret] } }").await
    else {
        return;
    };
    for v in VERSIONS {
        let mut p = net.player(v, "Steve").await;
        p.chat("/hello x y");
        p.wait_for("hello from").await;
        p.chat("/log");
        let log = p.wait_for("log:").await;
        for want in [
            "choose Some(\"a\")",
            "pre_connect None a",
            "joined Steve",
            "connected None a",
        ] {
            assert!(log.contains(want), "{want} is missing in {log}");
        }
        // The plugin's message reached the server, which was told about the channel first.
        let seen = net.a.seen();
        let register = seen
            .iter()
            .position(|s| s.contains("test:channel") && s.to_lowercase().contains("register"));
        let hi = seen.iter().position(|s| s == "message test:channel hi");
        assert!(register.unwrap() < hi.unwrap(), "{seen:?}");

        // Messages on the plugin's channel go to the plugin and no further.
        net.a.message_everyone("test:channel", b"up");
        net.a.message_everyone("other:channel", b"pass");
        assert!(p.wait_for("message ").await.contains("other:channel pass"));
        let mut body = Vec::new();
        body.put_string("test:channel");
        body.put_slice(b"down");
        p.send(PacketKind::PluginMessage, body);
        tokio::time::sleep(Duration::from_millis(200)).await;
        p.chat("/log");
        let log = p.wait_for("log:").await;
        assert!(log.contains("message Side::Server [117, 112]"), "{log}");
        assert!(log.contains("message Side::Client"), "{log}");
        assert!(!net.a.seen().iter().any(|s| s.contains("down")));

        p.chat("/query");
        let q = p.wait_for("query").await;
        assert!(
            q.contains(r#"query 2 "Ana" [0, 255] None unique=true"#),
            "{q}"
        );
        p.chat("/hash");
        assert!(p.wait_for("hash").await.contains("Ok(true) Ok(false)"));
        p.chat("/files");
        let f = p.wait_for("files").await;
        assert!(
            f.contains("outside=false") && f.ends_with("true true"),
            "{f}"
        );
        assert!(f.contains("test.db") && f.contains("starts.txt"), "{f}");

        p.chat("/ui");
        if v >= 107 {
            p.wait_for("times 1 2 3").await;
        }
        p.wait_for("subtitle small").await;
        p.wait_for("title Big").await;
        p.wait_for("action ").await;
        if v >= 107 {
            p.wait_for("bossbar add boss 1 3 2").await;
            p.wait_for("bossbar progress 0.25").await;
        }
        p.wait_for("ui done").await;

        // Suggestions come from the plugin and are filtered by what was typed.
        let mut body = Vec::new();
        if v >= 393 {
            body.put_varint(9);
        }
        body.put_string("/hello t");
        if v < 393 {
            body.push(0);
        }
        p.send(PacketKind::TabCompleteRequest, body);
        assert_eq!(p.wait_for("tab").await, "tab two");

        // A command only for some.
        p.chat("/hidden");
        p.wait_for("permission").await;
        let mut boss = net.player(v, "Boss").await;
        boss.chat("/hidden");
        boss.wait_for("the secret").await;

        // Moving: the boss bar comes along (new clients forget it on the way).
        p.chat("/server b");
        p.wait_for("game").await;
        if v >= 107 {
            p.wait_for("bossbar add boss 0.25").await;
        }
        p.chat("/log");
        let log = p.wait_for("log:").await;
        assert!(log.contains("connected Some(\"a\") b"), "{log}");
        p.chat("/server never");
        p.wait_for("pre_command said no").await;
        p.chat("/server locked");
        p.wait_for("locked").await;
    }
}

#[tokio::test]
async fn logins_and_kicks() {
    let Some(net) = Network::start("").await else {
        return;
    };
    let mut p = Bot::join(net.lilac.port, V1_8, "Denied").await;
    assert!(p.wait_for("kick").await.contains("not you"));
    let ping = ping_json(net.lilac.port).await;
    assert_eq!(ping["players"]["online"], 1234);
    assert!(ping["description"].to_string().contains("wasm"));

    for v in VERSIONS {
        let mut seven = net.player(v, "Seven").await;
        net.b.crash(); // not needed, and nobody may end up there
        seven.chat("/hello");
        seven.wait_for("hello").await;
    }
    let Some(net) = Network::start("").await else {
        return;
    };
    for v in VERSIONS {
        let mut second = net.player(v, "Second").await;
        second.chat("/hello");
        assert!(second.wait_for("hello").await.contains("Some(\"b\")"));

        // Kicked: the plugin picks b.
        let mut p = net.player(v, "Steve").await;
        net.a.kick_everyone("to b");
        p.wait_for("game").await;
        p.chat("/hello");
        assert!(p.wait_for("hello").await.contains("Some(\"b\")"));

        // The next one is on a; the only other server in priorities is locked,
        // so the kick stands.
        let mut p = net.player(v, "Alex").await;
        net.a.kick_everyone("to locked");
        assert!(p.wait_for("kick").await.contains("to locked"));
    }
    // 1.19.1+ servers are told the player's UUID, so the plugin's choice shows there.
    let _seven = net.player(V1_20_4, "Seven").await;
    let joined = net.a.wait_for("join Seven").await;
    assert!(joined.ends_with("-000000000007"), "{joined}");
}

#[tokio::test]
async fn handlers_overlap() {
    let Some(net) = Network::start("").await else {
        return;
    };
    let mut slow = net.player(V1_8, "Slow").await;
    let mut fast = net.player(V1_8, "Fast").await;
    slow.chat("wait");
    tokio::time::sleep(Duration::from_millis(100)).await;
    let t = Instant::now();
    fast.chat("quick");
    // Both were counted before the first one was done.
    assert!(fast.wait_for("quick").await.contains("quick 2"));
    assert!(t.elapsed() < Duration::from_millis(400));
    assert!(slow.wait_for("wait").await.contains("wait 2"));
    // A command does not hold up its player.
    slow.chat("/slow");
    slow.chat("/hello");
    slow.wait_for("hello").await;
    slow.wait_for("slow done").await;
}

#[tokio::test]
async fn crashes_stop_only_the_plugin() {
    let Some(mut net) = Network::start("").await else {
        return;
    };
    for (n, (command, why)) in [
        ("/crash", "asked to crash"),
        ("/spin", "crashed"),
        ("/eat", "crashed"),
    ]
    .into_iter()
    .enumerate()
    {
        // A new proxy each time, so the wait before the restart stays short.
        if n > 0 {
            net = Network::start("").await.unwrap();
        }
        let mut p = net.player(V1_20_4, "Steve").await;
        p.chat("/ui");
        p.wait_for("ui done").await;
        p.chat(command);
        net.lilac.wait_for(why).await;
        net.lilac.wait_for("starting again").await;
        // Its boss bar is gone, the player is still there, and what the
        // fail-closed plugin guards stays shut.
        p.wait_for("bossbar remove").await;
        p.chat("anyone?");
        p.wait_for("Something went wrong").await;
        p.chat("/server b");
        p.wait_for("Something went wrong").await;
        let mut late = Bot::join(net.lilac.port, V1_20_4, "Late").await;
        assert!(late.wait_for("kick").await.contains("went wrong"));
        // Then it is back.
        net.lilac.wait_for("start number 2").await;
        net.lilac.wait_for("running again").await;
        p.chat("back");
        p.wait_for("back 1").await;
    }
}

#[tokio::test]
async fn reload_and_stop_are_clean() {
    let Some(mut net) = Network::start("").await else {
        return;
    };
    let mut p = net.player(V1_20_4, "Steve").await;
    net.lilac.console("lilac plugins reload");
    net.lilac.wait_for("shutdown").await;
    net.lilac.wait_for("start number 2").await;
    p.chat("hi");
    p.wait_for("hi 1").await;
    // A broken file does not open the door the plugin guarded.
    std::fs::write(net.lilac.dir.join("plugins/test.wasm"), "broken").unwrap();
    net.lilac.console("lilac plugins reload");
    net.lilac.wait_for("failed to load").await;
    p.chat("hi");
    p.wait_for("Something went wrong").await;
    net.lilac.console("stop");
    p.wait_for("restarting").await;
}
