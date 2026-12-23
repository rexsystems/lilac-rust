use super::*;
use crate::config::Config;
use crate::proxy::PlayerInfo;
use tokio::sync::mpsc::UnboundedReceiver;

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("lilac-plugins-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn player(name: &str) -> (Arc<PlayerHandle>, UnboundedReceiver<SessionCmd>) {
    let (tx, rx) = mpsc::unbounded_channel();
    let handle = PlayerHandle {
        info: PlayerInfo {
            name: name.into(),
            uuid: uuid::Uuid::new_v4(),
            ip: "127.0.0.1".parse().unwrap(),
            version: 47,
            host: "localhost".into(),
            host_suffix: String::new(),
            properties: vec![],
            premium: false,
        },
        server: RwLock::new(Some("lobby".into())),
        tx,
    };
    (Arc::new(handle), rx)
}

/// A proxy with servers a, b and c and these plugins.
async fn proxy(name: &str, plugins: &[(&str, &str)]) -> (Arc<Proxy>, PathBuf) {
    let d = dir(name);
    std::fs::create_dir_all(d.join("plugins")).unwrap();
    for (file, src) in plugins {
        std::fs::write(d.join("plugins").join(file), src).unwrap();
    }
    let yml = "forwarding: { mode: none, secret: '' }\nservers: { a: { address: x }, b: { address: x }, c: { address: x } }\npriorities: [a]\nplugins: { event-timeout-ms: 300 }";
    let p = Proxy::new(
        Config::parse(yml).unwrap(),
        d.join("lilac.yml"),
        d.join("data"),
    )
    .unwrap();
    p.plugins().load_all().await;
    (p, d)
}

fn text(cmd: SessionCmd) -> String {
    match cmd {
        SessionCmd::Message(m) => m.plain(),
        other => format!("{other:?}"),
    }
}

async fn next(rx: &mut UnboundedReceiver<SessionCmd>) -> String {
    let cmd = timeout(Duration::from_secs(5), rx.recv()).await;
    text(cmd.expect("nothing arrived").unwrap())
}

#[tokio::test]
async fn bundled_plugins_load_cleanly() {
    let d = dir("bundled");
    let host = PluginHost::new(d.clone(), Weak::new());
    host.load_all().await;
    assert_eq!(
        host.names(),
        [
            "announcer",
            "chatguard",
            "discordlog",
            "hub",
            "maintenance",
            "messages",
            "staffchat"
        ]
    );
    // Their config files were written with the defaults.
    let yml = std::fs::read_to_string(d.join("maintenance.yml")).unwrap();
    assert!(yml.contains("lilac.maintenance.bypass"));
    let (p, _rx) = player("Steve");
    let cmds = host.command_names(|_| true);
    for c in [
        "maintenance",
        "hub",
        "lobby",
        "staffchat",
        "sc",
        "msg",
        "r",
        "find",
        "socialspy",
        "ignore",
    ] {
        assert!(cmds.iter().any(|n| n == c), "missing /{c}: {cmds:?}");
    }
    // Without permissions only the open commands show.
    let open = host.command_names(|_| false);
    assert!(open.iter().any(|n| n == "msg") && !open.iter().any(|n| n == "maintenance"));
    let got = host.complete("maintenance", &p, &["o".into()]).unwrap();
    assert_eq!(got.await, ["on", "off", "add", "remove", "list"]);
    let _ = std::fs::remove_dir_all(d);
}

#[tokio::test]
async fn events_commands_config_and_data() {
    let d = dir("api");
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join("test.yml"), "word: banana\nnested:\n  b: 5\n").unwrap();
    std::fs::write(
        d.join("test.lua"),
        r#"
        local cfg = lilac.config({ word = "apple", nested = { a = 1, b = 2 } })
        assert(cfg.word == "banana" and cfg.nested.a == 1 and cfg.nested.b == 5)
        local data = lilac.load()
        data.count = (data.count or 0) + 1
        lilac.save(data)
        lilac.on("chat", function(p, msg) if msg:find(cfg.word) then return false end end)
        lilac.on("login", function(p) if p.name == "Banned" then return "<red>no" end end)
        lilac.on("ping", function(ping) ping.motd = "hi " .. ping.ip; ping.online = 42; return ping end)
        lilac.command({ name = "Test", aliases = {"t"}, run = function(s, args) end,
            suggest = function(s, args) return { "x" .. args[1] } end })
        "#,
    )
    .unwrap();
    let host = PluginHost::new(d.clone(), Weak::new());
    host.load_all().await;
    let (p, _rx) = player("Alex");
    assert_eq!(host.chat(&p, "i like banana").await, Err(String::new()));
    assert_eq!(host.chat(&p, "i like pears").await, Ok(()));
    let mut info = player("Banned").0.info.clone();
    assert_eq!(host.login(&mut info).await, Err("<red>no".into()));
    info.name = "Alex".into();
    assert_eq!(host.login(&mut info).await, Ok(()));
    let ping = host
        .ping(PingInfo {
            ip: "9.9.9.9".into(),
            version: 47,
            motd: "x".into(),
            version_name: "L".into(),
            online: 1,
            max: 10,
        })
        .await;
    assert_eq!(
        (ping.motd.as_str(), ping.online, ping.max),
        ("hi 9.9.9.9", 42, 10)
    );
    assert_eq!(host.complete("T", &p, &["y".into()]).unwrap().await, ["xy"]);
    assert!(host.complete("nope", &p, &[]).is_none());
    let data = std::fs::read_to_string(d.join("data/test.json")).unwrap();
    assert!(data.contains("\"count\": 1"), "{data}");
    // Reloading runs the plugin again with its saved data.
    host.reload().await;
    let data = std::fs::read_to_string(d.join("data/test.json")).unwrap();
    assert!(data.contains("\"count\": 2"), "{data}");
    let _ = std::fs::remove_dir_all(d);
}

#[tokio::test]
async fn a_broken_plugin_does_not_stop_the_others() {
    let d = dir("broken");
    std::fs::create_dir_all(&d).unwrap();
    for (file, src) in [
        ("a.lua", "this is not lua"),
        ("b.lua", "lilac.on('chat', function() error('boom') end)"),
        ("c.lua", "lilac.on('chat', function() return false end)"),
        ("d.wasm", "this is not wasm"),
    ] {
        std::fs::write(d.join(file), src).unwrap();
    }
    let host = PluginHost::new(d.clone(), Weak::new());
    host.load_all().await;
    assert_eq!(host.names(), ["b", "c"]);
    assert!(host.chat(&player("x").0, "hello").await.is_err());
    let _ = std::fs::remove_dir_all(d);
}

#[tokio::test]
async fn higher_priorities_run_first_then_names() {
    let say = |who: &str, priority: i32| {
        format!(
            "lilac.on('chat', function(p, m) lilac.message(p.name, '{who}'); if m == '{who}' then return false, 'no from {who}' end end, {priority})"
        )
    };
    let (a, b, c) = (say("a", 0), say("b", 10), say("c", 0));
    let (proxy, d) = proxy("order", &[("a.lua", &a), ("b.lua", &b), ("c.lua", &c)]).await;
    let (p, mut rx) = player("Steve");
    proxy.players.insert(p.info.uuid, p.clone());
    assert_eq!(proxy.plugins().chat(&p, "hi").await, Ok(()));
    for want in ["b", "a", "c"] {
        assert_eq!(next(&mut rx).await, want);
    }
    // The first no ends it.
    assert_eq!(proxy.plugins().chat(&p, "a").await, Err("no from a".into()));
    assert_eq!(next(&mut rx).await, "b");
    assert_eq!(next(&mut rx).await, "a");
    assert!(rx.try_recv().is_err());
    let _ = std::fs::remove_dir_all(d);
}

#[tokio::test]
async fn a_redirect_can_not_get_past_a_guard() {
    // The guard allows b and answers before "mover" sends the player on to c.
    let guard = "lilac.on('pre_connect', function(p, from, to) if to == 'c' then return false, 'locked' end end, 100)";
    let mover = "lilac.on('pre_connect', function(p, from, to) if to == 'b' then return { server = 'c' } end end)";
    let (proxy, d) = proxy("redirect", &[("guard.lua", guard), ("mover.lua", mover)]).await;
    let (p, _rx) = player("Steve");
    let ask = |to: &'static str| proxy.plugins().pre_connect(&p.info, None, to);
    assert_eq!(ask("a").await, Ok("a".into()));
    assert_eq!(ask("b").await, Err("locked".into()));
    // Two plugins that disagree forever end in a no.
    std::fs::write(
        d.join("plugins/guard.lua"),
        "lilac.on('pre_connect', function(p, from, to) if to == 'c' then return { server = 'b' } end end)",
    )
    .unwrap();
    proxy.plugins().reload().await;
    assert_eq!(ask("b").await, Err(String::new()));
    let _ = std::fs::remove_dir_all(d);
}

#[tokio::test]
async fn login_decisions() {
    let src = r#"
        lilac.on("pre_login", function(p)
          if p.name == "Offline" then return { online_mode = false } end
          if p.name == "Bad" then return "go away" end
        end)
        lilac.on("login", function(p)
          return { uuid = "00000000-0000-0000-0000-000000000007" }
        end)
        lilac.on("choose_server", function(p, server)
          assert(server == "a")
          return { server = p.name == "Lost" and "nowhere" or "b" }
        end)
        lilac.on("kick", function(p, server, reason)
          if reason == "restart" then return { server = "c" } end
          if reason == "ban" then return { deny = "bye" } end
        end)
    "#;
    let (proxy, d) = proxy("login", &[("x.lua", src)]).await;
    let host = proxy.plugins();
    let pre = |name: &str| PreLogin {
        name: name.into(),
        ip: "1.2.3.4".into(),
        protocol: 47,
        host: "h".into(),
        claimed_uuid: None,
        online_mode: true,
    };
    assert_eq!(host.pre_login(pre("Steve")).await, Ok(true));
    assert_eq!(host.pre_login(pre("Offline")).await, Ok(false));
    assert_eq!(host.pre_login(pre("Bad")).await, Err("go away".into()));
    let (p, _rx) = player("Steve");
    let mut info = p.info.clone();
    host.login(&mut info).await.unwrap();
    assert_eq!(info.uuid, uuid::Uuid::from_u128(7));
    let first = Some("a".to_string());
    assert_eq!(
        host.choose_server(&info, first.clone()).await,
        Ok(Some("b".into()))
    );
    info.name = "Lost".into();
    assert_eq!(host.choose_server(&info, first.clone()).await, Ok(first));
    for (reason, want) in [
        ("restart", AfterKick::Server("c".into())),
        ("ban", AfterKick::Disconnect("bye".into())),
        ("x", AfterKick::Default),
    ] {
        assert_eq!(host.kicked(&p, "a", reason).await, want);
    }
    let _ = std::fs::remove_dir_all(d);
}

#[tokio::test]
async fn fail_closed_plugins_refuse_when_they_break() {
    let src = r#"
        lilac.fail_closed()
        lilac.on("chat", function(p, m)
          if m == "crash" then error("boom") end
          if m == "slow" then lilac.sleep(60) end
        end)
        lilac.on("ping", function() error("boom") end)
    "#;
    let open = src.replace("lilac.fail_closed()", "");
    let (closed, d1) = proxy("closed", &[("x.lua", src)]).await;
    let (open, d2) = proxy("open", &[("x.lua", &open)]).await;
    let (p, _rx) = player("Steve");
    assert_eq!(closed.plugins().chat(&p, "fine").await, Ok(()));
    for m in ["crash", "slow"] {
        let got = closed.plugins().chat(&p, m).await.unwrap_err();
        assert!(got.contains("Something went wrong"), "{got}");
        assert_eq!(open.plugins().chat(&p, m).await, Ok(()), "{m}");
    }
    // The file is there but broken now: what it guarded stays shut.
    for (proxy, d) in [(&closed, &d1), (&open, &d2)] {
        std::fs::write(d.join("plugins/x.lua"), "not lua").unwrap();
        proxy.plugins().reload().await;
    }
    assert!(closed.plugins().chat(&p, "fine").await.is_err());
    assert_eq!(closed.plugins().names(), ["x (not running)"]);
    assert_eq!(open.plugins().chat(&p, "fine").await, Ok(()));
    // Taking the file away takes the guard away.
    std::fs::remove_file(d1.join("plugins/x.lua")).unwrap();
    closed.plugins().reload().await;
    assert_eq!(closed.plugins().chat(&p, "fine").await, Ok(()));
    let _ = std::fs::remove_dir_all(d1);
    let _ = std::fs::remove_dir_all(d2);
}

#[tokio::test]
async fn required_plugins_must_run() {
    let (proxy, d) = proxy("required", &[]).await;
    std::fs::write(
        d.join("lilac.yml"),
        "forwarding: { mode: none, secret: '' }\nplugins: { required: [auth] }",
    )
    .unwrap();
    proxy.reload().unwrap();
    let pre = PreLogin {
        name: "Steve".into(),
        ip: "1.2.3.4".into(),
        protocol: 47,
        host: "h".into(),
        claimed_uuid: None,
        online_mode: false,
    };
    assert!(proxy.plugins().pre_login(pre.clone()).await.is_err());
    std::fs::write(d.join("plugins/auth.lua"), "").unwrap();
    proxy.plugins().reload().await;
    assert_eq!(proxy.plugins().pre_login(pre).await, Ok(false));
    let _ = std::fs::remove_dir_all(d);
}

#[tokio::test]
async fn waiting_handlers_overlap_and_news_starts_in_order() {
    let src = r#"
        lilac.on("join", function(p)
          lilac.message(p.name, "join")
          lilac.sleep(0.3)
          lilac.message(p.name, "join done")
        end)
        lilac.on("connected", function(p, from, to) lilac.message(p.name, "connected " .. tostring(from)) end)
        lilac.on("switch", function(p, from, to) lilac.message(p.name, "switch " .. from .. " " .. to) end)
        lilac.on("leave", function(p) lilac.message(p.name, "leave") end)
        lilac.command({ name = "wait", run = function(s) lilac.message(s.name, "run"); lilac.sleep(0.1) end })
    "#;
    let (proxy, d) = proxy("async", &[("x.lua", src)]).await;
    let (p, mut rx) = player("Steve");
    proxy.players.insert(p.info.uuid, p.clone());
    let host = proxy.plugins();
    host.joined(&p);
    host.connected(&p, None, "a");
    host.connected(&p, Some("a".into()), "b");
    assert_eq!(host.run_command(&proxy, "wait", Some(&p), &[]), Some(true));
    assert_eq!(host.run_command(&proxy, "nope", Some(&p), &[]), None);
    host.left(&p);
    for want in [
        "join",
        "connected nil",
        "connected a",
        "switch a b",
        "run",
        "leave",
        "join done",
    ] {
        assert_eq!(next(&mut rx).await, want);
    }
    let _ = std::fs::remove_dir_all(d);
}

#[tokio::test]
async fn stopping_tells_plugins_who_left() {
    let src = "lilac.on('leave', function(p) lilac.save({ last = p.name }) end)";
    let (proxy, d) = proxy("stop", &[("x.lua", src)]).await;
    proxy.plugins().left(&player("Steve").0);
    proxy.plugins().stop().await;
    let saved = std::fs::read_to_string(d.join("plugins/data/x.json")).unwrap();
    assert!(saved.contains("Steve"), "{saved}");
    let _ = std::fs::remove_dir_all(d);
}

#[tokio::test]
async fn lua_services() {
    let src = r#"
        local db = lilac.database("sqlite:points.db")
        db:execute("CREATE TABLE points (name TEXT PRIMARY KEY, n INTEGER, note TEXT)")
        assert(db:execute("INSERT INTO points VALUES (?, ?, ?)", "Steve", 5, nil) == 1)
        local ok, err = pcall(db.execute, db, "INSERT INTO points VALUES (?, ?, ?)", "Steve", 5, nil)
        assert(not ok and tostring(err):find("UNIQUE"), err)
        db:transaction({
          { "UPDATE points SET n = n + ? WHERE name = ?", 2, "Steve" },
          { "INSERT INTO points VALUES (?, ?, ?)", "Alex", 1.5, "hi" },
        })
        local rows = db:query("SELECT * FROM points ORDER BY name")
        assert(#rows == 2 and rows[1].n == 1.5 and rows[1].note == "hi")
        assert(rows[2].name == "Steve" and rows[2].n == 7 and rows[2].note == nil)
        assert(not pcall(lilac.database, "sqlite:../up.db"))

        local hash = lilac.hash_password("hunter22", "argon2id")
        assert(lilac.verify_password("hunter22", hash) and not lilac.verify_password("x", hash))
        local t = lilac.json_decode(lilac.json_encode({ a = { 1, 2 } }))
        assert(t.a[2] == 2)
        local r, err = lilac.http({ url = "http://127.0.0.1:1/", timeout = 2 })
        assert(r == nil and type(err) == "string")

        lilac.command({ name = "ui", run = function(s)
          assert(lilac.title(s.name, { title = "<red>T", subtitle = "S", stay = 2 }))
          assert(lilac.action_bar(s.uuid, "bar"))
          assert(lilac.boss_bar(s.name, "x", { text = "boss", progress = 0.5, color = "red", style = "notched6" }))
          assert(lilac.hide_boss_bar(s.name, "x"))
          assert(lilac.send_to_server(s.name, "my:channel", "\0\255"))
          assert(not lilac.action_bar("Nobody", "bar"))
          lilac.message(s.name, "all good")
        end })
    "#;
    let (proxy, d) = proxy("services", &[("x.lua", src)]).await;
    assert_eq!(proxy.plugins().names(), ["x"]);
    assert!(d.join("plugins/data/x/points.db").exists());
    let (p, mut rx) = player("Steve");
    proxy.players.insert(p.info.uuid, p.clone());
    proxy.plugins().run_command(&proxy, "ui", Some(&p), &[]);
    let mut got = Vec::new();
    loop {
        let t = next(&mut rx).await;
        if t == "all good" {
            break;
        }
        got.push(t);
    }
    assert!(got[0].starts_with("Title") && got[0].contains("times: (10, 40, 20)"));
    assert!(got[1].starts_with("ActionBar"));
    assert!(got[2].contains("color: 2, style: 1"), "{}", got[2]);
    assert!(got[3].contains("bar: None"));
    assert!(got[4].contains("data: [0, 255]"));
    let _ = std::fs::remove_dir_all(d);
}

#[tokio::test]
async fn plugin_messages_only_on_registered_channels() {
    let src = r#"
        lilac.channel("my:channel")
        lilac.on("plugin_message", function(p, channel, data, source)
          return not (data == "\0x" and source == "client")
        end)
    "#;
    let (proxy, d) = proxy("channels", &[("x.lua", src)]).await;
    let (p, _rx) = player("Steve");
    let host = proxy.plugins();
    assert_eq!(host.channels(), ["my:channel"]);
    assert!(host.wants_channel("my:channel") && !host.wants_channel("other"));
    assert!(
        !host
            .plugin_message(&p, Side::Client, "my:channel", b"\0x")
            .await
    );
    assert!(
        host.plugin_message(&p, Side::Server, "my:channel", b"\0x")
            .await
    );
    assert!(host.plugin_message(&p, Side::Client, "other", b"\0x").await);
    let _ = std::fs::remove_dir_all(d);
}
