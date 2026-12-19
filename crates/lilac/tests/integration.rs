//! Starts the real `lilac` binary and talks to it with a scripted client and
//! a scripted backend built on lilac-protocol. Covers forwarding, login,
//! configuration, server list ping and the antibot.

use hmac::{Hmac, Mac};
use lilac_protocol::buf::Writer;
use lilac_protocol::codec::{Packet, PacketReader, PacketWriter};
use lilac_protocol::packets::{Handshake, LoginStart};
use lilac_protocol::{id_of, Direction, PacketKind, State};
use sha2::Sha256;
use std::io::Write as _;
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use uuid::Uuid;

const V1_20_4: i32 = 765;
const V1_8: i32 = 47;
const V26_4_1: i32 = 779;

/// How a 26.4 backend turns compression on.
#[derive(Clone, Copy)]
enum Compress26 {
    /// Flag in login success (what a vanilla server does without encryption).
    InLoginSuccess,
    /// A separate "apply options" packet before login success.
    ApplyOptions,
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

struct Lilac {
    child: Child,
    port: u16,
}

impl Drop for Lilac {
    fn drop(&mut self) {
        let _ = self.child.kill();
    }
}

impl Lilac {
    async fn start(extra: &str, backend_port: u16) -> Lilac {
        // A port picked here can be taken by another test before Lilac binds
        // it, so wait for Lilac to say it is listening and retry otherwise.
        for _ in 0..5 {
            if let Some(l) = Self::try_start(extra, backend_port).await {
                return l;
            }
        }
        panic!("Lilac did not start");
    }

    async fn try_start(extra: &str, backend_port: u16) -> Option<Lilac> {
        use std::io::BufRead as _;
        let port = free_port();
        let dir = std::env::temp_dir().join(format!("lilac-it-{}", rand_u64()));
        std::fs::create_dir_all(&dir).unwrap();
        let online = if extra.contains("online-mode:") {
            ""
        } else {
            "online-mode: false\n"
        };
        let servers = if extra.contains("servers:") {
            String::new()
        } else {
            format!(
                "servers:\n  main: {{ address: 127.0.0.1:{backend_port} }}\npriorities: [main]\n"
            )
        };
        let cfg = format!("bind: 127.0.0.1:{port}\n{online}{servers}{extra}\n");
        std::fs::write(dir.join("lilac.yml"), cfg).unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_lilac"))
            .arg("--config")
            .arg(dir.join("lilac.yml"))
            .arg("--data")
            .arg(dir.join("data"))
            .env("NO_COLOR", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut lines = std::io::BufReader::new(stdout).lines();
            let mut sent = false;
            for line in lines.by_ref().map_while(Result::ok) {
                if !sent && line.contains("listening on") {
                    let _ = tx.send(());
                    sent = true;
                }
            }
        });
        let ready =
            tokio::task::spawn_blocking(move || rx.recv_timeout(Duration::from_secs(20)).is_ok())
                .await
                .unwrap();
        let mut lilac = Lilac { child, port };
        if !ready {
            let _ = lilac.child.kill();
            return None;
        }
        Some(lilac)
    }

    fn console(&mut self, line: &str) {
        let stdin = self.child.stdin.as_mut().unwrap();
        writeln!(stdin, "{line}").unwrap();
        stdin.flush().unwrap();
    }
}

fn rand_u64() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u64(std::process::id() as u64);
    h.finish()
        ^ std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64
}

struct Peer {
    r: PacketReader<OwnedReadHalf>,
    w: PacketWriter<OwnedWriteHalf>,
}

impl Peer {
    fn new(s: TcpStream) -> Self {
        let (r, w) = s.into_split();
        Self {
            r: PacketReader::new(r),
            w: PacketWriter::new(w),
        }
    }

    async fn read(&mut self) -> Option<Packet> {
        timeout(Duration::from_secs(5), self.r.read())
            .await
            .expect("timed out")
            .ok()
            .flatten()
    }
}

/// What the scripted backend saw.
#[derive(Debug, Default, Clone)]
struct Seen {
    host: String,
    name: String,
    forwarded: Option<(String, Uuid, String)>,
}

/// A backend that speaks just enough protocol: optional Velocity forwarding,
/// login success, (1.20.2+) configuration, then a join game packet.
async fn backend(listener: TcpListener, v: i32, velocity_secret: Option<&'static str>) -> Seen {
    backend_with(listener, v, velocity_secret, Compress26::InLoginSuccess).await
}

async fn backend_with(
    listener: TcpListener,
    v: i32,
    velocity_secret: Option<&'static str>,
    mode: Compress26,
) -> Seen {
    let (s, _) = listener.accept().await.unwrap();
    let mut p = Peer::new(s);
    let hs = p.read().await.unwrap();
    let hs = Handshake::read(&mut hs.reader()).unwrap();
    let ls = p.read().await.unwrap();
    let ls = LoginStart::read(&mut ls.reader(), v).unwrap();
    let mut seen = Seen {
        host: hs.host.clone(),
        name: ls.name.clone(),
        forwarded: None,
    };
    if let Some(secret) = velocity_secret {
        let mut body = Vec::new();
        body.put_varint(7);
        body.put_string("velocity:player_info");
        body.put_u8(1);
        p.w.send(
            id_of(
                State::Login,
                Direction::Clientbound,
                v,
                PacketKind::LoginPayloadRequest,
            )
            .unwrap(),
            &body,
        )
        .await
        .unwrap();
        let resp = p.read().await.unwrap();
        let mut r = resp.reader();
        assert_eq!(r.varint().unwrap(), 7);
        assert!(r.bool().unwrap(), "proxy understood the forwarding request");
        let data = r.rest();
        let (sig, payload) = data.split_at(32);
        let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(payload);
        mac.verify_slice(sig)
            .expect("forwarding signature is valid");
        let mut r = lilac_protocol::Reader::new(payload);
        assert_eq!(r.varint().unwrap(), 1);
        let ip = r.string(64).unwrap().to_string();
        let uuid = r.uuid().unwrap();
        let name = r.string(16).unwrap().to_string();
        seen.forwarded = Some((ip, uuid, name));
    }
    let mut compress_after_success = false;
    if v >= 778 {
        // Announce a threshold; 26.4 starts compressing only when told so.
        let mut t = Vec::new();
        t.put_varint(64);
        p.w.send(3, &t).await.unwrap();
        if let Compress26::ApplyOptions = mode {
            p.w.send(6, &[2]).await.unwrap();
            p.w.set_compression(Some(64), 4);
            let ack = p.read().await.unwrap();
            assert_eq!(ack.id, 5, "options applied");
            p.r.set_compression(Some(64));
        } else {
            compress_after_success = true;
        }
    }
    // Login success.
    let mut body = Vec::new();
    if v >= 735 {
        body.put_uuid(&ls.uuid.unwrap_or_default());
    } else {
        body.put_string(&ls.uuid.unwrap_or_default().hyphenated().to_string());
    }
    body.put_string(&ls.name);
    if v >= 759 {
        body.put_varint(0);
    }
    if (766..768).contains(&v) {
        body.put_bool(true);
    }
    if v >= 776 {
        body.put_uuid(&Uuid::from_u128(99));
    }
    if v >= 778 {
        body.put_u8(if compress_after_success { 2 } else { 0 });
    }
    p.w.send(2, &body).await.unwrap();
    if compress_after_success {
        p.w.set_compression(Some(64), 4);
    }
    if v >= 764 {
        let ack = p.read().await.unwrap();
        if compress_after_success {
            p.r.set_compression(Some(64));
        }
        assert_eq!(
            ack.id,
            id_of(
                State::Login,
                Direction::Serverbound,
                v,
                PacketKind::LoginAcknowledged
            )
            .unwrap()
        );
        p.w.send(
            id_of(
                State::Configuration,
                Direction::Clientbound,
                v,
                PacketKind::FinishConfiguration,
            )
            .unwrap(),
            &[],
        )
        .await
        .unwrap();
        loop {
            let f = p.read().await.expect("client finished configuration");
            if f.id
                == id_of(
                    State::Configuration,
                    Direction::Serverbound,
                    v,
                    PacketKind::FinishConfiguration,
                )
                .unwrap()
            {
                break;
            }
        }
    }
    // A join game packet; the client below only checks its id.
    p.w.send(
        id_of(State::Play, Direction::Clientbound, v, PacketKind::Login).unwrap(),
        b"join",
    )
    .await
    .unwrap();
    // Keep the connection open for a moment.
    let _ = timeout(Duration::from_secs(2), p.read()).await;
    seen
}

enum JoinResult {
    Joined,
    Kicked(String),
    Closed,
}

async fn join(port: u16, v: i32, name: &str) -> JoinResult {
    join_peer(port, v, name).await.0
}

async fn join_peer(port: u16, v: i32, name: &str) -> (JoinResult, Option<Peer>) {
    let Ok(s) = TcpStream::connect(("127.0.0.1", port)).await else {
        return (JoinResult::Closed, None);
    };
    let mut p = Peer::new(s);
    let mut body = Vec::new();
    Handshake {
        protocol: v,
        host: "play.test".into(),
        port,
        next_state: 2,
    }
    .write(&mut body);
    p.w.queue(0, &body);
    let mut body = Vec::new();
    LoginStart {
        name: name.into(),
        uuid: Some(Uuid::nil()),
        key: None,
    }
    .write(v, &mut body);
    p.w.queue(0, &body);
    if p.w.flush().await.is_err() {
        return (JoinResult::Closed, None);
    }
    let mut announced: Option<usize> = None;
    let mut compress_after_ack = false;
    loop {
        let Some(pk) = p.read().await else {
            return (JoinResult::Closed, None);
        };
        // 26.4: the options byte at the end of login success says compression starts now.
        if v >= 778 && pk.id == 2 && pk.body().last() == Some(&2) {
            p.r.set_compression(Some(announced.unwrap_or(0)));
            compress_after_ack = true;
        }
        match (pk.id, v >= 764) {
            (0, _) => {
                let reason = pk.reader().string(262144).unwrap_or_default().to_string();
                return (JoinResult::Kicked(reason), None);
            }
            (3, _) => {
                let t = pk.reader().varint().unwrap();
                if v >= 778 {
                    announced = Some(t as usize);
                } else {
                    p.r.set_compression(Some(t as usize));
                    p.w.set_compression(Some(t as usize), 4);
                }
            }
            (2, true) => {
                p.w.send(
                    id_of(
                        State::Login,
                        Direction::Serverbound,
                        v,
                        PacketKind::LoginAcknowledged,
                    )
                    .unwrap(),
                    &[],
                )
                .await
                .unwrap();
                if compress_after_ack {
                    p.w.set_compression(announced, 4);
                }
                // Configuration: answer the finish packet, then expect join game.
                let fin = p.read().await.unwrap();
                assert_eq!(
                    fin.id,
                    id_of(
                        State::Configuration,
                        Direction::Clientbound,
                        v,
                        PacketKind::FinishConfiguration
                    )
                    .unwrap()
                );
                p.w.send(
                    id_of(
                        State::Configuration,
                        Direction::Serverbound,
                        v,
                        PacketKind::FinishConfiguration,
                    )
                    .unwrap(),
                    &[],
                )
                .await
                .unwrap();
                let jg = p.read().await.unwrap();
                assert_eq!(
                    jg.id,
                    id_of(State::Play, Direction::Clientbound, v, PacketKind::Login).unwrap()
                );
                return (JoinResult::Joined, Some(p));
            }
            (2, false) => {
                let jg = p.read().await.unwrap();
                assert_eq!(
                    jg.id,
                    id_of(State::Play, Direction::Clientbound, v, PacketKind::Login).unwrap()
                );
                return (JoinResult::Joined, Some(p));
            }
            (id, _) => panic!("unexpected login packet {id}"),
        }
    }
}

#[tokio::test]
async fn modern_forwarding_and_configuration() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bport = listener.local_addr().unwrap().port();
    let be = tokio::spawn(backend(listener, V1_20_4, Some("testsecret")));
    let lilac = Lilac::start("forwarding: { mode: modern, secret: testsecret }", bport).await;
    assert!(matches!(
        join(lilac.port, V1_20_4, "Alex").await,
        JoinResult::Joined
    ));
    let seen = be.await.unwrap();
    let (ip, uuid, name) = seen.forwarded.expect("backend got forwarding data");
    assert_eq!(ip, "127.0.0.1");
    assert_eq!(name, "Alex");
    // Offline UUID, like vanilla: nameUUIDFromBytes("OfflinePlayer:Alex").
    assert_eq!(uuid.get_version_num(), 3);
    assert_eq!(
        seen.host, "play.test",
        "modern forwarding keeps the real host"
    );
}

#[tokio::test]
async fn bungeeguard_forwarding_on_1_8() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bport = listener.local_addr().unwrap().port();
    let be = tokio::spawn(backend(listener, V1_8, None));
    let lilac = Lilac::start(
        "forwarding: { mode: bungeeguard, secret: guardtoken }\ncompression-threshold: 64",
        bport,
    )
    .await;
    assert!(matches!(
        join(lilac.port, V1_8, "Steve").await,
        JoinResult::Joined
    ));
    let seen = be.await.unwrap();
    let parts: Vec<&str> = seen.host.split('\0').collect();
    assert_eq!(parts[0], "play.test");
    assert_eq!(parts[1], "127.0.0.1");
    assert_eq!(parts[2].len(), 32, "uuid without dashes");
    assert!(parts[3].contains("bungeeguard-token") && parts[3].contains("guardtoken"));
    assert_eq!(seen.name, "Steve");
}

#[tokio::test]
async fn server_list_ping() {
    let lilac = Lilac::start(
        "forwarding: { mode: none, secret: '' }\nmax-players: 77",
        free_port(),
    )
    .await;
    let s = TcpStream::connect(("127.0.0.1", lilac.port)).await.unwrap();
    let mut p = Peer::new(s);
    let mut body = Vec::new();
    Handshake {
        protocol: V1_20_4,
        host: "localhost".into(),
        port: lilac.port,
        next_state: 1,
    }
    .write(&mut body);
    p.w.queue(0, &body);
    p.w.queue(0, &[]);
    p.w.flush().await.unwrap();
    let resp = p.read().await.unwrap();
    let json: serde_json::Value =
        serde_json::from_str(resp.reader().string(32767).unwrap()).unwrap();
    assert_eq!(json["version"]["protocol"], V1_20_4);
    assert_eq!(json["players"]["max"], 77);
    assert!(json["description"].to_string().contains("Lilac"));
    p.w.send(1, &42i64.to_be_bytes()).await.unwrap();
    let pong = p.read().await.unwrap();
    assert_eq!(pong.body(), 42i64.to_be_bytes());
}

#[tokio::test]
async fn antibot_kicks_and_firewall() {
    let bport = free_port();
    let lilac = Lilac::start(
        "forwarding: { mode: none, secret: '' }\nantibot:\n  connections-per-ip-per-second: 2\n  violations-before-ban: 3\n  ban-seconds: 60\n  reconnect: { mode: off }",
        bport,
    )
    .await;
    // Blacklisted nickname.
    match join(lilac.port, V1_20_4, "McStorm_01").await {
        JoinResult::Kicked(r) => assert!(r.contains("not allowed"), "{r}"),
        _ => panic!("bad nickname was not kicked"),
    }
    // Too many joins in one second from one IP, then the firewall drops the IP.
    let mut throttled = false;
    let mut dropped = false;
    for _ in 0..8 {
        match join(lilac.port, V1_20_4, "Steve").await {
            JoinResult::Kicked(r) if r.contains("too fast") => throttled = true,
            JoinResult::Closed => dropped = true,
            _ => {}
        }
    }
    assert!(throttled, "join flood was throttled");
    assert!(dropped, "repeat offender was firewalled");
}

#[tokio::test]
async fn reconnect_check_and_lockdown() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bport = listener.local_addr().unwrap().port();
    let be = tokio::spawn(backend(listener, V1_20_4, None));
    let mut lilac = Lilac::start(
        "forwarding: { mode: none, secret: '' }\nantibot:\n  reconnect: { mode: always, min-delay-ms: 200, max-delay-seconds: 10 }",
        bport,
    )
    .await;
    match join(lilac.port, V1_20_4, "Steve").await {
        JoinResult::Kicked(r) => assert!(r.contains("reconnect"), "{r}"),
        _ => panic!("first join should ask to reconnect"),
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        matches!(join(lilac.port, V1_20_4, "Steve").await, JoinResult::Joined),
        "second join passes"
    );
    be.await.unwrap();

    lilac.console("lilac lockdown on");
    tokio::time::sleep(Duration::from_millis(300)).await;
    match join(lilac.port, V1_20_4, "Steve").await {
        JoinResult::Kicked(r) => assert!(r.contains("not accepting"), "{r}"),
        _ => panic!("lockdown did not stop the join"),
    }
}

#[tokio::test]
async fn unsupported_version_gets_a_clear_message() {
    let lilac = Lilac::start("forwarding: { mode: none, secret: '' }", free_port()).await;
    match join(lilac.port, 5, "Steve").await {
        JoinResult::Kicked(r) => assert!(r.contains("1.8-26.4.1"), "{r}"),
        _ => panic!("old protocol was not kicked"),
    }
}

#[tokio::test]
async fn minecraft_26_4_compression_both_ways() {
    for mode in [Compress26::InLoginSuccess, Compress26::ApplyOptions] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bport = listener.local_addr().unwrap().port();
        let be = tokio::spawn(backend_with(listener, V26_4_1, Some("s"), mode));
        let lilac = Lilac::start(
            "forwarding: { mode: modern, secret: s }\ncompression-threshold: 32",
            bport,
        )
        .await;
        assert!(matches!(
            join(lilac.port, V26_4_1, "Alex").await,
            JoinResult::Joined
        ));
        let seen = be.await.unwrap();
        assert_eq!(seen.forwarded.unwrap().2, "Alex");
    }
}

/// A fake session server: answers one hasJoined request and reports the serverId it got.
async fn session_server(listener: TcpListener) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (mut s, _) = listener.accept().await.unwrap();
    let mut buf = vec![0u8; 4096];
    let n = s.read(&mut buf).await.unwrap();
    let req = String::from_utf8_lossy(&buf[..n]).to_string();
    let line = req.lines().next().unwrap_or_default().to_string();
    let server_id = line
        .split(['?', '&', ' '])
        .find_map(|kv| kv.strip_prefix("serverId="))
        .unwrap_or_default()
        .to_string();
    let body = r#"{"id":"069a79f444e94726a5befca90e38aaf5","name":"Notch","properties":[]}"#;
    let resp = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(resp.as_bytes()).await.unwrap();
    server_id
}

#[tokio::test]
async fn minecraft_26_4_online_mode_key_exchange() {
    // Needs Java 11+ for the independent client; skipped where it is missing.
    if Command::new("java").arg("-version").output().is_err() {
        eprintln!("java not found, skipping");
        return;
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bport = listener.local_addr().unwrap().port();
    let be = tokio::spawn(backend(listener, V26_4_1, Some("s")));
    let sessions = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sport = sessions.local_addr().unwrap().port();
    let ss = tokio::spawn(session_server(sessions));
    let lilac = Lilac::start(
        &format!(
            "online-mode: true\nsession-server: http://127.0.0.1:{sport}\ncompression-threshold: -1\nforwarding: {{ mode: modern, secret: s }}"
        ),
        bport,
    )
    .await;
    let client = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/kex/KexClient.java"
    );
    let port = lilac.port.to_string();
    let out = tokio::task::spawn_blocking(move || {
        Command::new("java")
            .args([client, &port, &V26_4_1.to_string(), "Notch"])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(
        out.status.success() && stdout.contains("OK"),
        "client failed:\n{stdout}\n{stderr}"
    );
    let client_hash = stdout
        .lines()
        .find_map(|l| l.strip_prefix("HASH "))
        .unwrap()
        .to_string();
    assert_eq!(
        ss.await.unwrap(),
        client_hash,
        "proxy and client agree on the session hash"
    );
    let seen = be.await.unwrap();
    let (_, uuid, name) = seen.forwarded.unwrap();
    assert_eq!(name, "Notch");
    assert_eq!(
        uuid.simple().to_string(),
        "069a79f444e94726a5befca90e38aaf5",
        "profile from the session server"
    );
}

#[tokio::test]
async fn minecraft_26_4_server_switch() {
    let v = V26_4_1;
    let la = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let lb = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (pa, pb) = (
        la.local_addr().unwrap().port(),
        lb.local_addr().unwrap().port(),
    );
    let a = tokio::spawn(backend_with(la, v, None, Compress26::InLoginSuccess));
    let b = tokio::spawn(backend_with(lb, v, None, Compress26::ApplyOptions));
    let lilac = Lilac::start(
        &format!("forwarding: {{ mode: none, secret: '' }}\ncompression-threshold: 16\nservers:\n  a: {{ address: 127.0.0.1:{pa} }}\n  b: {{ address: 127.0.0.1:{pb} }}\npriorities: [a]"),
        pa,
    )
    .await;
    let (res, peer) = join_peer(lilac.port, v, "Alex").await;
    assert!(matches!(res, JoinResult::Joined));
    let mut p = peer.unwrap();
    tokio::time::sleep(Duration::from_millis(900)).await; // past the fast-chat window
    let mut body = Vec::new();
    body.put_string("server b");
    let cmd = id_of(
        State::Play,
        Direction::Serverbound,
        v,
        PacketKind::UnsignedClientCommand,
    )
    .unwrap();
    p.w.send(cmd, &body).await.unwrap();
    // The proxy says it is connecting, then sends the client back to configuration.
    let start = id_of(
        State::Play,
        Direction::Clientbound,
        v,
        PacketKind::StartConfiguration,
    )
    .unwrap();
    loop {
        let pk = p.read().await.expect("start configuration");
        if pk.id == start {
            break;
        }
    }
    let ack = id_of(
        State::Play,
        Direction::Serverbound,
        v,
        PacketKind::StartConfiguration,
    )
    .unwrap();
    p.w.send(ack, &[]).await.unwrap();
    let fin = p.read().await.unwrap();
    assert_eq!(
        fin.id,
        id_of(
            State::Configuration,
            Direction::Clientbound,
            v,
            PacketKind::FinishConfiguration
        )
        .unwrap()
    );
    p.w.send(
        id_of(
            State::Configuration,
            Direction::Serverbound,
            v,
            PacketKind::FinishConfiguration,
        )
        .unwrap(),
        &[],
    )
    .await
    .unwrap();
    let jg = p.read().await.unwrap();
    assert_eq!(
        jg.id,
        id_of(State::Play, Direction::Clientbound, v, PacketKind::Login).unwrap()
    );
    assert_eq!(b.await.unwrap().name, "Alex", "server b got the player");
    a.abort();
}

async fn ping_json(port: u16) -> serde_json::Value {
    let s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut p = Peer::new(s);
    let mut body = Vec::new();
    Handshake {
        protocol: V1_20_4,
        host: "localhost".into(),
        port,
        next_state: 1,
    }
    .write(&mut body);
    p.w.queue(0, &body);
    p.w.queue(0, &[]);
    p.w.flush().await.unwrap();
    let resp = p.read().await.unwrap();
    serde_json::from_str(resp.reader().string(32767).unwrap()).unwrap()
}

/// Ask the proxy for tab completions as a 1.8 client and return the matches.
async fn tab_complete_1_8(p: &mut Peer, text: &str) -> Vec<String> {
    let mut body = Vec::new();
    body.put_string(text);
    body.push(0); // no looked-at block
    let id = id_of(
        State::Play,
        Direction::Serverbound,
        V1_8,
        PacketKind::TabCompleteRequest,
    )
    .unwrap();
    p.w.send(id, &body).await.unwrap();
    let want = id_of(
        State::Play,
        Direction::Clientbound,
        V1_8,
        PacketKind::TabCompleteResponse,
    )
    .unwrap();
    loop {
        let pk = p.read().await.expect("tab completion answer");
        if pk.id == want {
            let mut r = pk.reader();
            let n = r.varint().unwrap();
            return (0..n)
                .map(|_| r.string(32767).unwrap().to_string())
                .collect();
        }
    }
}

#[tokio::test]
async fn plugins_maintenance_and_tab_completion() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bport = listener.local_addr().unwrap().port();
    let be = tokio::spawn(backend(listener, V1_8, None));
    let mut lilac = Lilac::start(
        "forwarding: { mode: none, secret: '' }\npermissions: { admins: [Steve] }\nantibot: { reconnect: { mode: off } }",
        bport,
    )
    .await;

    // The bundled maintenance plugin, driven from the console.
    lilac.console("maintenance on");
    tokio::time::sleep(Duration::from_millis(300)).await;
    let json = ping_json(lilac.port).await;
    assert_eq!(json["version"]["protocol"], -1, "{json}");
    assert_eq!(json["version"]["name"], "Maintenance");
    assert!(
        json["description"].to_string().contains("back soon"),
        "{json}"
    );
    match join(lilac.port, V1_8, "Alex").await {
        JoinResult::Kicked(r) => assert!(r.contains("Maintenance"), "{r}"),
        _ => panic!("maintenance let Alex in"),
    }
    // Steve is an admin, so he has the bypass permission.
    let (res, peer) = join_peer(lilac.port, V1_8, "Steve").await;
    assert!(matches!(res, JoinResult::Joined));
    let mut peer = peer.unwrap();

    // Suggestions for /lilac arguments and for a plugin command.
    let m = tab_complete_1_8(&mut peer, "/lilac send ").await;
    assert_eq!(m, ["all", "Steve"]);
    let m = tab_complete_1_8(&mut peer, "/lilac send Steve ").await;
    assert_eq!(m, ["main"]);
    let m = tab_complete_1_8(&mut peer, "/lilac lockdown o").await;
    assert_eq!(m, ["off", "on"]);
    let m = tab_complete_1_8(&mut peer, "/msg st").await;
    assert_eq!(m, ["Steve"]);
    let m = tab_complete_1_8(&mut peer, "/maintenance ").await;
    assert_eq!(m, ["add", "list", "off", "on", "remove"]);

    lilac.console("maintenance off");
    tokio::time::sleep(Duration::from_millis(300)).await;
    let json = ping_json(lilac.port).await;
    assert_ne!(json["version"]["protocol"], -1);
    drop(peer);
    let _ = be.await;
}
