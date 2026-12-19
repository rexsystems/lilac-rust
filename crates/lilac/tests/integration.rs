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
        let port = free_port();
        let dir = std::env::temp_dir().join(format!("lilac-it-{}", rand_u64()));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = format!(
            "bind: 127.0.0.1:{port}\nonline-mode: false\nservers:\n  main: {{ address: 127.0.0.1:{backend_port} }}\npriorities: [main]\n{extra}\n"
        );
        std::fs::write(dir.join("lilac.yml"), cfg).unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_lilac"))
            .arg("--config")
            .arg(dir.join("lilac.yml"))
            .arg("--data")
            .arg(dir.join("data"))
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        for _ in 0..100 {
            if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        Lilac { child, port }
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
    p.w.send(2, &body).await.unwrap();
    if v >= 764 {
        let ack = p.read().await.unwrap();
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
    let Ok(s) = TcpStream::connect(("127.0.0.1", port)).await else {
        return JoinResult::Closed;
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
        return JoinResult::Closed;
    }
    loop {
        let Some(pk) = p.read().await else {
            return JoinResult::Closed;
        };
        match (pk.id, v >= 764) {
            (0, _) => {
                let reason = pk.reader().string(262144).unwrap_or_default().to_string();
                return JoinResult::Kicked(reason);
            }
            (3, _) => {
                let t = pk.reader().varint().unwrap();
                p.r.set_compression(Some(t as usize));
                p.w.set_compression(Some(t as usize), 4);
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
                return JoinResult::Joined;
            }
            (2, false) => {
                let jg = p.read().await.unwrap();
                assert_eq!(
                    jg.id,
                    id_of(State::Play, Direction::Clientbound, v, PacketKind::Login).unwrap()
                );
                return JoinResult::Joined;
            }
            (id, _) => panic!("unexpected login packet {id}"),
        }
    }
}

#[tokio::test]
async fn modern_forwarding_and_configuration() {
    let bport = free_port();
    let listener = TcpListener::bind(("127.0.0.1", bport)).await.unwrap();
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
    let bport = free_port();
    let listener = TcpListener::bind(("127.0.0.1", bport)).await.unwrap();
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
    let bport = free_port();
    let listener = TcpListener::bind(("127.0.0.1", bport)).await.unwrap();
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
        JoinResult::Kicked(r) => assert!(r.contains("1.8-26.3"), "{r}"),
        _ => panic!("old protocol was not kicked"),
    }
}
