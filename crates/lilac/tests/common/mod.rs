//! A scripted client and scripted backends for tests against the real binary.
#![allow(dead_code)] // every test file uses its own part

pub mod game;

use hmac::{Hmac, Mac};
use lilac_protocol::buf::Writer;
use lilac_protocol::codec::{Packet, PacketReader, PacketWriter};
use lilac_protocol::packets::{Handshake, LoginStart};
use lilac_protocol::{id_of, Direction, PacketKind, State};
use sha2::Sha256;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use uuid::Uuid;

pub const V1_20_4: i32 = 765;
pub const V1_7_2: i32 = 4;
pub const V1_7_10: i32 = 5;
pub const V1_8: i32 = 47;
pub const V26_4_1: i32 = 779;

/// How a 26.4 backend turns compression on.
#[derive(Clone, Copy)]
pub enum Compress26 {
    /// Flag in login success (what a vanilla server does without encryption).
    InLoginSuccess,
    /// A separate "apply options" packet before login success.
    ApplyOptions,
}

pub fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

pub struct Lilac {
    child: Child,
    pub port: u16,
    pub dir: PathBuf,
    output: Arc<Mutex<Vec<String>>>,
}

impl Drop for Lilac {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Lilac {
    pub async fn start(extra: &str, backend_port: u16) -> Lilac {
        Self::start_with(extra, backend_port, |_| {}).await
    }

    /// `prepare` may put files into the folder with lilac.yml first.
    pub async fn start_with(extra: &str, backend_port: u16, prepare: impl Fn(&Path)) -> Lilac {
        // A port picked here can be taken by another test before Lilac binds
        // it, so wait for Lilac to say it is listening and retry otherwise.
        for _ in 0..5 {
            if let Some(l) = Self::try_start(extra, backend_port, &prepare).await {
                return l;
            }
        }
        panic!("Lilac did not start");
    }

    async fn try_start(extra: &str, backend_port: u16, prepare: &impl Fn(&Path)) -> Option<Lilac> {
        use std::io::BufRead as _;
        let port = free_port();
        let dir = std::env::temp_dir().join(format!("lilac-it-{}", rand_u64()));
        std::fs::create_dir_all(&dir).unwrap();
        prepare(&dir);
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
        let output = Arc::new(Mutex::new(Vec::new()));
        let lines_out = output.clone();
        std::thread::spawn(move || {
            let mut lines = std::io::BufReader::new(stdout).lines();
            let mut sent = false;
            for line in lines.by_ref().map_while(Result::ok) {
                if !sent && line.contains("listening on") {
                    let _ = tx.send(());
                    sent = true;
                }
                lines_out.lock().unwrap().push(line);
            }
        });
        let ready =
            tokio::task::spawn_blocking(move || rx.recv_timeout(Duration::from_secs(60)).is_ok())
                .await
                .unwrap();
        let mut lilac = Lilac {
            child,
            port,
            dir,
            output,
        };
        if !ready {
            let _ = lilac.child.kill();
            return None;
        }
        Some(lilac)
    }

    /// Wait until the proxy printed something with this text.
    pub async fn wait_for(&self, text: &str) -> String {
        for _ in 0..500 {
            let line = self
                .output
                .lock()
                .unwrap()
                .iter()
                .find(|l| l.contains(text))
                .cloned();
            if let Some(line) = line {
                return line;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("no \"{text}\" in:\n{}", self.printed());
    }

    pub fn printed(&self) -> String {
        self.output.lock().unwrap().join("\n")
    }

    pub fn console(&mut self, line: &str) {
        let stdin = self.child.stdin.as_mut().unwrap();
        writeln!(stdin, "{line}").unwrap();
        stdin.flush().unwrap();
    }
}

pub fn rand_u64() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u64(std::process::id() as u64);
    h.finish()
        ^ std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64
}

pub struct Peer {
    pub r: PacketReader<OwnedReadHalf>,
    pub w: PacketWriter<OwnedWriteHalf>,
}

impl Peer {
    pub fn new(s: TcpStream) -> Self {
        let (r, w) = s.into_split();
        Self {
            r: PacketReader::new(r),
            w: PacketWriter::new(w),
        }
    }

    pub async fn read(&mut self) -> Option<Packet> {
        timeout(Duration::from_secs(5), self.r.read())
            .await
            .expect("timed out")
            .ok()
            .flatten()
    }
}

/// What the scripted backend saw.
#[derive(Debug, Default, Clone)]
pub struct Seen {
    pub host: String,
    pub name: String,
    pub forwarded: Option<(String, Uuid, String)>,
}

/// A backend that speaks just enough protocol: optional Velocity forwarding,
/// login success, (1.20.2+) configuration, then a join game packet.
pub async fn backend(listener: TcpListener, v: i32, velocity_secret: Option<&'static str>) -> Seen {
    backend_with(listener, v, velocity_secret, Compress26::InLoginSuccess).await
}

pub async fn backend_with(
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

pub enum JoinResult {
    Joined,
    Kicked(String),
    Closed,
}

pub async fn join(port: u16, v: i32, name: &str) -> JoinResult {
    join_peer(port, v, name).await.0
}

pub async fn join_peer(port: u16, v: i32, name: &str) -> (JoinResult, Option<Peer>) {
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

pub async fn ping_json(port: u16) -> serde_json::Value {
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

/// Build a .wasm plugin; `dir` is relative to this crate. `None`: this machine
/// can't build plugins.
pub fn build_plugin(dir: &str, name: &str) -> Option<PathBuf> {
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
    let out = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let status = Command::new(env!("CARGO"))
        .args(["build", "--release", "--target", target, "--target-dir"])
        .arg(&out)
        .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join(dir))
        .status()
        .unwrap();
    assert!(status.success(), "{dir} does not build");
    Some(
        out.join(target)
            .join("release")
            .join(format!("{name}.wasm")),
    )
}
