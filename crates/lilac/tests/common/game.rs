//! Players and servers that keep playing: they answer what they have to and
//! note what they see, for clients from 1.7.2 on.

use super::*;
use lilac_protocol::packets::PluginMessage;
use lilac_protocol::text::field_plain;
use lilac_protocol::{kind_of, Reader};
use tokio::sync::{broadcast, mpsc};

/// The first login packets of a server that accepts everyone.
async fn accept_login(p: &mut Peer) -> Option<(i32, String, Uuid)> {
    let hs = p.read().await?;
    let v = Handshake::read(&mut hs.reader()).ok()?.protocol;
    let ls = p.read().await?;
    let ls = LoginStart::read(&mut ls.reader(), v).ok()?;
    let uuid = ls.uuid.unwrap_or_default();
    let mut body = Vec::new();
    if v >= 735 {
        body.put_uuid(&uuid);
    } else if v < 5 {
        body.put_string(&uuid.simple().to_string());
    } else {
        body.put_string(&uuid.to_string());
    }
    body.put_string(&ls.name);
    if v >= 759 {
        body.put_varint(0);
    }
    p.w.send(2, &body).await.ok()?;
    if v >= 764 {
        p.read().await?;
        let finish = |d| id_of(State::Configuration, d, v, PacketKind::FinishConfiguration);
        p.w.send(finish(Direction::Clientbound).unwrap(), &[])
            .await
            .ok()?;
        while p.read().await?.id != finish(Direction::Serverbound).unwrap() {}
    }
    Some((v, ls.name, uuid))
}

fn play(d: Direction, v: i32, kind: PacketKind) -> i32 {
    id_of(State::Play, d, v, kind).unwrap_or_else(|| panic!("no {kind:?} in {v}"))
}

#[derive(Clone)]
enum Order {
    Kick(String),
    Message(String, Vec<u8>),
}

/// A backend server. It writes down who joins, chats and sends plugin messages.
pub struct Server {
    pub port: u16,
    seen: Arc<Mutex<Vec<String>>>,
    orders: broadcast::Sender<Order>,
    task: tokio::task::JoinHandle<()>,
}

impl Server {
    pub async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (orders, _) = broadcast::channel(16);
        let (s, o) = (seen.clone(), orders.clone());
        let task = tokio::spawn(async move {
            let mut players = tokio::task::JoinSet::new();
            while let Ok((stream, _)) = listener.accept().await {
                players.spawn(Self::serve(stream, s.clone(), o.subscribe()));
            }
        });
        Self {
            port,
            seen,
            orders,
            task,
        }
    }

    async fn serve(
        stream: TcpStream,
        seen: Arc<Mutex<Vec<String>>>,
        mut orders: broadcast::Receiver<Order>,
    ) {
        let mut p = Peer::new(stream);
        let Some((v, name, uuid)) = accept_login(&mut p).await else {
            return;
        };
        let note = |s: String| seen.lock().unwrap().push(s);
        note(format!("join {name} {uuid}"));
        let mut join = Vec::new();
        if v < 107 {
            join.put_i32(1);
            join.put_slice(&[0, 0, 1, 20]);
            join.put_string("default");
            if v >= 47 {
                join.put_bool(false);
            }
        }
        let id = play(Direction::Clientbound, v, PacketKind::Login);
        if p.w.send(id, &join).await.is_err() {
            return;
        }
        loop {
            let packet = tokio::select! {
                order = orders.recv() => {
                    let mut body = Vec::new();
                    let (kind, stop) = match order {
                        Ok(Order::Kick(reason)) => {
                            let c = lilac_protocol::text::Component::text(reason);
                            c.write_field(v, &mut body);
                            (PacketKind::Kick, true)
                        }
                        Ok(Order::Message(channel, data)) => {
                            PluginMessage { channel, data }.write(v, &mut body);
                            (PacketKind::PluginMessage, false)
                        }
                        Err(_) => return,
                    };
                    let _ = p.w.send(play(Direction::Clientbound, v, kind), &body).await;
                    if stop {
                        tokio::time::sleep(Duration::from_millis(200)).await;
                        return;
                    }
                    continue;
                }
                packet = p.r.read() => packet,
            };
            let Ok(Some(packet)) = packet else {
                note(format!("quit {name}"));
                return;
            };
            let mut r = packet.reader();
            match kind_of(State::Play, Direction::Serverbound, v, packet.id) {
                Some(PacketKind::Chat | PacketKind::ClientChat) => {
                    note(format!("chat {}", r.string(32767).unwrap()))
                }
                Some(PacketKind::ClientCommand | PacketKind::UnsignedClientCommand) => {
                    note(format!("chat /{}", r.string(32767).unwrap()))
                }
                Some(PacketKind::PluginMessage) => {
                    let pm = PluginMessage::read(&mut r, v).unwrap();
                    let data = String::from_utf8_lossy(&pm.data);
                    note(format!("message {} {data}", pm.channel));
                }
                _ => {}
            }
        }
    }

    pub fn seen(&self) -> Vec<String> {
        self.seen.lock().unwrap().clone()
    }

    /// Wait until the server saw something that starts like this.
    pub async fn wait_for(&self, start: &str) -> String {
        for _ in 0..200 {
            let found = self.seen().into_iter().find(|s| s.starts_with(start));
            if let Some(s) = found {
                return s;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("the server did not see \"{start}\", only {:?}", self.seen());
    }

    pub fn kick_everyone(&self, reason: &str) {
        let _ = self.orders.send(Order::Kick(reason.into()));
    }

    pub fn message_everyone(&self, channel: &str, data: &[u8]) {
        let _ = self
            .orders
            .send(Order::Message(channel.into(), data.to_vec()));
    }

    /// Like a crash: every connection breaks and nobody gets in.
    pub fn crash(&self) {
        self.task.abort();
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A player. What it sees arrives as lines like `chat hello` or `title Big`.
pub struct Bot {
    v: i32,
    out: mpsc::UnboundedSender<(i32, Vec<u8>)>,
    lines: mpsc::UnboundedReceiver<String>,
    past: Vec<String>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Bot {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Bot {
    /// Start joining. The first line is `game` once in a world, or `kick <reason>`.
    pub async fn join(port: u16, v: i32, name: &str) -> Self {
        let mut p = Peer::new(TcpStream::connect(("127.0.0.1", port)).await.unwrap());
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
        p.w.flush().await.unwrap();
        let (tx, lines) = mpsc::unbounded_channel();
        let (out, rx) = mpsc::unbounded_channel();
        let task = tokio::spawn(async move {
            Self::live(p, v, &tx, rx).await;
            let _ = tx.send("closed".into());
        });
        Self {
            v,
            out,
            lines,
            past: Vec::new(),
            task,
        }
    }

    async fn live(
        mut p: Peer,
        v: i32,
        tx: &mpsc::UnboundedSender<String>,
        mut rx: mpsc::UnboundedReceiver<(i32, Vec<u8>)>,
    ) -> Option<()> {
        let say = |s: String| drop(tx.send(s));
        let mut state = State::Login;
        loop {
            let packet = tokio::select! {
                Some((id, body)) = rx.recv() => {
                    p.w.send(id, &body).await.ok()?;
                    continue;
                }
                packet = p.r.read() => packet.ok()??,
            };
            let mut r = packet.reader();
            let kind = kind_of(state, Direction::Clientbound, v, packet.id);
            match (state, kind) {
                (State::Login, Some(PacketKind::Kick)) => {
                    say(format!("kick {}", field_plain(&mut r, v, true)));
                    return None;
                }
                (State::Login, Some(PacketKind::EncryptionRequest)) => {
                    // Up to 26.3: RSA. Whether the account is real is up to the
                    // session server, which is a fake one here.
                    use rsa::pkcs8::DecodePublicKey;
                    r.string(20).ok()?;
                    let mut bytes = || {
                        // 1.7 has a two byte length in front instead of a varint.
                        let len = if v < 47 {
                            r.i16().ok()? as usize
                        } else {
                            r.len(512).ok()?
                        };
                        r.take(len).ok()
                    };
                    let key = rsa::RsaPublicKey::from_public_key_der(bytes()?).ok()?;
                    let token = bytes()?.to_vec();
                    let secret: [u8; 16] = rand::random();
                    let mut body = Vec::new();
                    for part in [&secret[..], &token] {
                        let sealed = key
                            .encrypt(&mut rand::thread_rng(), rsa::Pkcs1v15Encrypt, part)
                            .ok()?;
                        if v < 47 {
                            body.put_u16(sealed.len() as u16);
                            body.put_slice(&sealed);
                        } else {
                            body.put_byte_array(&sealed);
                        }
                    }
                    let kind = PacketKind::EncryptionResponse;
                    p.w.send(id_of(state, Direction::Serverbound, v, kind)?, &body)
                        .await
                        .ok()?;
                    p.r.enable_encryption(&secret);
                    p.w.enable_encryption(&secret);
                }
                (State::Login, Some(PacketKind::SetCompression)) => {
                    let t = Some(r.varint().ok()? as usize);
                    p.r.set_compression(t);
                    p.w.set_compression(t, 4);
                }
                (State::Login, Some(PacketKind::LoginSuccess)) => {
                    if v < 735 {
                        let dashes = r.string(36).ok()?.contains('-');
                        assert_eq!(dashes, v >= 5, "the uuid has dashes since 1.7.6");
                    }
                    state = State::Play;
                    if v >= 764 {
                        let kind = PacketKind::LoginAcknowledged;
                        let id = id_of(State::Login, Direction::Serverbound, v, kind)?;
                        p.w.send(id, &[]).await.ok()?;
                        state = State::Configuration;
                    }
                }
                (State::Configuration, Some(PacketKind::FinishConfiguration)) => {
                    let kind = PacketKind::FinishConfiguration;
                    let id = id_of(state, Direction::Serverbound, v, kind)?;
                    p.w.send(id, &[]).await.ok()?;
                    state = State::Play;
                }
                (State::Play, Some(PacketKind::StartConfiguration)) => {
                    let kind = PacketKind::StartConfiguration;
                    p.w.send(play(Direction::Serverbound, v, kind), &[])
                        .await
                        .ok()?;
                    state = State::Configuration;
                }
                (_, Some(PacketKind::Kick)) => {
                    say(format!("kick {}", field_plain(&mut r, v, false)));
                    return None;
                }
                (State::Play, Some(kind)) => {
                    if let Some(line) = describe(kind, r, v) {
                        say(line);
                    }
                }
                _ => {}
            }
        }
    }

    pub fn chat(&self, text: &str) {
        let mut body = Vec::new();
        let kind = match text.strip_prefix('/') {
            Some(cmd) if self.v >= 759 => {
                body.put_string(cmd);
                PacketKind::ClientCommand
            }
            _ => {
                body.put_string(text);
                if self.v >= 759 {
                    PacketKind::ClientChat
                } else {
                    PacketKind::Chat
                }
            }
        };
        self.send(kind, body);
    }

    pub fn send(&self, kind: PacketKind, body: Vec<u8>) {
        let _ = self
            .out
            .send((play(Direction::Serverbound, self.v, kind), body));
    }

    /// The next line that contains this text; lines before it are skipped.
    pub async fn wait_for(&mut self, text: &str) -> String {
        loop {
            match timeout(Duration::from_secs(10), self.lines.recv()).await {
                Ok(Some(line)) => {
                    self.past.push(line.clone());
                    if line.contains(text) {
                        return line;
                    }
                }
                _ => panic!("the player did not see \"{text}\", only {:?}", self.past),
            }
        }
    }

    /// Whether nothing with this text arrives for a while.
    pub async fn never_sees(&mut self, text: &str) -> bool {
        tokio::time::sleep(Duration::from_millis(600)).await;
        while let Ok(line) = self.lines.try_recv() {
            self.past.push(line.clone());
            if line.contains(text) {
                return false;
            }
        }
        true
    }

    /// In a world, and past the antibot's fast-chat window.
    pub async fn ready(&mut self) {
        self.wait_for("game").await;
        tokio::time::sleep(Duration::from_millis(900)).await;
    }
}

fn describe(kind: PacketKind, mut r: Reader, v: i32) -> Option<String> {
    let text = |r: &mut Reader| field_plain(r, v, false);
    Some(match kind {
        PacketKind::Login => "game".into(),
        PacketKind::Chat | PacketKind::SystemChat => {
            let t = text(&mut r);
            if v < 47 {
                assert!(r.rest().is_empty(), "1.7 disconnects on extra bytes");
                return Some(format!("chat {t}"));
            }
            let over = r.rest().first()? == &if v >= 760 { 1 } else { 2 };
            format!("{} {t}", if over { "action" } else { "chat" })
        }
        PacketKind::Title if v < 755 => match r.varint().ok()? {
            0 => format!("title {}", text(&mut r)),
            1 => format!("subtitle {}", text(&mut r)),
            n => format!("title part {n}"),
        },
        PacketKind::Title => format!("title {}", text(&mut r)),
        PacketKind::Subtitle => format!("subtitle {}", text(&mut r)),
        PacketKind::TitleTimes => {
            let mut n = || r.i32().unwrap_or(-1);
            format!("times {} {} {}", n(), n(), n())
        }
        PacketKind::BossBar => {
            r.uuid().ok()?;
            match r.varint().ok()? {
                0 => {
                    let t = text(&mut r);
                    let progress = r.f32().ok()?;
                    let (color, style) = (r.varint().ok()?, r.varint().ok()?);
                    format!("bossbar add {t} {progress} {color} {style}")
                }
                1 => "bossbar remove".into(),
                2 => format!("bossbar progress {}", r.f32().ok()?),
                n => format!("bossbar change {n}"),
            }
        }
        PacketKind::PluginMessage => {
            let pm = PluginMessage::read(&mut r, v).ok()?;
            let data = String::from_utf8_lossy(&pm.data);
            format!("message {} {data}", pm.channel)
        }
        PacketKind::TabCompleteResponse => {
            if v >= 393 {
                for _ in 0..3 {
                    r.varint().ok()?;
                }
            }
            let n = r.varint().ok()?;
            let mut words = Vec::new();
            for _ in 0..n {
                words.push(r.string(32767).ok()?.to_string());
                if v >= 393 {
                    r.bool().ok()?;
                }
            }
            format!("tab {}", words.join(" "))
        }
        _ => return None,
    })
}
