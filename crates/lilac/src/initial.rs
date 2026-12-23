//! A new connection: handshake, server list ping and login.

use crate::auth;
use crate::backend::{self, Backend, ConnectError};
use crate::plugins::{PingInfo, PreLogin};
use crate::proxy::{PlayerHandle, PlayerInfo, Proxy};
use crate::session::Session;
use crate::shield::antivpn::Verdict;
use crate::shield::ConnGuard;
use anyhow::{anyhow, bail, Context, Result};
use lilac_protocol::buf::Writer;
use lilac_protocol::codec::{Packet, PacketReader, PacketWriter, MAX_FRAME};
use lilac_protocol::packets::{
    write_login_kick, EncryptionRequest, EncryptionResponse, Handshake, LoginStart, LoginSuccess,
    Property, Verification, OPTION_COMPRESSION, OPTION_ENCRYPTION,
};
use lilac_protocol::text::Component;
use lilac_protocol::{id_of, minimessage, version, Direction, PacketKind, State};
use serde_json::json;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::time::timeout;
use uuid::Uuid;

/// Frames before login is done never need to be big. The largest is a
/// 1.19 login start with a chat key (about 5 KB).
const PRE_LOGIN_MAX_FRAME: usize = 8 * 1024;

pub struct Conn {
    pub reader: PacketReader<OwnedReadHalf>,
    pub writer: PacketWriter<OwnedWriteHalf>,
    pub ip: IpAddr,
    /// 26.4+: keys agreed on but not switched on yet.
    pending_keys: Option<auth::SessionKeys>,
}

pub async fn handle(proxy: Arc<Proxy>, stream: TcpStream, addr: SocketAddr, guard: ConnGuard) {
    stream.set_nodelay(true).ok();
    let (r, w) = stream.into_split();
    let mut reader = PacketReader::new(r);
    reader.set_max_frame(PRE_LOGIN_MAX_FRAME);
    let mut conn = Conn {
        reader,
        writer: PacketWriter::new(w),
        ip: addr.ip(),
        pending_keys: None,
    };
    if let Err(e) = run(&proxy, &mut conn, guard).await {
        tracing::debug!("[{}] {e:#}", addr);
    }
    let _ = conn.writer.shutdown().await;
}

async fn run(proxy: &Arc<Proxy>, conn: &mut Conn, guard: ConnGuard) -> Result<()> {
    // Old clients (1.6 and earlier) and some scanners send a legacy ping.
    match timeout(Duration::from_secs(5), conn.reader.peek_byte()).await {
        Ok(Ok(Some(0xFE))) => return legacy_ping(proxy, conn).await,
        Ok(Ok(Some(_))) => {}
        _ => return Ok(()),
    }
    let p = match timeout(Duration::from_secs(5), conn.reader.read()).await {
        Ok(Ok(Some(p))) => p,
        Ok(Err(e)) => {
            proxy.shield.invalid_packet(conn.ip);
            bail!("bad handshake: {e}");
        }
        _ => return Ok(()),
    };
    let hs = match (p.id, Handshake::read(&mut p.reader())) {
        (0, Ok(hs)) => hs,
        _ => {
            proxy.shield.invalid_packet(conn.ip);
            bail!("bad handshake packet");
        }
    };
    match hs.next_state {
        1 => status(proxy, conn, &hs).await,
        2 | 3 => login(proxy, conn, hs, guard).await,
        _ => {
            proxy.shield.invalid_packet(conn.ip);
            bail!("handshake asked for state {}", hs.next_state)
        }
    }
}

async fn legacy_ping(proxy: &Arc<Proxy>, conn: &mut Conn) -> Result<()> {
    if !proxy.shield.on_ping(conn.ip) {
        return Ok(());
    }
    let cfg = proxy.config();
    let ping = PingInfo {
        ip: conn.ip.to_string(),
        version: 127,
        motd: cfg.motd.join("\n"),
        version_name: format!("Lilac {}", version::range_label()),
        online: proxy.players.len() as i64,
        max: cfg.max_players as i64,
    };
    let ping = proxy.plugins().ping(ping).await;
    let motd = minimessage::parse(&ping.motd)
        .to_legacy()
        .replace('\n', " ");
    let fields = [
        "§1".to_string(),
        ping.version.to_string(),
        ping.version_name,
        motd,
        ping.online.to_string(),
        ping.max.to_string(),
    ];
    let s = fields.join("\0");
    let units: Vec<u16> = s.encode_utf16().collect();
    let mut out = vec![0xFF];
    out.extend_from_slice(&(units.len() as u16).to_be_bytes());
    for u in units {
        out.extend_from_slice(&u.to_be_bytes());
    }
    conn.writer.send_raw(&out).await?;
    Ok(())
}

/// 26.4+ connection properties after the host ("?key=value&..."), kept for the backend.
fn host_suffix(raw: &str, v: i32) -> String {
    let host = raw.split('\0').next().unwrap_or("");
    match host.find('?') {
        Some(i) if v >= version::V26_4 => host[i..].to_string(),
        _ => String::new(),
    }
}

/// RSA key exchange (up to 26.3). Returns the session server hash.
async fn rsa_exchange(
    proxy: &Arc<Proxy>,
    conn: &mut Conn,
    v: i32,
    player_key: Option<&lilac_protocol::packets::PlayerKey>,
    deadline: Instant,
) -> Result<String> {
    let token: [u8; 4] = rand::random();
    let mut body = Vec::new();
    EncryptionRequest {
        salt: 0,
        server_id: "",
        public_key: &proxy.keys.public_der,
        verify_token: &token,
        should_authenticate: true,
    }
    .write(v, &mut body);
    let id = id_of(
        State::Login,
        Direction::Clientbound,
        v,
        PacketKind::EncryptionRequest,
    )
    .unwrap_or(1);
    conn.writer.send(id, &body).await?;
    let p = read_login_packet(conn, PacketKind::EncryptionResponse, v, deadline).await?;
    let resp = EncryptionResponse::read(&mut p.reader(), v).context("bad encryption response")?;
    let secret =
        proxy
            .keys
            .finish_handshake(&resp.shared_secret, &resp.verification, &token, player_key)?;
    conn.reader.enable_encryption(&secret);
    conn.writer.enable_encryption(&secret);
    Ok(auth::server_hash("", &secret, &proxy.keys.public_der))
}

/// X25519 key exchange (26.4+). Returns the session server hash; the keys are
/// kept in `conn` until the client confirms with "options applied".
async fn key_exchange(conn: &mut Conn, v: i32, name: &str, deadline: Instant) -> Result<String> {
    let kex = auth::KeyExchange::new(v, true);
    let mut body = Vec::new();
    EncryptionRequest {
        salt: kex.salt,
        server_id: auth::KEX_SERVER_NAME,
        public_key: &kex.public_der,
        verify_token: &[],
        should_authenticate: true,
    }
    .write(v, &mut body);
    let id = id_of(
        State::Login,
        Direction::Clientbound,
        v,
        PacketKind::EncryptionRequest,
    )
    .unwrap_or(1);
    conn.writer.send(id, &body).await?;
    let p = read_login_packet(conn, PacketKind::EncryptionResponse, v, deadline).await?;
    let resp = EncryptionResponse::read(&mut p.reader(), v).context("bad encryption response")?;
    let Verification::KeyExchange { client_key, digest } = resp.verification else {
        bail!("expected a key exchange response");
    };
    let keys = kex.derive(name, &client_key)?;
    if !auth::constant_time_eq(&keys.integrity_digest, &digest) {
        bail!("key exchange digest does not match");
    }
    let hash = keys.auth_hash.clone();
    conn.pending_keys = Some(keys);
    Ok(hash)
}

fn clean_host(raw: &str) -> String {
    // Forge appends "\0FML\0" (or FML2/FML3); some clients add a trailing dot.
    let host = raw.split('\0').next().unwrap_or("");
    let host = host.split('?').next().unwrap_or("");
    host.trim_end_matches('.').to_ascii_lowercase()
}

async fn status(proxy: &Arc<Proxy>, conn: &mut Conn, hs: &Handshake) -> Result<()> {
    let p = timeout(Duration::from_secs(5), conn.reader.read())
        .await
        .map_err(|_| anyhow!("status timeout"))??;
    let Some(p) = p else { return Ok(()) };
    if p.id != 0 {
        proxy.shield.invalid_packet(conn.ip);
        bail!("expected status request");
    }
    if !proxy.shield.on_ping(conn.ip) {
        return Ok(());
    }
    let cfg = proxy.config();
    let v = if version::is_supported(hs.protocol) {
        hs.protocol
    } else {
        version::MAX
    };
    let name = if cfg.show_version_range {
        format!("Lilac {}", version::range_label())
    } else {
        "Lilac".to_string()
    };
    let ping = PingInfo {
        ip: conn.ip.to_string(),
        version: v,
        motd: cfg.motd.join("\n"),
        version_name: name,
        online: proxy.players.len() as i64,
        max: cfg.max_players as i64,
    };
    let ping = proxy.plugins().ping(ping).await;
    let motd = minimessage::parse(&ping.motd);
    let mut resp = json!({
        "version": { "name": ping.version_name, "protocol": ping.version },
        "players": { "max": ping.max, "online": ping.online, "sample": [] },
        "description": motd.to_json(v),
        "enforcesSecureChat": false,
    });
    if let Some(icon) = proxy.favicon() {
        resp["favicon"] = json!(icon);
    }
    let mut body = Vec::new();
    body.put_string(&resp.to_string());
    conn.writer.send(0, &body).await?;
    if let Ok(Ok(Some(ping))) = timeout(Duration::from_secs(5), conn.reader.read()).await {
        if ping.id == 1 && ping.body().len() == 8 {
            conn.writer.send(1, ping.body()).await?;
        }
    }
    Ok(())
}

async fn kick_login(conn: &mut Conn, v: i32, reason: &Component) -> Result<()> {
    let mut body = Vec::new();
    write_login_kick(&mut body, reason, v);
    conn.writer.send(0, &body).await?;
    Ok(())
}

/// Turn away a player a plugin said no to.
async fn turn_away(proxy: &Proxy, conn: &mut Conn, v: i32, name: &str, text: &str) -> Result<()> {
    tracing::info!("{name} ({}) was turned away by a plugin", conn.ip);
    let reason = if text.is_empty() {
        proxy.text("kick-generic", &[])
    } else {
        minimessage::parse(text)
    };
    kick_login(conn, v, &reason).await
}

async fn read_login_packet(
    conn: &mut Conn,
    kind: PacketKind,
    v: i32,
    deadline: Instant,
) -> Result<Packet> {
    let left = deadline.saturating_duration_since(Instant::now());
    let p = timeout(left, conn.reader.read())
        .await
        .map_err(|_| anyhow!("login timed out"))??
        .ok_or_else(|| anyhow!("client left"))?;
    let want = id_of(State::Login, Direction::Serverbound, v, kind).unwrap_or(-1);
    if p.id != want {
        bail!("expected {kind:?}, got packet 0x{:02x}", p.id);
    }
    Ok(p)
}

async fn login(proxy: &Arc<Proxy>, conn: &mut Conn, hs: Handshake, guard: ConnGuard) -> Result<()> {
    let v = hs.protocol;
    let cfg = proxy.config();
    if !version::is_supported(v) {
        let msg = proxy.text("outdated-client", &[("versions", &version::range_label())]);
        let v = if v > version::MAX {
            version::MAX
        } else {
            version::MIN
        };
        return kick_login(conn, v, &msg).await;
    }
    let mut deadline =
        Instant::now() + Duration::from_secs(cfg.antibot.login_timeout_seconds.max(3));

    let p = read_login_packet(conn, PacketKind::LoginRequest, v, deadline).await;
    let p = match p {
        Ok(p) => p,
        Err(e) => {
            proxy.shield.invalid_packet(conn.ip);
            return Err(e);
        }
    };
    let start = match LoginStart::read(&mut p.reader(), v) {
        Ok(s) => s,
        Err(e) => {
            proxy.shield.invalid_packet(conn.ip);
            bail!("bad login start: {e}");
        }
    };
    let name = start.name.clone();

    if let Err(why) = proxy
        .shield
        .on_login(conn.ip, &name, proxy.accounts_on_ip(conn.ip))
    {
        tracing::info!("[{}] {name} blocked: {}", conn.ip, why.message_key());
        return kick_login(conn, v, &proxy.reject_text(why)).await;
    }

    if proxy.antivpn.is_active() {
        match proxy.antivpn.check(conn.ip, &name).await {
            Verdict::Allow => {}
            Verdict::Vpn { services } => {
                proxy
                    .shield
                    .stats
                    .vpn_blocks
                    .fetch_add(1, Ordering::Relaxed);
                tracing::info!(
                    "[{}] {name} blocked as VPN by {}",
                    conn.ip,
                    services.join(", ")
                );
                return kick_login(conn, v, &proxy.text("vpn", &[])).await;
            }
            Verdict::Country(cc) => {
                proxy
                    .shield
                    .stats
                    .vpn_blocks
                    .fetch_add(1, Ordering::Relaxed);
                tracing::info!("[{}] {name} blocked by country {cc}", conn.ip);
                return kick_login(conn, v, &proxy.text("country", &[])).await;
            }
        }
    }

    // A plugin may decide per player whether the account is checked. The time it
    // takes is not the client's fault.
    let asked = Instant::now();
    let decision = proxy
        .plugins()
        .pre_login(PreLogin {
            name: name.clone(),
            ip: conn.ip.to_string(),
            protocol: v,
            host: clean_host(&hs.host),
            claimed_uuid: start.uuid,
            online_mode: cfg.online_mode,
        })
        .await;
    deadline += asked.elapsed();
    let online = match decision {
        Ok(online) => online,
        Err(text) => return turn_away(proxy, conn, v, &name, &text).await,
    };

    // Authenticate.
    let (uuid, name, properties) = if online {
        let hash = if v >= version::V26_4 {
            key_exchange(conn, v, &name, deadline).await?
        } else {
            rsa_exchange(proxy, conn, v, start.key.as_ref(), deadline).await?
        };
        let ip = cfg.prevent_proxy_connections.then_some(conn.ip);
        let profile =
            match auth::has_joined(&proxy.http, &cfg.session_server, &name, &hash, ip).await {
                Ok(Some(p)) => p,
                Ok(None) => {
                    return kick_login(
                        conn,
                        v,
                        &minimessage::parse(
                            "<red>Failed to verify your account. Restart your game and try again.",
                        ),
                    )
                    .await;
                }
                Err(e) => {
                    tracing::warn!("Session check failed for {name}: {e:#}");
                    return kick_login(
                        conn,
                        v,
                        &minimessage::parse(
                            "<red>Could not reach the Minecraft login servers. Try again soon.",
                        ),
                    )
                    .await;
                }
            };
        if v >= version::V26_4 {
            // 26.4+: encryption starts only once the client confirms it.
            let finish = conn.pending_keys.take().expect("set by the key exchange");
            let id = id_of(
                State::Login,
                Direction::Clientbound,
                v,
                PacketKind::ApplyOptions,
            )
            .unwrap_or(6);
            conn.writer.send(id, &[OPTION_ENCRYPTION]).await?;
            read_login_packet(conn, PacketKind::OptionsApplied, v, deadline).await?;
            conn.reader
                .enable_encryption_iv(&finish.client_to_server.0, &finish.client_to_server.1);
            conn.writer
                .enable_encryption_iv(&finish.server_to_client.0, &finish.server_to_client.1);
        }
        (profile.uuid()?, profile.name, profile.properties)
    } else {
        (auth::offline_uuid(&name), name, Vec::<Property>::new())
    };

    if proxy.players.contains_key(&uuid) || proxy.find_player(&name).is_some() {
        return kick_login(conn, v, &proxy.text("already-online", &[])).await;
    }
    let mut info = PlayerInfo {
        name: name.clone(),
        uuid,
        ip: conn.ip,
        version: v,
        host: clean_host(&hs.host),
        host_suffix: host_suffix(&hs.host, v),
        properties,
        premium: online,
    };
    if let Err(text) = proxy.plugins().login(&mut info).await {
        return turn_away(proxy, conn, v, &name, &text).await;
    }
    // A plugin may have picked another UUID.
    let uuid = info.uuid;
    if proxy.players.contains_key(&uuid) {
        return kick_login(conn, v, &proxy.text("already-online", &[])).await;
    }

    // Compression from here on.
    if let Some(t) = cfg.compression() {
        let mut body = Vec::new();
        body.put_varint(t as i32);
        let id = id_of(
            State::Login,
            Direction::Clientbound,
            v,
            PacketKind::SetCompression,
        )
        .unwrap_or(3);
        conn.writer.send(id, &body).await?;
        // 26.4+ only announces the threshold here; it starts with login success.
        if v < version::V26_4 {
            conn.writer.set_compression(Some(t), cfg.compression_level);
            conn.reader.set_compression(Some(t));
        }
    }

    // Pick the first server that lets the player in.
    let mut candidates: Vec<String> = Vec::new();
    if let Some(forced) = cfg.forced_hosts.get(&info.host) {
        candidates.push(forced.clone());
    }
    for p in &cfg.priorities {
        if !candidates.contains(p) {
            candidates.push(p.clone());
        }
    }
    match proxy
        .plugins()
        .choose_server(&info, candidates.first().cloned())
        .await
    {
        Ok(Some(first)) => {
            candidates.retain(|c| *c != first);
            candidates.insert(0, first);
        }
        Ok(None) => {}
        Err(text) => return turn_away(proxy, conn, v, &name, &text).await,
    }
    let mut backend: Option<Backend> = None;
    let mut last_error = String::from("no servers are configured");
    let mut denied = String::new();
    let mut tried: Vec<String> = Vec::new();
    for server in &candidates {
        let server = match proxy.plugins().pre_connect(&info, None, server).await {
            Ok(server) => server,
            Err(text) => {
                last_error = format!("a plugin does not allow {server}");
                denied = text;
                continue;
            }
        };
        if tried.contains(&server) {
            continue;
        }
        tried.push(server.clone());
        match backend::connect(proxy, &info, &server).await {
            Ok(b) => {
                backend = Some(b);
                break;
            }
            Err(e) => {
                tracing::info!("{name} could not join {server}: {e}");
                last_error = e.to_string();
                if let ConnectError::Kicked(_) = e {
                    // A kick (ban, whitelist) is final, like on BungeeCord.
                    return kick_login(conn, v, &Component::text(last_error)).await;
                }
            }
        }
    }
    let Some(mut backend) = backend else {
        tracing::info!("{name} could not join any server: {last_error}");
        if !denied.is_empty() {
            return kick_login(conn, v, &minimessage::parse(&denied)).await;
        }
        return kick_login(conn, v, &proxy.text("no-server", &[])).await;
    };

    // Login success to the player.
    let mut body = Vec::new();
    LoginSuccess {
        uuid,
        name: &name,
        properties: &info.properties,
        session_id: Uuid::new_v4(),
        options: if cfg.compression().is_some() {
            OPTION_COMPRESSION
        } else {
            0
        },
    }
    .write(v, &mut body);
    let id = id_of(
        State::Login,
        Direction::Clientbound,
        v,
        PacketKind::LoginSuccess,
    )
    .unwrap_or(2);
    conn.writer.send(id, &body).await?;
    let compress_late = v >= version::V26_4 && cfg.compression().is_some();
    if compress_late {
        // Everything we send after login success is compressed.
        conn.writer
            .set_compression(cfg.compression(), cfg.compression_level);
    }

    let state = if v >= version::V1_20_2 {
        read_login_packet(
            conn,
            PacketKind::LoginAcknowledged,
            v,
            Instant::now() + Duration::from_secs(10),
        )
        .await?;
        if compress_late {
            // The acknowledgement is the client's last uncompressed packet.
            conn.reader.set_compression(cfg.compression());
        }
        backend.acknowledge_login(v).await?;
        State::Configuration
    } else {
        State::Play
    };

    // Register the player and hand over to the session.
    let (tx, rx) = mpsc::unbounded_channel();
    let handle = Arc::new(PlayerHandle {
        info: info.clone(),
        server: parking_lot::RwLock::new(Some(backend.server.clone())),
        tx,
    });
    match proxy.players.entry(uuid) {
        // Another login of the same account won the race.
        dashmap::Entry::Occupied(_) => return Ok(()),
        dashmap::Entry::Vacant(slot) => slot.insert(handle.clone()),
    };
    tracing::info!(
        "{name} ({}, {}) joined {} with {}",
        conn.ip,
        uuid,
        backend.server,
        version::name(v).unwrap_or("?")
    );
    conn.reader.set_max_frame(MAX_FRAME);

    proxy.plugins().joined(&handle);
    let session = Session::new(proxy.clone(), handle.clone(), rx, conn, backend, state);
    session.run().await;
    proxy.players.remove(&uuid);
    proxy.plugins().left(&handle);
    tracing::info!("{name} left");
    drop(guard);
    Ok(())
}
