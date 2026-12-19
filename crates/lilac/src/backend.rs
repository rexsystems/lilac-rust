//! Connecting a player to a backend server.

use crate::config::ForwardingMode;
use crate::forwarding;
use crate::proxy::{PlayerInfo, Proxy};
use anyhow::{anyhow, bail, Context, Result};
use lilac_protocol::buf::Writer;
use lilac_protocol::codec::{PacketReader, PacketWriter};
use lilac_protocol::packets::{
    write_login_plugin_response, Handshake, LoginPluginRequest, LoginStart,
};
use lilac_protocol::packets::{OPTION_COMPRESSION, OPTION_ENCRYPTION};
use lilac_protocol::version::V26_4;
use lilac_protocol::{id_of, kind_of, text, Direction, PacketKind, State};
use std::time::Duration;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use tokio::time::timeout;

pub struct Backend {
    pub server: String,
    pub reader: PacketReader<OwnedReadHalf>,
    pub writer: PacketWriter<OwnedWriteHalf>,
    /// 26.4+: compression we start once our login acknowledgement is sent.
    after_ack: Option<usize>,
    compression_level: u32,
}

/// Why a backend refused or failed.
#[derive(Debug)]
pub enum ConnectError {
    /// The backend kicked the player; text is the reason.
    Kicked(String),
    Failed(anyhow::Error),
}

impl std::fmt::Display for ConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConnectError::Kicked(r) => write!(f, "{r}"),
            ConnectError::Failed(e) => write!(f, "{e:#}"),
        }
    }
}

impl From<anyhow::Error> for ConnectError {
    fn from(e: anyhow::Error) -> Self {
        ConnectError::Failed(e)
    }
}

/// Open a connection to `server` and log the player in, up to the backend's login success.
/// For 1.20.2+ the caller still has to send the login acknowledgement.
pub async fn connect(
    proxy: &Proxy,
    info: &PlayerInfo,
    server: &str,
) -> Result<Backend, ConnectError> {
    let cfg = proxy.config();
    let entry = cfg
        .servers
        .get(server)
        .ok_or_else(|| anyhow!("unknown server {server}"))?;
    let address = entry.address.clone();
    let stream = timeout(Duration::from_secs(5), TcpStream::connect(&address))
        .await
        .map_err(|_| anyhow!("timed out connecting to {address}"))?
        .with_context(|| format!("could not connect to {address}"))?;
    stream.set_nodelay(true).ok();
    let port = stream.peer_addr().map(|a| a.port()).unwrap_or(25565);
    let (r, w) = stream.into_split();
    let mut reader = PacketReader::new(r);
    let mut writer = PacketWriter::new(w);
    let v = info.version;

    let real_host = format!("{}{}", info.host, info.host_suffix);
    let host = match cfg.forwarding.mode {
        ForwardingMode::Legacy => {
            forwarding::legacy_host(&real_host, info.ip, info.uuid, &info.properties, None)
        }
        ForwardingMode::Bungeeguard => forwarding::legacy_host(
            &real_host,
            info.ip,
            info.uuid,
            &info.properties,
            Some(&cfg.forwarding.secret),
        ),
        ForwardingMode::Modern | ForwardingMode::None => real_host.clone(),
    };
    let mut body = Vec::new();
    Handshake {
        protocol: v,
        host,
        port,
        next_state: 2,
    }
    .write(&mut body);
    writer.queue(0, &body);
    let mut body = Vec::new();
    LoginStart {
        name: info.name.clone(),
        uuid: Some(info.uuid),
        key: None,
    }
    .write(v, &mut body);
    writer.queue(
        id_of(
            State::Login,
            Direction::Serverbound,
            v,
            PacketKind::LoginRequest,
        )
        .unwrap_or(0),
        &body,
    );
    writer
        .flush()
        .await
        .context("backend closed the connection")?;

    let mut pending: Option<usize> = None;
    let mut after_ack: Option<usize> = None;
    let result = timeout(Duration::from_secs(10), async {
        loop {
            let p = reader.read().await.context("backend connection failed")?.ok_or_else(|| anyhow!("backend closed the connection"))?;
            match kind_of(State::Login, Direction::Clientbound, v, p.id) {
                Some(PacketKind::SetCompression) => {
                    let threshold = p.reader().varint()?;
                    let t = (threshold >= 0).then_some(threshold as usize);
                    if v >= V26_4 {
                        // 26.4+: only announced; the server says later when it starts.
                        pending = t;
                    } else {
                        reader.set_compression(t);
                        writer.set_compression(t, cfg.compression_level);
                    }
                }
                Some(PacketKind::ApplyOptions) => {
                    let options = p.reader().u8()?;
                    if options & OPTION_ENCRYPTION != 0 {
                        bail!("the server is in online mode; set online-mode=false on it, Lilac checks accounts")
                    }
                    let id = id_of(State::Login, Direction::Serverbound, v, PacketKind::OptionsApplied).unwrap_or(5);
                    if options & OPTION_COMPRESSION != 0 {
                        // The vanilla client compresses everything if no threshold was announced.
                        let t = Some(pending.unwrap_or(0));
                        reader.set_compression(t);
                        writer.send(id, &[]).await?;
                        writer.set_compression(t, cfg.compression_level);
                    } else {
                        writer.send(id, &[]).await?;
                    }
                }
                Some(PacketKind::EncryptionRequest) => {
                    bail!("the server is in online mode; set online-mode=false on it, Lilac checks accounts")
                }
                Some(PacketKind::LoginPayloadRequest) => {
                    let req = LoginPluginRequest::read(&mut p.reader())?;
                    let mut out = Vec::new();
                    if req.channel == forwarding::VELOCITY_CHANNEL && cfg.forwarding.mode == ForwardingMode::Modern {
                        let data = forwarding::velocity_response(&cfg.forwarding.secret, info.ip, info.uuid, &info.name, &info.properties);
                        write_login_plugin_response(&mut out, req.message_id, Some(&data));
                    } else {
                        write_login_plugin_response(&mut out, req.message_id, None);
                    }
                    let id = id_of(State::Login, Direction::Serverbound, v, PacketKind::LoginPayloadResponse).unwrap_or(2);
                    writer.send(id, &out).await?;
                }
                Some(PacketKind::CookieRequest) => {
                    let key = p.reader().string(32767)?.to_string();
                    let mut out = Vec::new();
                    out.put_string(&key);
                    out.put_bool(false);
                    if let Some(id) = id_of(State::Login, Direction::Serverbound, v, PacketKind::CookieResponse) {
                        writer.send(id, &out).await?;
                    }
                }
                Some(PacketKind::Kick) => {
                    let reason = text::field_plain(&mut p.reader(), v, true);
                    return Ok(Err(ConnectError::Kicked(reason)));
                }
                Some(PacketKind::LoginSuccess) => {
                    if v >= V26_4 {
                        // The last byte holds the options that start after this packet.
                        let options = p.body().last().copied().unwrap_or(0);
                        if options & OPTION_ENCRYPTION != 0 {
                            bail!("the server is in online mode; set online-mode=false on it, Lilac checks accounts")
                        }
                        if options & OPTION_COMPRESSION != 0 && writer.compression().is_none() {
                            let t = Some(pending.unwrap_or(0));
                            reader.set_compression(t);
                            after_ack = t;
                        }
                    }
                    return Ok(Ok(()));
                }
                _ => bail!("backend sent an unexpected packet 0x{:02x} during login", p.id),
            }
        }
    })
    .await
    .map_err(|_| anyhow!("the server did not finish the login in time"))?;
    match result {
        Ok(Ok(())) => Ok(Backend {
            server: server.to_string(),
            reader,
            writer,
            after_ack,
            compression_level: cfg.compression_level,
        }),
        Ok(Err(kick)) => Err(kick),
        Err(e) => Err(ConnectError::Failed(e)),
    }
}

impl Backend {
    /// 1.20.2+: tell the backend we got its login success, moving it to configuration.
    pub async fn acknowledge_login(&mut self, v: i32) -> std::io::Result<()> {
        let id = id_of(
            State::Login,
            Direction::Serverbound,
            v,
            PacketKind::LoginAcknowledged,
        )
        .unwrap_or(3);
        self.writer.send(id, &[]).await?;
        if let Some(t) = self.after_ack.take() {
            self.writer.set_compression(Some(t), self.compression_level);
        }
        Ok(())
    }
}
