//! Clients from before 1.7.2.
//!
//! Their packets have no length and every version has its own set, so Lilac
//! reads only the first one: enough for the antibot and for picking a server of
//! that version. Everything else passes through as raw bytes, which also keeps
//! that server's own encryption and account check working.

use crate::initial::{self, Conn};
use crate::plugins::{PingInfo, PreLogin};
use crate::proxy::{OldPlayer, Proxy};
use crate::shield::ConnGuard;
use anyhow::{anyhow, bail, Context, Result};
use lilac_protocol::text::Component;
use lilac_protocol::{minimessage, version};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use tokio::sync::Notify;
use tokio::time::timeout;

/// Protocol numbers were counted from 0 again in 1.7, so these mean something
/// else there (47 is also 1.8).
const VERSIONS: &[(u8, &[&str])] = &[
    (39, &["1.3.1", "1.3.2"]),
    (47, &["1.4.2"]),
    (49, &["1.4.4", "1.4.5"]),
    (51, &["1.4.6", "1.4.7"]),
    (60, &["1.5", "1.5.1"]),
    (61, &["1.5.2"]),
    (73, &["1.6.1"]),
    (74, &["1.6.2"]),
    (78, &["1.6.4"]),
];
/// Before 1.3.1 the first packet does not say the version.
const OLDER: &str = "older";
const DEFAULT: &str = "default";

/// What plugins get as the protocol number of these clients.
const PLUGIN_PROTOCOL: i32 = -1;

/// The first packet is at most a name, a host and a few numbers.
const MAX_HELLO: usize = 1024;

/// A client this quiet is gone; they all report their position many times a second.
const IDLE: Duration = Duration::from_secs(60);

pub fn is_server_key(key: &str) -> bool {
    key == OLDER || key == DEFAULT || VERSIONS.iter().any(|(_, names)| names.contains(&key))
}

pub fn server_keys() -> String {
    let names: Vec<&str> = VERSIONS
        .iter()
        .flat_map(|(_, n)| n.iter().copied())
        .collect();
    format!("{}, {OLDER} or {DEFAULT}", names.join(", "))
}

/// The configured server for a protocol number (`None`: before 1.3.1).
fn server_for(servers: &BTreeMap<String, String>, protocol: Option<u8>) -> Option<&String> {
    let names = match protocol {
        None => &[OLDER][..],
        Some(p) => VERSIONS
            .iter()
            .find(|(n, _)| *n == p)
            .map(|(_, names)| *names)
            .unwrap_or_default(),
    };
    names
        .iter()
        .chain(&[DEFAULT])
        .find_map(|name| servers.get(*name))
}

/// How a client writes text.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Text {
    /// Beta 1.5 to 1.6.4
    Utf16,
    /// Alpha and Beta up to 1.4
    Utf8,
    /// Classic: 64 characters, padded with spaces
    Padded,
}

#[derive(Debug, PartialEq)]
struct Hello {
    name: String,
    host: String,
    protocol: Option<u8>,
    text: Text,
}

impl Hello {
    /// Read the first packet. `Ok(None)` means there is more to come.
    fn parse(b: &[u8]) -> Result<Option<Hello>> {
        match b {
            [0x00, ..] => Self::classic(b),
            [0x02] => Ok(None),
            // Before 1.3 a string comes first, and no name is 256 characters long.
            [0x02, 0 | 1, ..] => Self::before_1_3(b),
            [0x02, protocol, ..] => {
                let mut at = 2;
                let Some(name) = utf16(b, &mut at, 16)? else {
                    return Ok(None);
                };
                let Some(host) = utf16(b, &mut at, 255)? else {
                    return Ok(None);
                };
                if b.len() < at + 4 {
                    return Ok(None); // the port
                }
                Ok(Some(Hello {
                    name,
                    host,
                    protocol: Some(*protocol),
                    text: Text::Utf16,
                }))
            }
            _ => bail!("not an old client"),
        }
    }

    /// Only the name; in 1.2 "name;host:port".
    fn before_1_3(b: &[u8]) -> Result<Option<Hello>> {
        if b.len() < 4 {
            return Ok(None);
        }
        // The first letter of a name has a zero in front of it in UTF-16 only.
        let (all, text) = if b[3] == 0 {
            (utf16(b, &mut 1, 300)?, Text::Utf16)
        } else {
            let end = 3 + u16::from_be_bytes([b[1], b[2]]) as usize;
            if end > 3 + 64 {
                bail!("name is too long");
            }
            let bytes = b.get(3..end);
            let s = bytes.map(|s| String::from_utf8(s.to_vec())).transpose()?;
            (s, Text::Utf8)
        };
        let Some(all) = all else { return Ok(None) };
        let (name, address) = all.split_once(';').unwrap_or((&all, ""));
        let host = address.rsplit_once(':').map_or(address, |(host, _)| host);
        Ok(Some(Hello {
            name: name.to_string(),
            host: host.to_string(),
            protocol: None,
            text,
        }))
    }

    /// Protocol number, then the name in 64 bytes.
    fn classic(b: &[u8]) -> Result<Option<Hello>> {
        match b.get(1) {
            Some(1..=7) => {}
            Some(n) => bail!("no classic client has protocol {n}"),
            None => return Ok(None),
        }
        let Some(name) = b.get(2..66) else {
            return Ok(None);
        };
        Ok(Some(Hello {
            name: std::str::from_utf8(name)?.trim_end_matches(' ').to_string(),
            host: String::new(),
            protocol: None,
            text: Text::Padded,
        }))
    }

    fn version(&self) -> &'static str {
        match self.protocol {
            None if self.text == Text::Padded => "Classic",
            None => "before 1.3",
            Some(p) => VERSIONS
                .iter()
                .find(|(n, _)| *n == p)
                .and_then(|(_, names)| names.last().copied())
                .unwrap_or("before 1.7"),
        }
    }
}

/// A string with its length in characters in front; `None` if it is not all there yet.
fn utf16(b: &[u8], at: &mut usize, max: usize) -> Result<Option<String>> {
    let Some(len) = b.get(*at..*at + 2) else {
        return Ok(None);
    };
    let len = u16::from_be_bytes([len[0], len[1]]) as usize;
    if len > max {
        bail!("string is longer than {max}");
    }
    let start = *at + 2;
    let Some(bytes) = b.get(start..start + len * 2) else {
        return Ok(None);
    };
    *at = start + len * 2;
    let units: Vec<u16> = bytes
        .as_chunks()
        .0
        .iter()
        .map(|c| u16::from_be_bytes(*c))
        .collect();
    Ok(Some(String::from_utf16(&units)?))
}

/// The disconnect packet, which also carries the answer to a ping.
fn disconnect(s: &str, text: Text) -> Vec<u8> {
    let mut out = vec![0xFF];
    match text {
        Text::Utf16 => {
            let units: Vec<u16> = s.encode_utf16().collect();
            out.extend_from_slice(&(units.len() as u16).to_be_bytes());
            out.extend(units.iter().flat_map(|u| u.to_be_bytes()));
        }
        Text::Utf8 => {
            out.extend_from_slice(&(s.len() as u16).to_be_bytes());
            out.extend_from_slice(s.as_bytes());
        }
        Text::Padded => {
            let mut line: Vec<u8> = s
                .chars()
                .map(|c| if c.is_ascii_graphic() { c as u8 } else { b' ' })
                .collect();
            line.resize(64, b' ');
            out = vec![0x0E];
            out.extend_from_slice(&line);
        }
    }
    out
}

async fn kick(conn: &mut Conn, text: Text, reason: &Component) -> Result<()> {
    let s = match text {
        Text::Padded => reason.plain(),
        _ => reason.to_legacy(),
    };
    conn.writer.send_raw(&disconnect(&s, text)).await?;
    Ok(())
}

// ---------------------------------------------------------------- server list

/// What 1.6 sends after FE 01: the plugin message "MC|PingHost" with its protocol first.
fn ping_protocol(b: &[u8]) -> Option<u8> {
    const NAME_END: usize = 5 + 11 * 2;
    (b.get(2) == Some(&0xFA)).then(|| b.get(NAME_END + 2).copied())?
}

/// The server list ping of Beta 1.8 to 1.6.4.
pub async fn ping(proxy: &Arc<Proxy>, conn: &mut Conn) -> Result<()> {
    if !proxy.shield.on_ping(conn.ip) {
        return Ok(());
    }
    // One byte up to 1.3, a second one since 1.4, and more since 1.6.
    let _ = timeout(Duration::from_millis(300), conn.reader.wait_for_more(1)).await;
    let since_1_4 = conn.reader.buffered().get(1) == Some(&1);
    if conn.reader.buffered().get(2) == Some(&0xFA) {
        let _ = timeout(Duration::from_millis(300), conn.reader.wait_for_more(29)).await;
    }
    let cfg = proxy.config();
    let theirs = ping_protocol(conn.reader.buffered());
    let joinable = theirs.filter(|p| server_for(&cfg.old_servers, Some(*p)).is_some());
    let ping = PingInfo {
        ip: conn.ip.to_string(),
        // 127 is no version: the client shows our version name instead of its ping bars.
        version: joinable.unwrap_or(127) as i32,
        motd: cfg.motd.join("\n"),
        version_name: format!("Lilac {}", version::range_label()),
        online: proxy.online() as i64,
        max: cfg.max_players as i64,
    };
    let ping = proxy.plugins().ping(ping).await;
    let motd = minimessage::parse(&ping.motd);
    let answer = if since_1_4 {
        [
            "§1".to_string(),
            ping.version.to_string(),
            ping.version_name,
            motd.to_legacy().replace('\n', " "),
            ping.online.to_string(),
            ping.max.to_string(),
        ]
        .join("\0")
    } else {
        // The section sign separates the fields, so no colors.
        let motd = motd.plain().replace('\n', " ").replace('§', "");
        format!("{motd}§{}§{}", ping.online, ping.max)
    };
    conn.writer
        .send_raw(&disconnect(&answer, Text::Utf16))
        .await?;
    Ok(())
}

// ---------------------------------------------------------------- joining

async fn read_hello(conn: &mut Conn) -> Result<Hello> {
    loop {
        let have = conn.reader.buffered().len();
        if let Some(hello) = Hello::parse(conn.reader.buffered())? {
            return Ok(hello);
        }
        if have > MAX_HELLO {
            bail!("first packet is too long");
        }
        if !conn.reader.wait_for_more(have).await? {
            bail!("client left");
        }
    }
}

/// Removes the player from the list when the connection ends, however it ends.
struct Listed<'a>(&'a Proxy, String);

impl Drop for Listed<'_> {
    fn drop(&mut self) {
        self.0.old_players.remove(&self.1);
    }
}

pub async fn login(proxy: &Arc<Proxy>, conn: &mut Conn, _guard: ConnGuard) -> Result<()> {
    let hello = match timeout(Duration::from_secs(5), read_hello(conn)).await {
        Ok(Ok(hello)) => hello,
        Ok(Err(e)) => {
            proxy.shield.invalid_packet(conn.ip);
            return Err(e.context("bad first packet of an old client"));
        }
        Err(_) => return Ok(()),
    };
    let cfg = proxy.config();
    let (name, text, version) = (hello.name.as_str(), hello.text, hello.version());
    let Some(address) = server_for(&cfg.old_servers, hello.protocol) else {
        let range = version::range_label();
        let msg = proxy.text("outdated-client", &[("versions", &range)]);
        return kick(conn, text, &msg).await;
    };

    let accounts = proxy.accounts_on_ip(conn.ip);
    if let Err(why) = proxy.shield.on_login(conn.ip, name, accounts) {
        tracing::info!("[{}] {name} blocked: {}", conn.ip, why.message_key());
        return kick(conn, text, &proxy.reject_text(why)).await;
    }
    if let Some(msg) = initial::vpn_block(proxy, conn.ip, name).await {
        return kick(conn, text, &msg).await;
    }
    // Plugins can turn the player away. The account check is up to that server.
    let asked = proxy.plugins().pre_login(PreLogin {
        name: name.to_string(),
        ip: conn.ip.to_string(),
        protocol: PLUGIN_PROTOCOL,
        host: initial::clean_host(&hello.host),
        claimed_uuid: None,
        online_mode: false,
    });
    if let Err(why) = asked.await {
        tracing::info!("{name} ({}) was turned away by a plugin", conn.ip);
        let msg = if why.is_empty() {
            proxy.text("kick-generic", &[])
        } else {
            minimessage::parse(&why)
        };
        return kick(conn, text, &msg).await;
    }

    let stop = Arc::new(Notify::new());
    let key = name.to_ascii_lowercase();
    let taken = proxy.find_player(name).is_some();
    let listed = match proxy.old_players.entry(key.clone()) {
        dashmap::Entry::Vacant(slot) if !taken => {
            slot.insert(OldPlayer {
                name: name.to_string(),
                ip: conn.ip,
                version,
                kick: stop.clone(),
            });
            Listed(proxy, key)
        }
        entry => {
            drop(entry);
            return kick(conn, text, &proxy.text("already-online", &[])).await;
        }
    };

    let server = match connect(address).await {
        Ok(s) => s,
        Err(e) => {
            tracing::info!("{name} could not join the old server: {e:#}");
            return kick(conn, text, &proxy.text("no-server", &[])).await;
        }
    };
    tracing::info!("{name} ({}) joined {address} with {version}", conn.ip);
    let why = tokio::select! {
        why = relay(proxy, conn, server) => why,
        _ = stop.notified() => "kicked",
    };
    drop(listed);
    tracing::info!("{name} left ({why})");
    Ok(())
}

async fn connect(address: &str) -> Result<TcpStream> {
    let stream = timeout(Duration::from_secs(5), TcpStream::connect(address))
        .await
        .map_err(|_| anyhow!("timed out connecting to {address}"))?
        .with_context(|| format!("could not connect to {address}"))?;
    stream.set_nodelay(true).ok();
    Ok(stream)
}

/// Pass bytes both ways until one side is done. Returns why it ended.
async fn relay(proxy: &Proxy, conn: &mut Conn, server: TcpStream) -> &'static str {
    let (mut from_server, mut to_server) = server.into_split();
    let first = conn.reader.take_buffered();
    if to_server.write_all(&first).await.is_err() {
        return "the server closed the connection";
    }
    let ip = conn.ip;
    let up = client_to_server(proxy, ip, conn.reader.get_mut(), &mut to_server);
    let down = tokio::io::copy(&mut from_server, conn.writer.get_mut());
    tokio::select! {
        why = up => why,
        _ = down => "the server closed the connection",
    }
}

async fn client_to_server(
    proxy: &Proxy,
    ip: std::net::IpAddr,
    from: &mut OwnedReadHalf,
    to: &mut OwnedWriteHalf,
) -> &'static str {
    let mut buf = vec![0; 8 * 1024];
    let mut window = Instant::now();
    let mut bytes = 0;
    loop {
        let n = match timeout(IDLE, from.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => n,
            Ok(_) => return "the player closed the connection",
            Err(_) => return "timed out",
        };
        if window.elapsed() >= Duration::from_secs(1) {
            window = Instant::now();
            bytes = 0;
        }
        bytes += n as u64;
        let cfg = proxy.config();
        let limits = &cfg.antibot.packets;
        if cfg.antibot.enabled
            && limits.enabled
            && bytes > limits.max_bytes_per_second
            && !proxy.shield.firewall.is_allowed(&ip)
        {
            proxy.shield.packet_abuse(ip);
            return "sent too much";
        }
        if to.write_all(&buf[..n]).await.is_err() {
            return "the server closed the connection";
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s16(s: &str) -> Vec<u8> {
        disconnect(s, Text::Utf16)[1..].to_vec()
    }

    /// Every shorter part of the packet must ask for more, not fail or guess.
    fn parse(b: &[u8]) -> Hello {
        for n in 1..b.len() {
            assert_eq!(Hello::parse(&b[..n]).unwrap(), None, "after {n} bytes");
        }
        Hello::parse(b).unwrap().unwrap()
    }

    #[test]
    fn first_packets() {
        let mut b = vec![0x02, 78];
        b.extend(s16("Steve"));
        b.extend(s16("play.test"));
        b.extend(25565i32.to_be_bytes());
        let h = parse(&b);
        assert_eq!((h.name.as_str(), h.host.as_str()), ("Steve", "play.test"));
        assert_eq!((h.version(), h.text), ("1.6.4", Text::Utf16));

        let mut b = vec![0x02];
        b.extend(s16("Steve;play.test:25565"));
        let h = parse(&b);
        assert_eq!((h.name.as_str(), h.host.as_str()), ("Steve", "play.test"));
        assert_eq!((h.protocol, h.text), (None, Text::Utf16));

        let h = parse(b"\x02\x00\x05Steve");
        assert_eq!((h.name.as_str(), h.text), ("Steve", Text::Utf8));

        let mut b = vec![0x00, 7];
        b.extend(format!("{:64}", "Steve").bytes());
        let h = parse(&b);
        assert_eq!((h.name.as_str(), h.version()), ("Steve", "Classic"));
    }

    #[test]
    fn junk_is_refused() {
        for b in [
            &b"\x00\x00\x00\x00"[..],
            b"\x02\x4e\xff\xff",
            b"\x02\x00\xffaaaa",
            b"\x02\x01\xff\x00a",
            b"\x02\x4e\x00\x01\xd8\x00",
        ] {
            assert!(Hello::parse(b).is_err(), "{b:?}");
        }
    }

    #[test]
    fn server_by_version() {
        let servers = |list: &[&str]| -> BTreeMap<String, String> {
            list.iter()
                .map(|k| (k.to_string(), format!("at-{k}")))
                .collect()
        };
        let some = servers(&["1.5.1", "older"]);
        let pick = |s: &BTreeMap<_, _>, p| server_for(s, p).cloned().unwrap_or_default();
        assert_eq!(pick(&some, Some(60)), "at-1.5.1");
        assert_eq!(pick(&some, Some(61)), "");
        assert_eq!(pick(&some, None), "at-older");
        let all = servers(&["1.6.4", "default"]);
        assert_eq!(pick(&all, Some(78)), "at-1.6.4");
        assert_eq!(pick(&all, Some(61)), "at-default");
        assert_eq!(pick(&all, Some(66)), "at-default", "a snapshot");
        assert_eq!(pick(&all, None), "at-default");
    }

    #[test]
    fn protocol_in_a_1_6_ping() {
        let mut b = vec![0xFE, 0x01, 0xFA];
        b.extend(s16("MC|PingHost"));
        b.extend([0, 7, 78]);
        assert_eq!(ping_protocol(&b), Some(78));
        assert_eq!(ping_protocol(&b[..b.len() - 1]), None);
        assert_eq!(ping_protocol(&[0xFE, 0x01]), None);
    }
}
