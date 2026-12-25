//! The packets Lilac reads or writes itself.

use crate::buf::{Reader, Result, Writer};
use crate::codec::MAX_FRAME;
use crate::nbt;
use crate::text::Component;
use crate::version::*;
use uuid::Uuid;

// ---------------------------------------------------------------- handshake

#[derive(Debug, Clone)]
pub struct Handshake {
    pub protocol: i32,
    pub host: String,
    pub port: u16,
    pub next_state: i32,
}

impl Handshake {
    pub fn read(r: &mut Reader) -> Result<Self> {
        let protocol = r.varint()?;
        // Real hostnames are short; BungeeCord style forwarding data is longer,
        // but players never send that. 255 covers every valid host name; 26.4
        // clients may add "?key=value" connection properties, up to 1024.
        let host = r
            .string(if protocol >= V26_4 { 1024 } else { 255 })?
            .to_string();
        let port = r.u16()?;
        let next_state = r.varint()?;
        Ok(Self {
            protocol,
            host,
            port,
            next_state,
        })
    }

    pub fn write(&self, out: &mut Vec<u8>) {
        out.put_varint(self.protocol);
        out.put_string(&self.host);
        out.put_u16(self.port);
        out.put_varint(self.next_state);
    }
}

// ---------------------------------------------------------------- profiles

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Property {
    pub name: String,
    pub value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

pub fn write_properties(out: &mut Vec<u8>, props: &[Property]) {
    out.put_varint(props.len() as i32);
    for p in props {
        out.put_string(&p.name);
        out.put_string(&p.value);
        match &p.signature {
            Some(s) => {
                out.put_bool(true);
                out.put_string(s);
            }
            None => out.put_bool(false),
        }
    }
}

// ---------------------------------------------------------------- login

/// A player's chat signing key, sent by 1.19 to 1.19.2 clients.
#[derive(Debug, Clone)]
pub struct PlayerKey {
    pub expiry: i64,
    pub key: Vec<u8>,
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct LoginStart {
    pub name: String,
    pub uuid: Option<Uuid>,
    pub key: Option<PlayerKey>,
}

impl LoginStart {
    pub fn read(r: &mut Reader, v: ProtocolVersion) -> Result<Self> {
        let name = r.string(16)?.to_string();
        let mut key = None;
        if (V1_19..V1_19_3).contains(&v) && r.bool()? {
            key = Some(PlayerKey {
                expiry: r.i64()?,
                key: r.byte_array(512)?.to_vec(),
                signature: r.byte_array(4096)?.to_vec(),
            });
        }
        let mut uuid = None;
        if v >= V1_19_1 && (v >= V1_20_2 || r.bool()?) {
            uuid = Some(r.uuid()?);
        }
        Ok(Self { name, uuid, key })
    }

    pub fn write(&self, v: ProtocolVersion, out: &mut Vec<u8>) {
        out.put_string(&self.name);
        if (V1_19..V1_19_3).contains(&v) {
            out.put_bool(false); // never pass the player's key to backends
        }
        if v >= V1_19_1 {
            if v >= V1_20_2 {
                out.put_uuid(&self.uuid.unwrap_or_default());
            } else {
                match &self.uuid {
                    Some(u) => {
                        out.put_bool(true);
                        out.put_uuid(u);
                    }
                    None => out.put_bool(false),
                }
            }
        }
    }
}

pub struct EncryptionRequest<'a> {
    /// 26.4+ only.
    pub salt: i64,
    pub server_id: &'a str,
    pub public_key: &'a [u8],
    pub verify_token: &'a [u8],
    pub should_authenticate: bool,
}

impl EncryptionRequest<'_> {
    pub fn write(&self, v: ProtocolVersion, out: &mut Vec<u8>) {
        if v >= V26_4 {
            out.put_i64(self.salt);
            out.put_string(self.server_id);
            out.put_byte_array(self.public_key);
            out.put_bool(self.should_authenticate);
            return;
        }
        out.put_string(self.server_id);
        if v < V1_8 {
            out.put_byte_array_1_7(self.public_key);
            out.put_byte_array_1_7(self.verify_token);
            return;
        }
        out.put_byte_array(self.public_key);
        out.put_byte_array(self.verify_token);
        if v >= V1_20_5 {
            out.put_bool(self.should_authenticate);
        }
    }
}

#[derive(Debug, Clone)]
pub enum Verification {
    Token(Vec<u8>),
    /// 1.19 to 1.19.2 clients with a chat key may sign the token instead.
    Signed {
        salt: i64,
        signature: Vec<u8>,
    },
    /// 26.4+: the client's X25519 key and its digest over the exchange.
    KeyExchange {
        client_key: Vec<u8>,
        digest: Vec<u8>,
    },
}

#[derive(Debug, Clone)]
pub struct EncryptionResponse {
    pub shared_secret: Vec<u8>,
    pub verification: Verification,
}

impl EncryptionResponse {
    pub fn read(r: &mut Reader, v: ProtocolVersion) -> Result<Self> {
        if v >= V26_4 {
            let client_key = r.byte_array(384)?.to_vec();
            let digest = r.take(32)?.to_vec();
            return Ok(Self {
                shared_secret: Vec::new(),
                verification: Verification::KeyExchange { client_key, digest },
            });
        }
        if v < V1_8 {
            return Ok(Self {
                shared_secret: r.byte_array_1_7(256)?.to_vec(),
                verification: Verification::Token(r.byte_array_1_7(256)?.to_vec()),
            });
        }
        let shared_secret = r.byte_array(256)?.to_vec();
        let verification = if !(V1_19..V1_19_3).contains(&v) || r.bool()? {
            Verification::Token(r.byte_array(256)?.to_vec())
        } else {
            Verification::Signed {
                salt: r.i64()?,
                signature: r.byte_array(4096)?.to_vec(),
            }
        };
        Ok(Self {
            shared_secret,
            verification,
        })
    }
}

pub struct LoginSuccess<'a> {
    pub uuid: Uuid,
    pub name: &'a str,
    pub properties: &'a [Property],
    pub session_id: Uuid,
    /// 26.4+: [`OPTION_ENCRYPTION`] / [`OPTION_COMPRESSION`] that start after this packet.
    pub options: u8,
}

/// 26.4+ connection options (login success and "apply options").
pub const OPTION_ENCRYPTION: u8 = 0x01;
pub const OPTION_COMPRESSION: u8 = 0x02;

impl LoginSuccess<'_> {
    pub fn write(&self, v: ProtocolVersion, out: &mut Vec<u8>) {
        if v >= V1_16 {
            out.put_uuid(&self.uuid);
        } else if v < V1_7_6 {
            out.put_string(&self.uuid.simple().to_string());
        } else {
            out.put_string(&self.uuid.hyphenated().to_string());
        }
        out.put_string(self.name);
        if v >= V1_19 {
            write_properties(out, self.properties);
        }
        if (V1_20_5..V1_21_2).contains(&v) {
            out.put_bool(true); // strict error handling, vanilla sends true
        }
        if v >= V26_2 {
            out.put_uuid(&self.session_id);
        }
        if v >= V26_4 {
            out.put_u8(self.options);
        }
    }
}

#[derive(Debug, Clone)]
pub struct LoginPluginRequest {
    pub message_id: i32,
    pub channel: String,
    pub data: Vec<u8>,
}

impl LoginPluginRequest {
    pub fn read(r: &mut Reader) -> Result<Self> {
        Ok(Self {
            message_id: r.varint()?,
            channel: r.string(32767)?.to_string(),
            data: r.rest().to_vec(),
        })
    }
}

pub fn write_login_plugin_response(out: &mut Vec<u8>, message_id: i32, data: Option<&[u8]>) {
    out.put_varint(message_id);
    match data {
        Some(d) => {
            out.put_bool(true);
            out.put_slice(d);
        }
        None => out.put_bool(false),
    }
}

/// Disconnect during login: always a JSON string.
pub fn write_login_kick(out: &mut Vec<u8>, reason: &Component, v: ProtocolVersion) {
    out.put_string(&reason.to_json_string(v));
}

/// Disconnect during configuration or play.
pub fn write_kick(out: &mut Vec<u8>, reason: &Component, v: ProtocolVersion) {
    reason.write_field(v, out);
}

// ---------------------------------------------------------------- chat

/// Chat message sent by the proxy to a player.
pub fn write_system_chat(
    out: &mut Vec<u8>,
    msg: &Component,
    v: ProtocolVersion,
) -> crate::PacketKind {
    if v >= V1_19 {
        msg.write_field(v, out);
        if v >= V1_19_1 {
            out.put_bool(false); // not the action bar
        } else {
            out.put_varint(1); // system message type
        }
        crate::PacketKind::SystemChat
    } else {
        out.put_string(&msg.to_json_string(v));
        if v >= V1_8 {
            out.put_u8(1); // system message position
        }
        if v >= V1_16 {
            out.put_uuid(&Uuid::nil());
        }
        crate::PacketKind::Chat
    }
}

// ---------------------------------------------------------------- titles, action bar, boss bar

/// A packet body with the kind its id comes from.
pub type Built = (crate::PacketKind, Vec<u8>);

/// Text above the hotbar (1.8+).
pub fn action_bar(msg: &Component, v: ProtocolVersion) -> Built {
    let mut out = Vec::new();
    if v >= V1_19 {
        msg.write_field(v, &mut out);
        if v >= V1_19_1 {
            out.put_bool(true);
        } else {
            out.put_varint(2);
        }
        return (crate::PacketKind::SystemChat, out);
    }
    if (V1_11..V1_17).contains(&v) {
        out.put_varint(2);
        msg.write_field(v, &mut out);
        return (crate::PacketKind::Title, out);
    }
    if v < V1_11 {
        // These clients show only section-sign colors above the hotbar.
        let flat = Component::text(msg.to_legacy());
        out.put_string(&flat.to_json_string(v));
    } else {
        out.put_string(&msg.to_json_string(v));
    }
    out.put_u8(2);
    if v >= V1_16 {
        out.put_uuid(&Uuid::nil());
    }
    (crate::PacketKind::Chat, out)
}

/// A title with its subtitle and its times in ticks (fade in, stay, fade out).
pub fn title(
    title: &Component,
    subtitle: &Component,
    times: (i32, i32, i32),
    v: ProtocolVersion,
) -> Vec<Built> {
    use crate::PacketKind::{Subtitle, Title, TitleTimes};
    let modern = v >= V1_17;
    let text = |action: i32, c: &Component| {
        let mut b = Vec::new();
        if !modern {
            b.put_varint(action);
        }
        c.write_field(v, &mut b);
        b
    };
    let mut t = Vec::new();
    if !modern {
        // The action bar took number 2 in 1.11.
        t.put_varint(if v >= V1_11 { 3 } else { 2 });
    }
    for n in [times.0, times.1, times.2] {
        t.put_i32(n);
    }
    // The title goes last: it is what makes the client show all of it.
    vec![
        (if modern { TitleTimes } else { Title }, t),
        (if modern { Subtitle } else { Title }, text(1, subtitle)),
        (Title, text(0, title)),
    ]
}

#[derive(Debug, Clone, PartialEq)]
pub struct BossBar {
    pub text: Component,
    /// 0.0 to 1.0
    pub progress: f32,
    /// Pink, blue, red, green, yellow, purple, white.
    pub color: u8,
    /// Solid, then 6, 10, 12 or 20 notches.
    pub style: u8,
}

impl BossBar {
    /// Create the bar, or replace the one with this id (1.9+).
    pub fn write_add(&self, id: &Uuid, v: ProtocolVersion) -> Vec<u8> {
        let mut out = Vec::new();
        out.put_uuid(id);
        out.put_varint(0);
        self.text.write_field(v, &mut out);
        out.put_i32(self.progress.to_bits() as i32);
        out.put_varint(self.color as i32);
        out.put_varint(self.style as i32);
        out.put_u8(0);
        out
    }

    /// The packets that turn `old` into this bar.
    pub fn write_changes(&self, old: &BossBar, id: &Uuid, v: ProtocolVersion) -> Vec<Vec<u8>> {
        let mut all = Vec::new();
        let start = |action: i32| {
            let mut b = Vec::new();
            b.put_uuid(id);
            b.put_varint(action);
            b
        };
        if self.progress != old.progress {
            let mut b = start(2);
            b.put_i32(self.progress.to_bits() as i32);
            all.push(b);
        }
        if self.text != old.text {
            let mut b = start(3);
            self.text.write_field(v, &mut b);
            all.push(b);
        }
        if (self.color, self.style) != (old.color, old.style) {
            let mut b = start(4);
            b.put_varint(self.color as i32);
            b.put_varint(self.style as i32);
            all.push(b);
        }
        all
    }
}

/// First string of a serverbound chat or command packet. All of them start with it.
pub fn read_leading_string(r: &mut Reader) -> Result<String> {
    Ok(r.string(32767)?.to_string())
}

// ---------------------------------------------------------------- plugin messages

#[derive(Debug, Clone)]
pub struct PluginMessage {
    pub channel: String,
    pub data: Vec<u8>,
}

impl PluginMessage {
    pub fn read(r: &mut Reader, v: ProtocolVersion) -> Result<Self> {
        Ok(Self {
            channel: r.string(32767)?.to_string(),
            data: Self::read_data(r, v)?.to_vec(),
        })
    }

    /// What follows the channel: the rest of the packet, on 1.7 with its length in front.
    pub fn read_data<'a>(r: &mut Reader<'a>, v: ProtocolVersion) -> Result<&'a [u8]> {
        if v < V1_8 {
            r.byte_array_1_7(MAX_FRAME)
        } else {
            Ok(r.rest())
        }
    }

    pub fn write(&self, v: ProtocolVersion, out: &mut Vec<u8>) {
        out.put_string(&self.channel);
        if v < V1_8 {
            out.put_byte_array_1_7(&self.data);
        } else {
            out.put_slice(&self.data);
        }
    }

    pub fn is_brand(&self) -> bool {
        self.channel == "minecraft:brand" || self.channel == "MC|Brand"
    }
}

// ---------------------------------------------------------------- join game / respawn

#[derive(Debug, Clone, PartialEq)]
pub enum Dimension {
    Id(i32),
    Name(String),
    Nbt(Vec<u8>),
}

/// The fields of the join game packet that a server switch needs (clients before 1.20.2).
#[derive(Debug, Clone)]
pub struct JoinGame {
    pub entity_id: i32,
    pub gamemode: u8,
    pub previous_gamemode: u8,
    pub dimension: Dimension,
    pub world_name: String,
    pub seed: i64,
    pub difficulty: u8,
    pub level_type: String,
    pub view_distance: i32,
    pub reduced_debug: bool,
    pub normal_respawn: bool,
    pub is_debug: bool,
    pub is_flat: bool,
    pub death_location: Option<(String, i64)>,
    pub portal_cooldown: i32,
}

impl JoinGame {
    /// Parse a join game packet. Only versions before 1.20.2 are needed.
    pub fn read(r: &mut Reader, v: ProtocolVersion) -> Result<Self> {
        let entity_id = r.i32()?;
        if v >= V1_16_2 {
            r.bool()?; // hardcore
        }
        let gamemode = r.u8()?;
        let mut previous_gamemode = 0xFF;
        let mut dimension;
        let mut world_name = String::new();
        if v >= V1_16 {
            previous_gamemode = r.u8()?;
            let worlds = r.len(1024)?;
            for _ in 0..worlds {
                r.string(32767)?;
            }
            nbt::take_tag(r, true)?; // registry codec
            dimension = if (V1_16_2..V1_19).contains(&v) {
                Dimension::Nbt(nbt::take_tag(r, true)?.to_vec())
            } else {
                Dimension::Name(r.string(32767)?.to_string())
            };
            world_name = r.string(32767)?.to_string();
        } else if v > V1_9 {
            dimension = Dimension::Id(r.i32()?);
        } else {
            dimension = Dimension::Id(r.i8()? as i32);
        }
        let seed = if v >= V1_15 { r.i64()? } else { 0 };
        let difficulty = if v < V1_14 { r.u8()? } else { 0 };
        if v >= V1_16_2 {
            r.varint()?;
        } else {
            r.u8()?; // max players
        }
        let level_type = if v < V1_16 {
            r.string(16)?.to_string()
        } else {
            String::new()
        };
        let view_distance = if v >= V1_14 { r.varint()? } else { 10 };
        if v >= V1_18 {
            r.varint()?; // simulation distance
        }
        let reduced_debug = v >= V1_8 && r.bool()?;
        let normal_respawn = if v >= V1_15 { r.bool()? } else { true };
        let (mut is_debug, mut is_flat) = (false, false);
        if v >= V1_16 {
            is_debug = r.bool()?;
            is_flat = r.bool()?;
        }
        let mut death_location = None;
        if v >= V1_19 && r.bool()? {
            death_location = Some((r.string(32767)?.to_string(), r.i64()?));
        }
        let portal_cooldown = if v >= V1_20 { r.varint()? } else { 0 };
        if let Dimension::Id(_) = dimension {
        } else if v < V1_16 {
            dimension = Dimension::Id(0);
        }
        Ok(Self {
            entity_id,
            gamemode,
            previous_gamemode,
            dimension,
            world_name,
            seed,
            difficulty,
            level_type,
            view_distance,
            reduced_debug,
            normal_respawn,
            is_debug,
            is_flat,
            death_location,
            portal_cooldown,
        })
    }

    /// A respawn packet into this join's world (clients before 1.20.2).
    /// `dimension_override` replaces the dimension (used for the temporary hop).
    pub fn write_respawn(
        &self,
        v: ProtocolVersion,
        dimension_override: Option<i32>,
        out: &mut Vec<u8>,
    ) {
        if v >= V1_16 {
            match &self.dimension {
                Dimension::Nbt(raw) => out.put_slice(raw),
                Dimension::Name(n) => out.put_string(n),
                Dimension::Id(i) => out.put_string(if *i == -1 {
                    "minecraft:the_nether"
                } else {
                    "minecraft:overworld"
                }),
            }
            out.put_string(&self.world_name);
        } else {
            let id = dimension_override.unwrap_or(match self.dimension {
                Dimension::Id(i) => i,
                _ => 0,
            });
            out.put_i32(id);
        }
        if v >= V1_15 {
            out.put_i64(self.seed);
        }
        if v < V1_14 {
            out.put_u8(self.difficulty);
        }
        out.put_u8(self.gamemode);
        if v >= V1_16 {
            out.put_u8(self.previous_gamemode);
            out.put_bool(self.is_debug);
            out.put_bool(self.is_flat);
            out.put_u8(0); // copy metadata: none
        } else {
            out.put_string(&self.level_type);
        }
        if v >= V1_19 {
            match &self.death_location {
                Some((dim, pos)) => {
                    out.put_bool(true);
                    out.put_string(dim);
                    out.put_i64(*pos);
                }
                None => out.put_bool(false),
            }
        }
        if v >= V1_20 {
            out.put_varint(self.portal_cooldown);
        }
    }

    pub fn dimension_id(&self) -> i32 {
        match self.dimension {
            Dimension::Id(i) => i,
            _ => 0,
        }
    }
}

// ---------------------------------------------------------------- things to clean up on a switch

/// Boss bar: uuid and action (0 = add, 1 = remove).
pub fn read_boss_bar(r: &mut Reader) -> Result<(Uuid, i32)> {
    Ok((r.uuid()?, r.varint()?))
}

pub fn write_boss_bar_remove(out: &mut Vec<u8>, id: &Uuid) {
    out.put_uuid(id);
    out.put_varint(1);
}

/// Team: name and mode (0 = create, 1 = remove).
pub fn read_team(r: &mut Reader) -> Result<(String, i8)> {
    Ok((r.string(32767)?.to_string(), r.i8()?))
}

pub fn write_team_remove(out: &mut Vec<u8>, name: &str) {
    out.put_string(name);
    out.put_u8(1);
}

/// Scoreboard objective: name and action (0 = create, 1 = remove).
pub fn read_objective(r: &mut Reader, v: ProtocolVersion) -> Result<(String, i8)> {
    let name = r.string(32767)?.to_string();
    if v < V1_8 {
        r.string(32767)?; // the title comes first, also when it is removed
    }
    Ok((name, r.i8()?))
}

pub fn write_objective_remove(out: &mut Vec<u8>, name: &str, v: ProtocolVersion) {
    out.put_string(name);
    if v < V1_8 {
        out.put_string("");
    }
    out.put_u8(1);
}

/// 1.7 player list: the name shown and whether it is there. There are no uuids.
pub fn read_player_list_1_7(r: &mut Reader) -> Result<(String, bool)> {
    Ok((r.string(32767)?.to_string(), r.bool()?))
}

pub fn write_player_list_remove_1_7(out: &mut Vec<u8>, name: &str) {
    out.put_string(name);
    out.put_bool(false);
    out.put_u16(0); // ping
}

/// Player list changes: (added, removed) uuids (1.8+).
pub fn read_player_list(r: &mut Reader, v: ProtocolVersion) -> Result<(Vec<Uuid>, Vec<Uuid>)> {
    // Before 1.19.3: one action per packet.
    let action = r.varint()?;
    let n = r.len(4096)?;
    let (mut added, mut removed) = (Vec::new(), Vec::new());
    for _ in 0..n {
        let id = r.uuid()?;
        match action {
            0 => {
                r.string(16)?;
                let props = r.len(64)?;
                for _ in 0..props {
                    r.string(32767)?;
                    r.string(32767)?;
                    if r.bool()? {
                        r.string(32767)?;
                    }
                }
                r.varint()?; // gamemode
                r.varint()?; // ping
                if r.bool()? {
                    r.string(262144)?;
                }
                if v >= V1_19 && r.bool()? {
                    r.i64()?;
                    r.byte_array(512)?;
                    r.byte_array(4096)?;
                }
                added.push(id);
            }
            1 | 2 => {
                r.varint()?;
            }
            3 => {
                if r.bool()? {
                    r.string(262144)?;
                }
            }
            4 => removed.push(id),
            _ => break,
        }
    }
    Ok((added, removed))
}

/// 1.19.3 to 1.20.1 player info update: uuids of added players.
pub fn read_player_info_update(r: &mut Reader) -> Result<Vec<Uuid>> {
    let actions = r.u8()?;
    let n = r.len(4096)?;
    let mut added = Vec::new();
    for _ in 0..n {
        let id = r.uuid()?;
        if actions & 0x01 != 0 {
            r.string(16)?;
            let props = r.len(64)?;
            for _ in 0..props {
                r.string(32767)?;
                r.string(32767)?;
                if r.bool()? {
                    r.string(32767)?;
                }
            }
            added.push(id);
        }
        if actions & 0x02 != 0 && r.bool()? {
            r.uuid()?;
            r.i64()?;
            r.byte_array(512)?;
            r.byte_array(4096)?;
        }
        if actions & 0x04 != 0 {
            r.varint()?;
        }
        if actions & 0x08 != 0 {
            r.bool()?;
        }
        if actions & 0x10 != 0 {
            r.varint()?;
        }
        if actions & 0x20 != 0 && r.bool()? {
            r.string(262144)?;
        }
    }
    Ok(added)
}

pub fn read_player_remove(r: &mut Reader) -> Result<Vec<Uuid>> {
    let n = r.len(4096)?;
    (0..n).map(|_| r.uuid()).collect()
}

pub fn write_player_list_remove(out: &mut Vec<u8>, ids: &[Uuid], v: ProtocolVersion) {
    if v < V1_19_3 {
        out.put_varint(4);
    }
    out.put_varint(ids.len() as i32);
    for id in ids {
        out.put_uuid(id);
    }
}

// ---------------------------------------------------------------- command suggestions (1.13+)

/// A literal command to add to the client's command tree.
#[derive(Debug, Clone)]
pub struct LiteralCommand {
    pub name: String,
    /// Literal sub-commands.
    pub children: Vec<Literal>,
    /// Accept free text after the command and ask the proxy for suggestions.
    pub args: bool,
}

#[derive(Debug, Clone)]
pub struct Literal {
    pub name: String,
    /// Accept free text after this sub-command and ask the proxy for suggestions.
    pub args: bool,
}

impl Literal {
    pub fn new(name: &str, args: bool) -> Self {
        Self {
            name: name.to_string(),
            args,
        }
    }
}

const NODE_LITERAL: u8 = 0x01;
const NODE_ARGUMENT: u8 = 0x02;
const NODE_EXECUTABLE: u8 = 0x04;
const NODE_SUGGESTIONS: u8 = 0x10;

/// A greedy string argument named "args" whose suggestions come from the proxy.
fn write_greedy_argument(out: &mut Vec<u8>, v: ProtocolVersion) {
    out.put_u8(NODE_ARGUMENT | NODE_EXECUTABLE | NODE_SUGGESTIONS);
    out.put_varint(0);
    out.put_string("args");
    if v >= V26_4 {
        out.put_varint(20); // minecraft:greedy_string, no properties
        out.put_varint(0); // minecraft:ask_server
    } else {
        if v >= V1_19 {
            out.put_varint(5); // brigadier:string
        } else {
            out.put_string("brigadier:string");
        }
        out.put_varint(2); // greedy
        out.put_string("minecraft:ask_server");
    }
}

/// Add commands to a "commands" packet (1.13+) so the client suggests them and
/// does not show them as unknown. Returns `None` if the packet is not in the
/// shape vanilla servers send (root node first), in which case it is left alone.
pub fn add_literal_commands(
    body: &[u8],
    commands: &[LiteralCommand],
    v: ProtocolVersion,
) -> Option<Vec<u8>> {
    // Vanilla writes the root first, so the packet ends with root index 0, a single zero byte.
    if commands.is_empty() || body.last() != Some(&0) {
        return None;
    }
    let mut r = Reader::new(&body[..body.len() - 1]);
    let count = r.len(1 << 20).ok()?;
    let flags = r.u8().ok()?;
    if count == 0 || flags & 0x03 != 0 || flags & 0x08 != 0 {
        return None;
    }
    let child_count = r.len(1 << 20).ok()?;
    let mut root_children = Vec::with_capacity(child_count);
    for _ in 0..child_count {
        root_children.push(r.varint().ok()?);
    }
    let other_nodes = r.rest();

    // Lay out the new nodes after the existing ones: each command, then for each
    // sub-command its node and (optionally) its argument node.
    let mut next = count as i32;
    let mut new_nodes = Vec::new();
    for cmd in commands {
        let own = next;
        next += 1;
        let mut kids = Vec::new();
        let own_arg = cmd.args.then(|| {
            let i = next;
            next += 1;
            i
        });
        let mut child_ids = Vec::new();
        for c in &cmd.children {
            let id = next;
            next += 1;
            let arg = c.args.then(|| {
                let i = next;
                next += 1;
                i
            });
            child_ids.push((c, id, arg));
            kids.push(id);
        }
        if let Some(a) = own_arg {
            kids.push(a);
        }
        root_children.push(own);
        new_nodes.put_u8(NODE_LITERAL | NODE_EXECUTABLE);
        new_nodes.put_varint(kids.len() as i32);
        for k in &kids {
            new_nodes.put_varint(*k);
        }
        new_nodes.put_string(&cmd.name);
        if own_arg.is_some() {
            write_greedy_argument(&mut new_nodes, v);
        }
        for (c, _, arg) in child_ids {
            new_nodes.put_u8(NODE_LITERAL | NODE_EXECUTABLE);
            match arg {
                Some(a) => {
                    new_nodes.put_varint(1);
                    new_nodes.put_varint(a);
                }
                None => new_nodes.put_varint(0),
            }
            new_nodes.put_string(&c.name);
            if arg.is_some() {
                write_greedy_argument(&mut new_nodes, v);
            }
        }
    }

    let mut out = Vec::with_capacity(body.len() + new_nodes.len() + 16);
    out.put_varint(next);
    out.put_u8(flags);
    out.put_varint(root_children.len() as i32);
    for c in &root_children {
        out.put_varint(*c);
    }
    out.put_slice(other_nodes);
    out.put_slice(&new_nodes);
    out.put_varint(0);
    Some(out)
}

// ---------------------------------------------------------------- tab completion

/// A tab completion request: transaction id (1.13+) and the text typed so far.
pub fn read_tab_complete(r: &mut Reader, v: ProtocolVersion) -> Result<(i32, String)> {
    let id = if v >= V1_13 { r.varint()? } else { 0 };
    Ok((id, r.string(32767)?.to_string()))
}

/// Answer a tab completion. `start` is where the replaced word begins, in UTF-16
/// units of the request text (1.13+; older clients get whole words).
pub fn write_tab_complete(
    out: &mut Vec<u8>,
    v: ProtocolVersion,
    id: i32,
    start: usize,
    len: usize,
    matches: &[String],
) {
    if v >= V1_13 {
        out.put_varint(id);
        out.put_varint(start as i32);
        out.put_varint(len as i32);
        out.put_varint(matches.len() as i32);
        for m in matches {
            out.put_string(m);
            out.put_bool(false);
        }
    } else {
        out.put_varint(matches.len() as i32);
        for m in matches {
            out.put_string(m);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packets_of_1_7() {
        // Join game ends after the level type; the respawn after it is the 1.8 one.
        let mut b = Vec::new();
        b.put_i32(7);
        b.extend_from_slice(&[1, 0, 2, 20]);
        b.put_string("default");
        let mut r = Reader::new(&b);
        let j = JoinGame::read(&mut r, V1_7_2).unwrap();
        assert_eq!(r.remaining(), 0);
        assert_eq!((j.entity_id, j.gamemode, j.dimension_id()), (7, 1, 0));
        assert!(JoinGame::read(&mut Reader::new(&b), V1_8).is_err());

        // Chat has no position; the client drops packets with bytes left over.
        let mut chat = Vec::new();
        write_system_chat(&mut chat, &Component::text("hi"), V1_7_6);
        let mut r = Reader::new(&chat);
        r.string(100).unwrap();
        assert_eq!(r.remaining(), 0);

        // The uuid got its dashes in 1.7.6.
        for (v, len) in [(V1_7_2, 32), (V1_7_6, 36), (V1_8, 36)] {
            let mut out = Vec::new();
            LoginSuccess {
                uuid: Uuid::from_u128(5),
                name: "Steve",
                properties: &[],
                session_id: Uuid::nil(),
                options: 0,
            }
            .write(v, &mut out);
            let mut r = Reader::new(&out);
            assert_eq!(r.string(36).unwrap().len(), len);
            assert_eq!(r.string(16).unwrap(), "Steve");
        }

        // Objective: name, title, action.
        let mut out = Vec::new();
        write_objective_remove(&mut out, "kills", V1_7_6);
        assert_eq!(out, b"\x05kills\x00\x01");
        let read = read_objective(&mut Reader::new(&out), V1_7_6).unwrap();
        assert_eq!(read, ("kills".to_string(), 1));

        let mut out = Vec::new();
        write_player_list_remove_1_7(&mut out, "Steve");
        assert_eq!(out, b"\x05Steve\x00\x00\x00");
        let read = read_player_list_1_7(&mut Reader::new(&out)).unwrap();
        assert_eq!(read, ("Steve".to_string(), false));
    }

    #[test]
    fn plugin_message_length_of_1_7() {
        for len in [0, 5, 0x7FFF, 0x8000, 100_000] {
            let pm = PluginMessage {
                channel: "FML|HS".into(),
                data: vec![3; len],
            };
            let mut out = Vec::new();
            pm.write(V1_7_6, &mut out);
            let extra = if len > 0x7FFF { 3 } else { 2 };
            assert_eq!(out.len(), 7 + extra + len);
            let back = PluginMessage::read(&mut Reader::new(&out), V1_7_6).unwrap();
            assert_eq!(back.data, pm.data);
        }
    }

    #[test]
    fn login_start_versions() {
        let ls = LoginStart {
            name: "Alex".into(),
            uuid: Some(Uuid::from_u128(7)),
            key: None,
        };
        for v in [V1_8, V1_19, V1_19_1, V1_19_3, V1_20_2, V26_3, V26_4_1] {
            let mut b = Vec::new();
            ls.write(v, &mut b);
            let back = LoginStart::read(&mut Reader::new(&b), v).unwrap();
            assert_eq!(back.name, "Alex");
            if v >= V1_19_1 {
                assert_eq!(back.uuid, ls.uuid);
            }
        }
    }

    #[test]
    fn titles_and_action_bars_per_version() {
        use crate::{id_of, Direction, PacketKind, State};
        let c = crate::minimessage::parse("<red>hi");
        // 1.7 has neither.
        for (v, _) in SUPPORTED.iter().filter(|(v, _)| *v >= V1_8) {
            let v = *v;
            let (kind, body) = action_bar(&c, v);
            assert!(
                id_of(State::Play, Direction::Clientbound, v, kind).is_some(),
                "{v}"
            );
            assert!(!body.is_empty());
            let all = title(&c, &c, (1, 2, 3), v);
            assert_eq!(all.len(), 3);
            for (kind, _) in &all {
                assert!(
                    id_of(State::Play, Direction::Clientbound, v, *kind).is_some(),
                    "{v}"
                );
            }
            let mut r = Reader::new(&all[0].1);
            if v < V1_17 {
                let times = r.varint().unwrap();
                assert_eq!(times, if v >= V1_11 { 3 } else { 2 }, "{v}");
            }
            assert_eq!(
                (r.i32().unwrap(), r.i32().unwrap(), r.i32().unwrap()),
                (1, 2, 3)
            );
            assert_eq!(r.remaining(), 0);
            assert_eq!(
                id_of(State::Play, Direction::Clientbound, v, PacketKind::BossBar).is_some(),
                v >= V1_9
            );
        }
        // 1.8 shows section-sign colors only.
        let (kind, body) = action_bar(&c, V1_8);
        assert_eq!(kind, PacketKind::Chat);
        assert!(Reader::new(&body).string(200).unwrap().contains("§chi"));
        assert_eq!(body.last(), Some(&2));
    }

    #[test]
    fn boss_bar_sends_only_what_changed() {
        let a = BossBar {
            text: Component::text("a"),
            progress: 1.0,
            color: 4,
            style: 1,
        };
        let id = Uuid::from_u128(5);
        assert_eq!(
            read_boss_bar(&mut Reader::new(&a.write_add(&id, V1_21))).unwrap(),
            (id, 0)
        );
        let mut b = a.clone();
        assert!(b.write_changes(&a, &id, V1_21).is_empty());
        b.progress = 0.5;
        b.color = 2;
        let actions: Vec<i32> = b
            .write_changes(&a, &id, V1_21)
            .iter()
            .map(|p| read_boss_bar(&mut Reader::new(p)).unwrap().1)
            .collect();
        assert_eq!(actions, [2, 4]);
    }

    #[test]
    fn literal_commands_are_added_to_the_root() {
        // root -> [1], node 1 = literal "spawn"
        let mut b = Vec::new();
        b.put_varint(2);
        b.put_u8(0);
        b.put_varint(1);
        b.put_varint(1);
        b.put_u8(0x05);
        b.put_varint(0);
        b.put_string("spawn");
        b.put_varint(0);
        let cmds = [LiteralCommand {
            name: "server".into(),
            children: vec![Literal::new("lobby", false), Literal::new("pvp", false)],
            args: false,
        }];
        let out = add_literal_commands(&b, &cmds, V1_20_3).unwrap();
        let mut r = Reader::new(&out);
        assert_eq!(r.varint().unwrap(), 5);
        assert_eq!(r.u8().unwrap(), 0);
        assert_eq!(r.varint().unwrap(), 2);
        assert_eq!((r.varint().unwrap(), r.varint().unwrap()), (1, 2));
        // old node 1
        assert_eq!(r.u8().unwrap(), 0x05);
        assert_eq!(r.varint().unwrap(), 0);
        assert_eq!(r.string(16).unwrap(), "spawn");
        // server -> [3, 4]
        assert_eq!(r.u8().unwrap(), 0x05);
        assert_eq!(r.varint().unwrap(), 2);
        assert_eq!((r.varint().unwrap(), r.varint().unwrap()), (3, 4));
        assert_eq!(r.string(16).unwrap(), "server");
        for name in ["lobby", "pvp"] {
            assert_eq!(r.u8().unwrap(), 0x05);
            assert_eq!(r.varint().unwrap(), 0);
            assert_eq!(r.string(16).unwrap(), name);
        }
        assert_eq!(r.varint().unwrap(), 0);
        assert_eq!(r.remaining(), 0);
        // A root that is not first is left alone.
        let mut odd = b.clone();
        *odd.last_mut().unwrap() = 1;
        assert!(add_literal_commands(&odd, &cmds, V1_20_3).is_none());

        // Sub-commands with arguments get a greedy string node that asks the proxy.
        let cmds = [LiteralCommand {
            name: "lilac".into(),
            children: vec![Literal::new("send", true)],
            args: false,
        }];
        for v in [V1_13, V1_19, V26_4] {
            let out = add_literal_commands(&b, &cmds, v).unwrap();
            let mut r = Reader::new(&out);
            assert_eq!(r.varint().unwrap(), 5);
            r.skip(1).unwrap();
            assert_eq!(r.varint().unwrap(), 2);
            r.varint().unwrap();
            assert_eq!(r.varint().unwrap(), 2);
            r.skip(1).unwrap();
            r.varint().unwrap();
            r.string(16).unwrap(); // spawn
            assert_eq!(r.u8().unwrap(), 0x05);
            assert_eq!((r.varint().unwrap(), r.varint().unwrap()), (1, 3));
            assert_eq!(r.string(16).unwrap(), "lilac");
            assert_eq!(r.u8().unwrap(), 0x05);
            assert_eq!((r.varint().unwrap(), r.varint().unwrap()), (1, 4));
            assert_eq!(r.string(16).unwrap(), "send");
            assert_eq!(r.u8().unwrap(), 0x16);
            assert_eq!(r.varint().unwrap(), 0);
            assert_eq!(r.string(16).unwrap(), "args");
            if v >= V26_4 {
                assert_eq!((r.varint().unwrap(), r.varint().unwrap()), (20, 0));
            } else {
                if v >= V1_19 {
                    assert_eq!(r.varint().unwrap(), 5);
                } else {
                    assert_eq!(r.string(32).unwrap(), "brigadier:string");
                }
                assert_eq!(r.varint().unwrap(), 2);
                assert_eq!(r.string(32).unwrap(), "minecraft:ask_server");
            }
            assert_eq!(r.varint().unwrap(), 0);
            assert_eq!(r.remaining(), 0);
        }
    }

    #[test]
    fn join_game_1_8_and_respawn() {
        let mut b = Vec::new();
        b.put_i32(42);
        b.put_u8(1);
        b.put_u8(0xFF); // dimension -1 as a byte
        b.put_u8(2);
        b.put_u8(20);
        b.put_string("default");
        b.put_bool(false);
        let j = JoinGame::read(&mut Reader::new(&b), V1_8).unwrap();
        assert_eq!(
            (j.entity_id, j.gamemode, j.dimension_id(), j.difficulty),
            (42, 1, -1, 2)
        );
        let mut out = Vec::new();
        j.write_respawn(V1_8, Some(0), &mut out);
        let mut r = Reader::new(&out);
        assert_eq!(r.i32().unwrap(), 0);
        assert_eq!(r.u8().unwrap(), 2);
        assert_eq!(r.u8().unwrap(), 1);
        assert_eq!(r.string(16).unwrap(), "default");
    }
}
