//! The packets Lilac reads or writes itself.

use crate::buf::{Reader, Result, Writer};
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
        // but players never send that. 255 covers every valid host name.
        let host = r.string(255)?.to_string();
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
    pub server_id: &'a str,
    pub public_key: &'a [u8],
    pub verify_token: &'a [u8],
    pub should_authenticate: bool,
}

impl EncryptionRequest<'_> {
    pub fn write(&self, v: ProtocolVersion, out: &mut Vec<u8>) {
        out.put_string(self.server_id);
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
}

#[derive(Debug, Clone)]
pub struct EncryptionResponse {
    pub shared_secret: Vec<u8>,
    pub verification: Verification,
}

impl EncryptionResponse {
    pub fn read(r: &mut Reader, v: ProtocolVersion) -> Result<Self> {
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
}

impl LoginSuccess<'_> {
    pub fn write(&self, v: ProtocolVersion, out: &mut Vec<u8>) {
        if v >= V1_16 {
            out.put_uuid(&self.uuid);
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
        out.put_u8(1); // system message position
        if v >= V1_16 {
            out.put_uuid(&Uuid::nil());
        }
        crate::PacketKind::Chat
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
    pub fn read(r: &mut Reader) -> Result<Self> {
        Ok(Self {
            channel: r.string(32767)?.to_string(),
            data: r.rest().to_vec(),
        })
    }

    pub fn write(&self, out: &mut Vec<u8>) {
        out.put_string(&self.channel);
        out.put_slice(&self.data);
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
        let reduced_debug = r.bool()?;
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
pub fn read_objective(r: &mut Reader) -> Result<(String, i8)> {
    Ok((r.string(32767)?.to_string(), r.i8()?))
}

pub fn write_objective_remove(out: &mut Vec<u8>, name: &str) {
    out.put_string(name);
    out.put_u8(1);
}

/// Player list changes: (added, removed) uuids.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_start_versions() {
        let ls = LoginStart {
            name: "Alex".into(),
            uuid: Some(Uuid::from_u128(7)),
            key: None,
        };
        for v in [V1_8, V1_19, V1_19_1, V1_19_3, V1_20_2, V26_3] {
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
