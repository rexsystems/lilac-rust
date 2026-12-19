//! Packet id lookup per state, direction and protocol version.

use crate::ids::{PacketKind, TABLE};
use crate::version::{self, ProtocolVersion};
use crate::{Direction, State};
use std::collections::HashMap;
use std::sync::OnceLock;

struct Maps {
    /// (state, direction, version index) -> id -> kind
    by_id: HashMap<(State, Direction, usize), HashMap<i32, PacketKind>>,
    /// (state, direction, version index, kind) -> id
    by_kind: HashMap<(State, Direction, usize, PacketKind), i32>,
}

fn maps() -> &'static Maps {
    static MAPS: OnceLock<Maps> = OnceLock::new();
    MAPS.get_or_init(|| {
        let mut by_id: HashMap<_, HashMap<i32, PacketKind>> = HashMap::new();
        let mut by_kind = HashMap::new();
        for (state, dir, kind, mappings) in TABLE {
            for (vi, (v, _)) in version::SUPPORTED.iter().enumerate() {
                // Find the last mapping whose first version is <= v.
                let id = mappings
                    .iter()
                    .rev()
                    .find(|(from, _)| from <= v)
                    .map(|(_, id)| *id);
                // Handshake/status/login ids never changed, so versions older
                // than the first mapping still use it (same as BungeeCord).
                let id = match (id, state) {
                    (Some(id), _) => Some(id),
                    (None, State::Handshake | State::Status | State::Login) => {
                        mappings.first().map(|m| m.1)
                    }
                    (None, _) => None,
                };
                if let Some(id) = id.filter(|id| *id >= 0) {
                    by_id
                        .entry((*state, *dir, vi))
                        .or_default()
                        .insert(id, *kind);
                    by_kind.insert((*state, *dir, vi, *kind), id);
                }
            }
        }
        Maps { by_id, by_kind }
    })
}

/// Packet id of `kind` for this version, if the packet exists there.
pub fn id_of(
    state: State,
    dir: Direction,
    version: ProtocolVersion,
    kind: PacketKind,
) -> Option<i32> {
    let vi = version::index(version).unwrap_or(0);
    maps().by_kind.get(&(state, dir, vi, kind)).copied()
}

/// Which known packet an id is, if any.
pub fn kind_of(
    state: State,
    dir: Direction,
    version: ProtocolVersion,
    id: i32,
) -> Option<PacketKind> {
    let vi = version::index(version).unwrap_or(0);
    maps()
        .by_id
        .get(&(state, dir, vi))
        .and_then(|m| m.get(&id))
        .copied()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::version::*;

    #[test]
    fn known_ids() {
        // Values checked against wiki.vg / the Minecraft protocol docs.
        assert_eq!(
            id_of(
                State::Play,
                Direction::Clientbound,
                V1_8,
                PacketKind::KeepAlive
            ),
            Some(0x00)
        );
        assert_eq!(
            id_of(
                State::Play,
                Direction::Clientbound,
                V1_12_2,
                PacketKind::KeepAlive
            ),
            Some(0x1F)
        );
        assert_eq!(
            id_of(
                State::Play,
                Direction::Clientbound,
                V1_20_4_ALIAS,
                PacketKind::Login
            ),
            Some(0x29)
        );
        assert_eq!(
            id_of(State::Play, Direction::Serverbound, V1_8, PacketKind::Chat),
            Some(0x01)
        );
        assert_eq!(
            id_of(
                State::Login,
                Direction::Serverbound,
                V26_3,
                PacketKind::LoginRequest
            ),
            Some(0x00)
        );
        assert_eq!(
            id_of(
                State::Configuration,
                Direction::Clientbound,
                V1_20_2,
                PacketKind::FinishConfiguration
            ),
            Some(0x02)
        );
        assert_eq!(
            kind_of(State::Play, Direction::Clientbound, V1_8, 0x01),
            Some(PacketKind::Login)
        );
        // Chat command packet only exists from 1.19.
        assert_eq!(
            id_of(
                State::Play,
                Direction::Serverbound,
                V1_18_2,
                PacketKind::ClientCommand
            ),
            None
        );
        assert!(id_of(
            State::Play,
            Direction::Serverbound,
            V1_19,
            PacketKind::ClientCommand
        )
        .is_some());
    }

    const V1_20_4_ALIAS: ProtocolVersion = V1_20_3;
}
