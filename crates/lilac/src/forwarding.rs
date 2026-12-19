//! Passing the player's real IP, UUID and skin to backend servers.

use hmac::{Hmac, Mac};
use lilac_protocol::buf::Writer;
use lilac_protocol::packets::{write_properties, Property};
use sha2::Sha256;
use std::net::IpAddr;
use uuid::Uuid;

pub const VELOCITY_CHANNEL: &str = "velocity:player_info";
const VELOCITY_VERSION: i32 = 1;

/// Hostname field for BungeeCord ("legacy") forwarding, optionally with a BungeeGuard token.
pub fn legacy_host(
    host: &str,
    ip: IpAddr,
    uuid: Uuid,
    props: &[Property],
    guard_token: Option<&str>,
) -> String {
    let mut s = format!("{host}\0{ip}\0{}", uuid.simple());
    let mut all = props.to_vec();
    if let Some(token) = guard_token {
        all.push(Property {
            name: "bungeeguard-token".into(),
            value: token.into(),
            signature: None,
        });
    }
    if !all.is_empty() {
        s.push('\0');
        s.push_str(&serde_json::to_string(&all).expect("properties serialize"));
    }
    s
}

/// Reply to a backend's `velocity:player_info` login request.
pub fn velocity_response(
    secret: &str,
    ip: IpAddr,
    uuid: Uuid,
    name: &str,
    props: &[Property],
) -> Vec<u8> {
    let mut data = Vec::new();
    data.put_varint(VELOCITY_VERSION);
    data.put_string(&ip.to_string());
    data.put_uuid(&uuid);
    data.put_string(name);
    write_properties(&mut data, props);
    let mut mac =
        Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("hmac takes any key length");
    mac.update(&data);
    let mut out = mac.finalize().into_bytes().to_vec();
    out.extend_from_slice(&data);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use lilac_protocol::Reader;

    #[test]
    fn legacy_format() {
        let ip: IpAddr = "10.0.0.5".parse().unwrap();
        let id = Uuid::from_u128(0xabc);
        let h = legacy_host("play.local", ip, id, &[], None);
        assert_eq!(h, format!("play.local\u{0}10.0.0.5\u{0}{}", id.simple()));
        let g = legacy_host("play.local", ip, id, &[], Some("tok"));
        assert!(
            g.ends_with(r#"[{"name":"bungeeguard-token","value":"tok"}]"#),
            "{g}"
        );
    }

    #[test]
    fn velocity_signature_checks_out() {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let out = velocity_response("s3cret", ip, Uuid::nil(), "Alex", &[]);
        let (sig, data) = out.split_at(32);
        let mut mac = Hmac::<Sha256>::new_from_slice(b"s3cret").unwrap();
        mac.update(data);
        mac.verify_slice(sig).unwrap();
        let mut r = Reader::new(data);
        assert_eq!(r.varint().unwrap(), 1);
        assert_eq!(r.string(64).unwrap(), "127.0.0.1");
    }
}
