//! Online-mode login: RSA key exchange and the Mojang session check.

use anyhow::{anyhow, bail, Context, Result};
use lilac_protocol::packets::{PlayerKey, Property, Verification};
use md5::{Digest as _, Md5};
use rsa::pkcs8::{DecodePublicKey, EncodePublicKey};
use rsa::{Pkcs1v15Encrypt, RsaPrivateKey, RsaPublicKey};
use serde::Deserialize;
use sha1::Sha1;
use std::net::IpAddr;
use uuid::Uuid;

pub struct KeyPair {
    pub private: RsaPrivateKey,
    /// Public key in DER (SubjectPublicKeyInfo), as sent to the client.
    pub public_der: Vec<u8>,
}

impl KeyPair {
    pub fn generate() -> Result<Self> {
        let private = RsaPrivateKey::new(&mut rand::thread_rng(), 1024)
            .context("RSA key generation failed")?;
        let public_der = RsaPublicKey::from(&private)
            .to_public_key_der()?
            .as_bytes()
            .to_vec();
        Ok(Self {
            private,
            public_der,
        })
    }

    pub fn decrypt(&self, data: &[u8]) -> Result<Vec<u8>> {
        self.private
            .decrypt(Pkcs1v15Encrypt, data)
            .map_err(|_| anyhow!("could not decrypt the client's reply"))
    }

    /// Decrypt the shared secret and check the verify token (or its signature).
    pub fn finish_handshake(
        &self,
        shared_secret: &[u8],
        verification: &Verification,
        expected_token: &[u8],
        player_key: Option<&PlayerKey>,
    ) -> Result<[u8; 16]> {
        let secret = self.decrypt(shared_secret)?;
        let secret: [u8; 16] = secret
            .try_into()
            .map_err(|_| anyhow!("shared secret has the wrong length"))?;
        match verification {
            Verification::Token(token) => {
                if self.decrypt(token)? != expected_token {
                    bail!("verify token does not match");
                }
            }
            Verification::KeyExchange { .. } => {
                bail!("26.4 key exchange sent to the RSA handshake")
            }
            Verification::Signed { salt, signature } => {
                let key = player_key
                    .ok_or_else(|| anyhow!("signed verify token without a player key"))?;
                verify_signed_token(&key.key, expected_token, *salt, signature)?;
            }
        }
        Ok(secret)
    }
}

fn verify_signed_token(key_der: &[u8], token: &[u8], salt: i64, signature: &[u8]) -> Result<()> {
    use rsa::pkcs1v15::{Signature, VerifyingKey};
    use rsa::signature::Verifier;
    let key = RsaPublicKey::from_public_key_der(key_der).context("player key is invalid")?;
    let vk = VerifyingKey::<sha2::Sha256>::new(key);
    let mut msg = token.to_vec();
    msg.extend_from_slice(&salt.to_be_bytes());
    let sig = Signature::try_from(signature).context("signature is invalid")?;
    vk.verify(&msg, &sig)
        .map_err(|_| anyhow!("signed verify token does not match"))
}

/// Minecraft's "server hash": SHA-1 printed as a signed two's-complement hex number.
pub fn server_hash(server_id: &str, secret: &[u8], public_der: &[u8]) -> String {
    let mut h = Sha1::new();
    h.update(server_id.as_bytes());
    h.update(secret);
    h.update(public_der);
    let mut digest: [u8; 20] = h.finalize().into();
    let negative = digest[0] & 0x80 != 0;
    if negative {
        // two's complement
        let mut carry = true;
        for b in digest.iter_mut().rev() {
            *b = !*b;
            if carry {
                let (v, c) = b.overflowing_add(1);
                *b = v;
                carry = c;
            }
        }
    }
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    let trimmed = hex.trim_start_matches('0');
    let trimmed = if trimmed.is_empty() { "0" } else { trimmed };
    if negative {
        format!("-{trimmed}")
    } else {
        trimmed.to_string()
    }
}

/// UUID the vanilla server gives an offline-mode player.
pub fn offline_uuid(name: &str) -> Uuid {
    let mut h = Md5::new();
    h.update(format!("OfflinePlayer:{name}").as_bytes());
    let mut b: [u8; 16] = h.finalize().into();
    b[6] = (b[6] & 0x0f) | 0x30;
    b[8] = (b[8] & 0x3f) | 0x80;
    Uuid::from_bytes(b)
}

#[derive(Debug, Clone, Deserialize)]
pub struct GameProfile {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub properties: Vec<Property>,
}

impl GameProfile {
    pub fn uuid(&self) -> Result<Uuid> {
        Uuid::parse_str(&self.id).context("Mojang returned an invalid UUID")
    }
}

/// Ask Mojang whether this player really logged in. `None` means "not authenticated".
pub async fn has_joined(
    http: &reqwest::Client,
    base: &str,
    name: &str,
    hash: &str,
    ip: Option<IpAddr>,
) -> Result<Option<GameProfile>> {
    let mut url = reqwest::Url::parse(&format!(
        "{}/session/minecraft/hasJoined",
        base.trim_end_matches('/')
    ))
    .context("session-server is not a valid URL")?;
    url.query_pairs_mut()
        .append_pair("username", name)
        .append_pair("serverId", hash);
    if let Some(ip) = ip {
        url.query_pairs_mut().append_pair("ip", &ip.to_string());
    }
    let resp = http
        .get(url)
        .send()
        .await
        .context("could not reach Mojang's session server")?;
    match resp.status().as_u16() {
        200 => Ok(Some(
            resp.json()
                .await
                .context("Mojang sent an unreadable profile")?,
        )),
        204 => Ok(None),
        code => bail!("Mojang's session server answered {code}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_match_known_values() {
        // Reference values from the protocol documentation.
        let h = |s: &str| server_hash(s, b"", b"");
        assert_eq!(h("Notch"), "4ed1f46bbe04bc756bcb17c0c7ce3e4632f06a48");
        assert_eq!(h("jeb_"), "-7c9d5b0044c130109a5d7b5fb5c317c02b4e28c1");
        assert_eq!(h("simon"), "88e16a1019277b15d58faf0541e11910eb756f6");
    }

    #[test]
    fn offline_uuid_matches_vanilla() {
        // Vanilla: UUID.nameUUIDFromBytes("OfflinePlayer:Notch")
        assert_eq!(
            offline_uuid("Notch").to_string(),
            "b50ad385-829d-3141-a216-7e7d7539ba7f"
        );
    }

    #[test]
    fn rsa_roundtrip() {
        let kp = KeyPair::generate().unwrap();
        let pubkey = RsaPublicKey::from_public_key_der(&kp.public_der).unwrap();
        let secret = [5u8; 16];
        let token = [1u8, 2, 3, 4];
        let enc_secret = pubkey
            .encrypt(&mut rand::thread_rng(), Pkcs1v15Encrypt, &secret)
            .unwrap();
        let enc_token = pubkey
            .encrypt(&mut rand::thread_rng(), Pkcs1v15Encrypt, &token)
            .unwrap();
        let got = kp
            .finish_handshake(&enc_secret, &Verification::Token(enc_token), &token, None)
            .unwrap();
        assert_eq!(got, secret);
    }
}

// ---------------------------------------------------------------- 26.4+ key exchange

/// Server side of the X25519 key exchange that Minecraft 26.4 uses instead of RSA.
///
/// The proxy is side "A" and the client side "B". Both derive one AES key and IV
/// per direction, the session server hash and an integrity digest from the shared
/// secret with HKDF-SHA256, as BungeeCord and the vanilla server do.
pub struct KeyExchange {
    secret: x25519_dalek::StaticSecret,
    pub public_der: Vec<u8>,
    pub salt: i64,
    authenticate: bool,
    version: i32,
}

pub struct SessionKeys {
    pub integrity_digest: [u8; 32],
    pub auth_hash: String,
    pub server_to_client: ([u8; 16], [u8; 16]),
    pub client_to_server: ([u8; 16], [u8; 16]),
}

/// Name the proxy uses for itself; sent to the client as the server id.
pub const KEX_SERVER_NAME: &str = "server";
const X25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x03, 0x21, 0x00,
];
const HKDF_SALT: [i64; 3] = [
    3195254534265565831,
    8302438179253405948,
    6794457759077931664,
];

fn x25519_der(key: &[u8; 32]) -> Vec<u8> {
    let mut v = X25519_SPKI_PREFIX.to_vec();
    v.extend_from_slice(key);
    v
}

fn hmac256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    use hmac::{Hmac, Mac};
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(key).expect("hmac takes any key length");
    for p in parts {
        mac.update(p);
    }
    mac.finalize().into_bytes().into()
}

/// HKDF-Expand for one block of output.
fn hkdf_expand(prk: &[u8], info: &str, len: usize) -> Vec<u8> {
    hmac256(prk, &[info.as_bytes(), &[1]])[..len].to_vec()
}

/// RFC 4648 base32 with the "extended hex" alphabet, no padding.
pub fn base32_hex(data: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHIJKLMNOPQRSTUV";
    let mut out = String::new();
    let (mut buffer, mut bits) = (0u64, 0u32);
    for &b in data {
        buffer = (buffer << 8) | b as u64;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buffer >> bits) & 0x1F) as usize] as char);
        }
    }
    out
}

/// `java.util.Random`, which the protocol uses to derive the IVs.
struct JavaRandom(u64);

impl JavaRandom {
    fn new(seed: i64) -> Self {
        JavaRandom((seed as u64 ^ 0x5DEECE66D) & ((1 << 48) - 1))
    }

    fn next_int(&mut self) -> i32 {
        self.0 = (self.0.wrapping_mul(0x5DEECE66D).wrapping_add(0xB)) & ((1 << 48) - 1);
        (self.0 >> 16) as i32
    }

    fn next_bytes(&mut self, out: &mut [u8]) {
        let mut i = 0;
        while i < out.len() {
            let mut rnd = self.next_int();
            for _ in 0..(out.len() - i).min(4) {
                out[i] = rnd as u8;
                rnd >>= 8;
                i += 1;
            }
        }
    }
}

/// `java.util.Arrays.hashCode(byte[])`.
fn java_array_hash(data: &[u8]) -> i32 {
    data.iter().fold(1i32, |h, &b| {
        h.wrapping_mul(31).wrapping_add(b as i8 as i32)
    })
}

impl KeyExchange {
    pub fn new(version: i32, authenticate: bool) -> Self {
        let secret = x25519_dalek::StaticSecret::random_from_rng(rand::rngs::OsRng);
        let public = x25519_dalek::PublicKey::from(&secret);
        Self {
            public_der: x25519_der(public.as_bytes()),
            secret,
            salt: rand::random(),
            authenticate,
            version,
        }
    }

    /// Work out the session keys from the client's public key (X.509 encoded).
    pub fn derive(&self, client_name: &str, client_der: &[u8]) -> Result<SessionKeys> {
        if client_der.len() != 44 || client_der[..12] != X25519_SPKI_PREFIX {
            bail!("client key is not an X25519 key");
        }
        let client_raw: [u8; 32] = client_der[12..].try_into().unwrap();
        let shared = self
            .secret
            .diffie_hellman(&x25519_dalek::PublicKey::from(client_raw));
        if !shared.was_contributory() {
            bail!("client key has a small order");
        }
        let mut salt = self.salt.to_be_bytes().to_vec();
        for s in HKDF_SALT {
            salt.extend_from_slice(&s.to_be_bytes());
        }
        let prk = hmac256(&salt, &[shared.as_bytes()]);
        let conn = format!(
            "a={KEX_SERVER_NAME};b={client_name};protocol={}",
            self.version
        );
        let auth = format!("a={KEX_SERVER_NAME};b={client_name}");
        let a_to_b: [u8; 16] = hkdf_expand(&prk, &format!("a_to_b;{conn}"), 16)
            .try_into()
            .unwrap();
        let b_to_a: [u8; 16] = hkdf_expand(&prk, &format!("b_to_a;{conn}"), 16)
            .try_into()
            .unwrap();
        let auth_key = hkdf_expand(&prk, &format!("authenticate;{auth}"), 32);
        let verify_key = hkdf_expand(&prk, &format!("verify;{auth}"), 32);

        let integrity_digest = hmac256(
            &verify_key,
            &[
                &self.version.to_be_bytes(),
                b"+",
                &self.salt.to_be_bytes(),
                b"+",
                &[if self.authenticate { 1 } else { 2 }],
                b"+",
                KEX_SERVER_NAME.as_bytes(),
                b"+",
                &self.public_der,
                b"+",
                client_name.as_bytes(),
                b"+",
                client_der,
            ],
        );
        let auth_digest = hmac256(&auth_key, &[&self.public_der, b"+", client_der]);
        let auth_hash = base32_hex(&auth_digest[..25]);

        let mut ivs = JavaRandom::new(java_array_hash(&integrity_digest) as i64);
        let mut s2c_iv = [0u8; 16];
        let mut c2s_iv = [0u8; 16];
        ivs.next_bytes(&mut s2c_iv);
        ivs.next_bytes(&mut c2s_iv);
        Ok(SessionKeys {
            integrity_digest,
            auth_hash,
            server_to_client: (a_to_b, s2c_iv),
            client_to_server: (b_to_a, c2s_iv),
        })
    }
}

/// Compare without leaking where the first difference is.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod kex_tests {
    use super::*;

    #[test]
    fn hkdf_and_base32_vectors() {
        // RFC 5869 test case 1 (extract) and test case 3 (expand), as in BungeeCord's tests.
        let ikm = [0x0bu8; 22];
        let salt: Vec<u8> = (0u8..=0x0c).collect();
        let prk = hmac256(&salt, &[&ikm]);
        assert_eq!(
            hex(&prk),
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
        );
        let prk = hmac256(&[0u8; 32], &[&ikm]);
        assert_eq!(
            hex(&hkdf_expand(&prk, "", 32)),
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d"
        );
        assert_eq!(base32_hex(b"fooba"), "CPNMUOJ1");
        assert_eq!(base32_hex(&[0u8; 25]).len(), 40);
    }

    #[test]
    fn java_random_matches_java() {
        // new java.util.Random(42).nextInt() == -1170105035
        assert_eq!(JavaRandom::new(42).next_int(), -1170105035);
        // Arrays.hashCode(new byte[]{1, -1}) == 31 * (31 + 1) - 1 == 991
        assert_eq!(java_array_hash(&[1, 0xFF]), 991);
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
}
