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
    name: &str,
    hash: &str,
    ip: Option<IpAddr>,
) -> Result<Option<GameProfile>> {
    let mut url =
        reqwest::Url::parse("https://sessionserver.mojang.com/session/minecraft/hasJoined")?;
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
