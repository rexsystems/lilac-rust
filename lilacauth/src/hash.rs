//! Password hashes in the form LilacAuth stores them: `BCRYPT$10$...`,
//! `SHA256$salt$hash` and `SHA512$salt$hash`.

use lilac_plugin::{password, Error, Result};
use sha2::{Digest, Sha256, Sha512};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    Sha256,
    Sha512,
    Bcrypt,
}

/// What LilacAuth uses on Velocity.
const BCRYPT_COST: u32 = 10;

impl Algorithm {
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "SHA256" => Some(Self::Sha256),
            "SHA512" => Some(Self::Sha512),
            "BCRYPT" => Some(Self::Bcrypt),
            _ => None,
        }
    }

    fn of(stored: &str) -> Option<Self> {
        Self::from_name(stored.split('$').next()?)
    }

    fn digest(self, text: &str) -> String {
        match self {
            Self::Sha512 => crate::hex(&Sha512::digest(text)),
            _ => crate::hex(&Sha256::digest(text)),
        }
    }
}

pub async fn hash(algorithm: Algorithm, password: &str) -> Result<String> {
    if algorithm == Algorithm::Bcrypt {
        let h = password::bcrypt(password, BCRYPT_COST).await?;
        // "$2b$10$..." -> "BCRYPT$10$...". 2a and 2b only differ above 255 bytes.
        let rest = h.get(3..).ok_or_else(|| Error::new("not a bcrypt hash"))?;
        return Ok(format!("BCRYPT{rest}"));
    }
    let name = if algorithm == Algorithm::Sha256 {
        "SHA256"
    } else {
        "SHA512"
    };
    let salt = crate::hex(&crate::random_bytes::<16>());
    let digest = algorithm.digest(&(algorithm.digest(password) + &salt));
    Ok(format!("{name}${salt}${digest}"))
}

pub async fn verify(password: &str, stored: &str) -> Result<bool> {
    let algorithm = Algorithm::of(stored)
        .ok_or_else(|| Error::new("the stored password has an unknown format"))?;
    if algorithm == Algorithm::Bcrypt {
        return password::verify(password, &stored.replacen("BCRYPT", "$2a", 1)).await;
    }
    Ok(verify_digest(algorithm, password, stored))
}

fn verify_digest(algorithm: Algorithm, password: &str, stored: &str) -> bool {
    let mut parts = stored.split('$').skip(1);
    let (Some(salt), Some(want)) = (parts.next(), parts.next()) else {
        return false;
    };
    let got = algorithm.digest(&(algorithm.digest(password) + salt));
    crate::same(&got, want)
}

pub fn needs_rehash(algorithm: Algorithm, stored: &str) -> bool {
    Algorithm::of(stored) != Some(algorithm)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_hashes_from_the_java_version() {
        for stored in [
            "SHA256$85b8dc4e03f735cad313f691dfc5daab$f1e080568514a16c083905228f1a4c7779f998d9d6dae8e5503fd27afe66d2cb",
            "SHA512$e1ab43cddb71463abcbbd3a036e1d51b$db468e6cf8c5bb153c5bf5ea15e66a1324a316d5500842d429ebefce60ba2037e81c7667574369659e270efc622f7f84f7fc3b8b93faacbf4cd916d966a15618",
        ] {
            let a = Algorithm::of(stored).unwrap();
            assert!(verify_digest(a, "Example123!", stored));
            assert!(!verify_digest(a, "Wrong", stored));
            assert!(!needs_rehash(a, stored) && needs_rehash(Algorithm::Bcrypt, stored));
        }
    }
}
