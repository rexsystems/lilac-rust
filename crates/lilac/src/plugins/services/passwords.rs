//! bcrypt and argon2, on their own threads so nothing waits for them.

use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use argon2::Argon2;
use std::sync::OnceLock;
use tokio::sync::Semaphore;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Algorithm {
    /// Cost, 4 to 16.
    Bcrypt(u32),
    Argon2id,
}

/// A higher bcrypt cost takes minutes; refuse it instead of losing a thread to it.
const MAX_COST: u32 = 16;
const MAX_PASSWORD: usize = 1024;

/// Slow on purpose, so a flood of logins must not take every core.
fn slots() -> &'static Semaphore {
    static SLOTS: OnceLock<Semaphore> = OnceLock::new();
    SLOTS.get_or_init(|| {
        let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
        Semaphore::new((cores / 2).max(1))
    })
}

async fn work<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    let _slot = slots().acquire().await.map_err(|e| e.to_string())?;
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| e.to_string())?
}

fn check_length(password: &str) -> Result<(), String> {
    if password.len() > MAX_PASSWORD {
        return Err(format!(
            "the password is longer than {MAX_PASSWORD} characters"
        ));
    }
    Ok(())
}

pub async fn hash(password: String, algorithm: Algorithm) -> Result<String, String> {
    check_length(&password)?;
    if let Algorithm::Bcrypt(cost) = algorithm {
        if !(4..=MAX_COST).contains(&cost) {
            return Err(format!("the bcrypt cost must be 4 to {MAX_COST}"));
        }
    }
    work(move || match algorithm {
        Algorithm::Bcrypt(cost) => bcrypt::hash(password, cost).map_err(|e| e.to_string()),
        Algorithm::Argon2id => Argon2::default()
            .hash_password(password.as_bytes())
            .map(|h| h.to_string())
            .map_err(|e| e.to_string()),
    })
    .await
}

/// `hash` is bcrypt (`$2a$`, `$2b$`, `$2y$`) or argon2.
pub async fn verify(password: String, hash: String) -> Result<bool, String> {
    check_length(&password)?;
    if hash.starts_with("$argon2") {
        return work(move || {
            let parsed = argon2::PasswordHash::new(&hash).map_err(|e| e.to_string())?;
            Ok(Argon2::default()
                .verify_password(password.as_bytes(), &parsed)
                .is_ok())
        })
        .await;
    }
    let cost: u32 = hash
        .split('$')
        .nth(2)
        .and_then(|c| c.parse().ok())
        .ok_or("not a bcrypt or argon2 hash")?;
    if cost > MAX_COST {
        return Err(format!("the hash's cost is above {MAX_COST}"));
    }
    work(move || bcrypt::verify(password, &hash).map_err(|e| e.to_string())).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn hashes_and_verifies() {
        for alg in [Algorithm::Bcrypt(4), Algorithm::Argon2id] {
            let h = hash("hunter22".into(), alg).await.unwrap();
            assert!(verify("hunter22".into(), h.clone()).await.unwrap(), "{h}");
            assert!(!verify("hunter23".into(), h).await.unwrap());
        }
        // From jBCrypt, which LilacAuth for Velocity uses.
        let java = "$2a$06$m0CrhHm10qJ3lXRY.5zDGO3rS2KdeeWLuGmsfGlMfOxih58VYVfxe";
        assert!(verify("a".into(), java.into()).await.unwrap());
        assert!(verify("x".into(), "plain".into()).await.is_err());
        assert!(hash("x".into(), Algorithm::Bcrypt(30)).await.is_err());
    }
}
