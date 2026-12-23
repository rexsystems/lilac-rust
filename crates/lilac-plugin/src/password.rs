//! Slow password hashes, computed on the proxy's worker threads so nothing waits for them.

use crate::bindings::lilac::plugin::passwords as host;
use crate::{Error, Result};

/// bcrypt with a cost of 4 to 16; 10 is a good default.
pub async fn bcrypt(password: &str, cost: u32) -> Result<String> {
    host::hash(password.to_string(), host::Algorithm::Bcrypt(cost))
        .await
        .map_err(Error)
}

pub async fn argon2id(password: &str) -> Result<String> {
    host::hash(password.to_string(), host::Algorithm::Argon2id)
        .await
        .map_err(Error)
}

/// Check a password against a bcrypt or argon2 hash.
pub async fn verify(password: &str, hash: &str) -> Result<bool> {
    host::verify(password.to_string(), hash.to_string())
        .await
        .map_err(Error)
}
