//! Codes from an authenticator app, for accounts that already have a second
//! factor. (Turning it on and off comes in a later version.)

use hmac::{Hmac, Mac};
use sha1::Sha1;

const STEP: u64 = 30;

/// Whether `code` is right now, half a minute ago or half a minute from now.
pub fn check(key: &str, code: &str, now: u64) -> bool {
    let (Some(key), Ok(code)) = (base32(key), code.parse::<u32>()) else {
        return false;
    };
    let step = now / STEP;
    [step.saturating_sub(1), step, step + 1]
        .into_iter()
        .any(|s| at(&key, s) == code)
}

fn at(key: &[u8], step: u64) -> u32 {
    let mut mac = Hmac::<Sha1>::new_from_slice(key).expect("any key length works");
    mac.update(&step.to_be_bytes());
    let h = mac.finalize().into_bytes();
    let i = (h[19] & 0xF) as usize;
    let n = u32::from_be_bytes([h[i], h[i + 1], h[i + 2], h[i + 3]]);
    (n & 0x7FFF_FFFF) % 1_000_000
}

fn base32(s: &str) -> Option<Vec<u8>> {
    let (mut bits, mut n, mut out) = (0u32, 0, Vec::new());
    for c in s.trim_end_matches('=').bytes() {
        let v = match c.to_ascii_uppercase() {
            c @ b'A'..=b'Z' => c - b'A',
            c @ b'2'..=b'7' => c - b'2' + 26,
            _ => return None,
        };
        bits = bits << 5 | v as u32;
        n += 5;
        if n >= 8 {
            n -= 8;
            out.push((bits >> n) as u8);
        }
    }
    (!out.is_empty()).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_6238_vectors() {
        let key = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"; // "12345678901234567890"
        for (time, code) in [
            (59, "287082"),
            (1111111109, "081804"),
            (1234567890, "005924"),
            (20000000000, "353130"),
        ] {
            assert!(check(key, code, time), "{time}");
            assert!(check(key, code, time + 30), "{time}");
            assert!(!check(key, code, time + 90), "{time}");
        }
        assert!(!check(key, "", 59) && !check("", "287082", 59) && !check("!", "0", 59));
    }
}
