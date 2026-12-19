//! The small part of NBT a proxy needs: skipping tags and writing text components.

use crate::buf::{ProtoError, Reader, Result, Writer};

pub const END: u8 = 0;
pub const BYTE: u8 = 1;
pub const SHORT: u8 = 2;
pub const INT: u8 = 3;
pub const LONG: u8 = 4;
pub const FLOAT: u8 = 5;
pub const DOUBLE: u8 = 6;
pub const BYTE_ARRAY: u8 = 7;
pub const STRING: u8 = 8;
pub const LIST: u8 = 9;
pub const COMPOUND: u8 = 10;
pub const INT_ARRAY: u8 = 11;
pub const LONG_ARRAY: u8 = 12;

const MAX_DEPTH: usize = 512;

fn skip_nbt_string(r: &mut Reader) -> Result<()> {
    let n = r.u16()? as usize;
    r.skip(n)
}

fn array_len(r: &mut Reader) -> Result<usize> {
    let n = r.i32()?;
    if n < 0 {
        return Err(ProtoError::Invalid("negative nbt array length"));
    }
    Ok(n as usize)
}

/// Skip the payload of a tag of type `ty`.
pub fn skip_payload(r: &mut Reader, ty: u8, depth: usize) -> Result<()> {
    if depth > MAX_DEPTH {
        return Err(ProtoError::Invalid("nbt nested too deep"));
    }
    match ty {
        END => Ok(()),
        BYTE => r.skip(1),
        SHORT => r.skip(2),
        INT | FLOAT => r.skip(4),
        LONG | DOUBLE => r.skip(8),
        BYTE_ARRAY => {
            let n = array_len(r)?;
            r.skip(n)
        }
        STRING => skip_nbt_string(r),
        LIST => {
            let elem = r.u8()?;
            let n = array_len(r)?;
            if elem == END && n > 0 {
                return Err(ProtoError::Invalid("nbt list of end tags"));
            }
            for _ in 0..n {
                skip_payload(r, elem, depth + 1)?;
            }
            Ok(())
        }
        COMPOUND => loop {
            let t = r.u8()?;
            if t == END {
                return Ok(());
            }
            skip_nbt_string(r)?;
            skip_payload(r, t, depth + 1)?;
        },
        INT_ARRAY => {
            let n = array_len(r)?;
            r.skip(
                n.checked_mul(4)
                    .ok_or(ProtoError::Invalid("nbt array too large"))?,
            )
        }
        LONG_ARRAY => {
            let n = array_len(r)?;
            r.skip(
                n.checked_mul(8)
                    .ok_or(ProtoError::Invalid("nbt array too large"))?,
            )
        }
        _ => Err(ProtoError::Invalid("unknown nbt tag type")),
    }
}

/// Skip a whole tag and return its raw bytes. Before 1.20.2 the root tag has a
/// name; from 1.20.2 it is nameless ("network NBT").
pub fn take_tag<'a>(r: &mut Reader<'a>, named_root: bool) -> Result<&'a [u8]> {
    let start = r.clone();
    let before = r.position();
    let ty = r.u8()?;
    if ty != END {
        if named_root {
            skip_nbt_string(r)?;
        }
        skip_payload(r, ty, 0)?;
    }
    let len = r.position() - before;
    let mut s = start;
    s.take(len)
}

/// Tiny NBT builder used for text components.
#[derive(Debug, Clone, PartialEq)]
pub enum Tag {
    Byte(i8),
    String(String),
    List(Vec<Tag>),
    Compound(Vec<(String, Tag)>),
}

impl Tag {
    fn type_id(&self) -> u8 {
        match self {
            Tag::Byte(_) => BYTE,
            Tag::String(_) => STRING,
            Tag::List(_) => LIST,
            Tag::Compound(_) => COMPOUND,
        }
    }

    fn write_payload(&self, out: &mut Vec<u8>) {
        match self {
            Tag::Byte(b) => out.put_u8(*b as u8),
            Tag::String(s) => write_nbt_string(out, s),
            Tag::List(items) => {
                let ty = items.first().map(|t| t.type_id()).unwrap_or(END);
                out.put_u8(ty);
                out.put_i32(items.len() as i32);
                for i in items {
                    i.write_payload(out);
                }
            }
            Tag::Compound(entries) => {
                for (k, v) in entries {
                    out.put_u8(v.type_id());
                    write_nbt_string(out, k);
                    v.write_payload(out);
                }
                out.put_u8(END);
            }
        }
    }

    /// Write as a nameless network root tag (1.20.2+).
    pub fn write_network(&self, out: &mut Vec<u8>) {
        out.put_u8(self.type_id());
        self.write_payload(out);
    }
}

/// NBT strings use Java's "modified UTF-8": NUL becomes 0xC0 0x80 and
/// characters outside the BMP are written as two 3-byte surrogates.
fn write_nbt_string(out: &mut Vec<u8>, s: &str) {
    let mut bytes = Vec::with_capacity(s.len());
    for unit in s.encode_utf16() {
        match unit {
            0x0001..=0x007F => bytes.push(unit as u8),
            0x0000 | 0x0080..=0x07FF => {
                bytes.push(0xC0 | (unit >> 6) as u8);
                bytes.push(0x80 | (unit & 0x3F) as u8);
            }
            _ => {
                bytes.push(0xE0 | (unit >> 12) as u8);
                bytes.push(0x80 | ((unit >> 6) & 0x3F) as u8);
                bytes.push(0x80 | (unit & 0x3F) as u8);
            }
        }
    }
    bytes.truncate(u16::MAX as usize);
    out.put_u16(bytes.len() as u16);
    out.extend_from_slice(&bytes);
}

/// Collect the visible text of an NBT text component (for logs and messages).
pub fn component_text(r: &mut Reader) -> Result<String> {
    let ty = r.u8()?;
    let mut out = String::new();
    collect(r, ty, false, &mut out, 0)?;
    Ok(out)
}

fn read_nbt_string(r: &mut Reader) -> Result<String> {
    let n = r.u16()? as usize;
    // Modified UTF-8 only differs from UTF-8 for NUL and astral characters.
    Ok(String::from_utf8_lossy(r.take(n)?).into_owned())
}

fn collect(r: &mut Reader, ty: u8, keep: bool, out: &mut String, depth: usize) -> Result<()> {
    if depth > MAX_DEPTH {
        return Err(ProtoError::Invalid("nbt nested too deep"));
    }
    match ty {
        STRING => {
            let s = read_nbt_string(r)?;
            if keep || depth == 0 {
                out.push_str(&s);
            }
            Ok(())
        }
        COMPOUND => loop {
            let t = r.u8()?;
            if t == END {
                return Ok(());
            }
            let key = read_nbt_string(r)?;
            let wanted = matches!(key.as_str(), "text" | "translate" | "extra" | "with" | "");
            if wanted {
                collect(
                    r,
                    t,
                    key == "text" || key == "translate" || key.is_empty(),
                    out,
                    depth + 1,
                )?;
            } else {
                skip_payload(r, t, depth + 1)?;
            }
        },
        LIST => {
            let elem = r.u8()?;
            let n = array_len(r)?;
            for _ in 0..n {
                collect(r, elem, true, out, depth + 1)?;
            }
            Ok(())
        }
        other => skip_payload(r, other, depth),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_then_skip() {
        let t = Tag::Compound(vec![
            ("text".into(), Tag::String("hi \u{1F600}".into())),
            ("bold".into(), Tag::Byte(1)),
            (
                "extra".into(),
                Tag::List(vec![Tag::Compound(vec![(
                    "text".into(),
                    Tag::String("x".into()),
                )])]),
            ),
        ]);
        let mut b = Vec::new();
        t.write_network(&mut b);
        b.push(0x42);
        let mut r = Reader::new(&b);
        let raw = take_tag(&mut r, false).unwrap();
        assert_eq!(raw.len(), b.len() - 1);
        assert_eq!(r.u8().unwrap(), 0x42);
    }

    #[test]
    fn named_root() {
        // TAG_Compound "" { TAG_Int "a" = 1 }
        let b = [10, 0, 0, 3, 0, 1, b'a', 0, 0, 0, 1, 0];
        let mut r = Reader::new(&b);
        assert_eq!(take_tag(&mut r, true).unwrap().len(), b.len());
    }
}
