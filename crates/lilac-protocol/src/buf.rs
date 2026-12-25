//! Reading and writing protocol primitives.

use uuid::Uuid;

/// Something in a packet did not match the protocol.
#[derive(Debug, thiserror::Error)]
pub enum ProtoError {
    #[error("packet ended early")]
    Eof,
    #[error("varint is too long")]
    VarIntTooLong,
    #[error("string is longer than {0} characters")]
    StringTooLong(usize),
    #[error("invalid utf-8 in string")]
    BadUtf8,
    #[error("{0}")]
    Invalid(&'static str),
    #[error("packet is too large ({0} bytes)")]
    TooLarge(usize),
}

pub type Result<T> = std::result::Result<T, ProtoError>;

/// A cursor over a packet body.
#[derive(Debug, Clone)]
pub struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    pub fn position(&self) -> usize {
        self.pos
    }

    pub fn rest(&self) -> &'a [u8] {
        &self.data[self.pos..]
    }

    pub fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.remaining() < n {
            return Err(ProtoError::Eof);
        }
        let s = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    pub fn skip(&mut self, n: usize) -> Result<()> {
        self.take(n).map(|_| ())
    }

    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    pub fn i8(&mut self) -> Result<i8> {
        Ok(self.u8()? as i8)
    }

    pub fn bool(&mut self) -> Result<bool> {
        Ok(self.u8()? != 0)
    }

    pub fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }

    pub fn i16(&mut self) -> Result<i16> {
        Ok(self.u16()? as i16)
    }

    pub fn i32(&mut self) -> Result<i32> {
        Ok(i32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }

    pub fn i64(&mut self) -> Result<i64> {
        Ok(i64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }

    pub fn f32(&mut self) -> Result<f32> {
        Ok(f32::from_bits(self.i32()? as u32))
    }

    pub fn varint(&mut self) -> Result<i32> {
        let mut value: u32 = 0;
        for i in 0..5 {
            let b = self.u8()?;
            value |= ((b & 0x7F) as u32) << (7 * i);
            if b & 0x80 == 0 {
                return Ok(value as i32);
            }
        }
        Err(ProtoError::VarIntTooLong)
    }

    /// A varint used as a length; rejects negative values and values above `max`.
    pub fn len(&mut self, max: usize) -> Result<usize> {
        let n = self.varint()?;
        if n < 0 {
            return Err(ProtoError::Invalid("negative length"));
        }
        let n = n as usize;
        if n > max {
            return Err(ProtoError::TooLarge(n));
        }
        Ok(n)
    }

    pub fn string(&mut self, max_chars: usize) -> Result<&'a str> {
        let byte_len = self.len(max_chars.saturating_mul(3))?;
        let bytes = self.take(byte_len)?;
        let s = std::str::from_utf8(bytes).map_err(|_| ProtoError::BadUtf8)?;
        if s.chars().count() > max_chars {
            return Err(ProtoError::StringTooLong(max_chars));
        }
        Ok(s)
    }

    pub fn byte_array(&mut self, max: usize) -> Result<&'a [u8]> {
        let n = self.len(max)?;
        self.take(n)
    }

    /// 1.7 byte array: a two byte length, or three when Forge sends a long one.
    pub fn byte_array_1_7(&mut self, max: usize) -> Result<&'a [u8]> {
        let mut n = self.u16()? as usize;
        if n & 0x8000 != 0 {
            n = (n & 0x7FFF) | (self.u8()? as usize) << 15;
        }
        if n > max {
            return Err(ProtoError::TooLarge(n));
        }
        self.take(n)
    }

    pub fn uuid(&mut self) -> Result<Uuid> {
        Ok(Uuid::from_bytes(self.take(16)?.try_into().unwrap()))
    }
}

/// Number of bytes a varint takes.
pub fn varint_len(v: i32) -> usize {
    let v = v as u32;
    match v {
        0..=0x7F => 1,
        0x80..=0x3FFF => 2,
        0x4000..=0x1F_FFFF => 3,
        0x20_0000..=0xFFF_FFFF => 4,
        _ => 5,
    }
}

/// Helpers for building packet bodies.
pub trait Writer {
    fn put_u8(&mut self, v: u8);
    fn put_slice(&mut self, v: &[u8]);

    fn put_bool(&mut self, v: bool) {
        self.put_u8(v as u8);
    }
    fn put_u16(&mut self, v: u16) {
        self.put_slice(&v.to_be_bytes());
    }
    fn put_i32(&mut self, v: i32) {
        self.put_slice(&v.to_be_bytes());
    }
    fn put_i64(&mut self, v: i64) {
        self.put_slice(&v.to_be_bytes());
    }
    fn put_varint(&mut self, v: i32) {
        let mut v = v as u32;
        loop {
            if v & !0x7F == 0 {
                self.put_u8(v as u8);
                return;
            }
            self.put_u8((v as u8 & 0x7F) | 0x80);
            v >>= 7;
        }
    }
    fn put_string(&mut self, s: &str) {
        self.put_varint(s.len() as i32);
        self.put_slice(s.as_bytes());
    }
    fn put_byte_array(&mut self, b: &[u8]) {
        self.put_varint(b.len() as i32);
        self.put_slice(b);
    }
    /// 1.7 byte array, see [`Reader::byte_array_1_7`].
    fn put_byte_array_1_7(&mut self, b: &[u8]) {
        let (low, high) = (b.len() & 0x7FFF, b.len() >> 15);
        if high == 0 {
            self.put_u16(low as u16);
        } else {
            self.put_u16(low as u16 | 0x8000);
            self.put_u8(high as u8);
        }
        self.put_slice(b);
    }
    fn put_uuid(&mut self, u: &Uuid) {
        self.put_slice(u.as_bytes());
    }
}

impl Writer for Vec<u8> {
    fn put_u8(&mut self, v: u8) {
        self.push(v);
    }
    fn put_slice(&mut self, v: &[u8]) {
        self.extend_from_slice(v);
    }
}

impl Writer for bytes::BytesMut {
    fn put_u8(&mut self, v: u8) {
        bytes::BufMut::put_u8(self, v);
    }
    fn put_slice(&mut self, v: &[u8]) {
        self.extend_from_slice(v);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_roundtrip() {
        for v in [0, 1, 127, 128, 255, 25565, 2097151, i32::MAX, -1, i32::MIN] {
            let mut b = Vec::new();
            b.put_varint(v);
            assert_eq!(b.len(), varint_len(v));
            assert_eq!(Reader::new(&b).varint().unwrap(), v);
        }
        // Known encodings from the protocol docs.
        let mut b = Vec::new();
        b.put_varint(-1);
        assert_eq!(b, [0xff, 0xff, 0xff, 0xff, 0x0f]);
        assert!(Reader::new(&[0xff, 0xff, 0xff, 0xff, 0xff, 0x01])
            .varint()
            .is_err());
    }

    #[test]
    fn string_limits() {
        let mut b = Vec::new();
        b.put_string("Alex");
        assert_eq!(Reader::new(&b).string(16).unwrap(), "Alex");
        assert!(Reader::new(&b).string(3).is_err());
        let mut bad = Vec::new();
        bad.put_varint(1_000_000);
        assert!(Reader::new(&bad).string(16).is_err());
    }
}
