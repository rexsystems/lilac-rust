//! Packet framing with optional zlib compression and AES/CFB8 encryption.
//!
//! [`PacketReader::read`] is cancel safe: bytes read from the socket are kept
//! (and decrypted) in the reader's own buffer before any other await, so it
//! can be used inside `tokio::select!`.

use crate::buf::{varint_len, Reader, Writer};
use aes::Aes128;
use bytes::{Buf, Bytes, BytesMut};
use cfb8::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use flate2::{Compress, Compression, Decompress, FlushCompress, FlushDecompress, Status};
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Largest frame the protocol allows (a 3 byte varint length).
pub const MAX_FRAME: usize = 2_097_151;
/// Largest decompressed packet Lilac will inflate (vanilla allows 8 MiB).
pub const MAX_DECOMPRESSED: usize = 8 * 1024 * 1024;

type Enc = cfb8::Encryptor<Aes128>;
type Dec = cfb8::Decryptor<Aes128>;

#[derive(Debug, thiserror::Error)]
pub enum CodecError {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("frame length is invalid")]
    BadLength,
    #[error("frame of {0} bytes is over the limit")]
    TooLarge(usize),
    #[error("compressed packet is invalid")]
    BadCompression,
    #[error("packet has no id")]
    NoId,
}

/// One decoded packet: the id plus the full uncompressed payload.
#[derive(Debug, Clone)]
pub struct Packet {
    pub id: i32,
    /// Packet id varint followed by the body.
    pub payload: Bytes,
    body_start: usize,
}

impl Packet {
    pub fn new(id: i32, body: &[u8]) -> Self {
        let mut p = Vec::with_capacity(body.len() + 5);
        p.put_varint(id);
        let body_start = p.len();
        p.extend_from_slice(body);
        Self {
            id,
            payload: Bytes::from(p),
            body_start,
        }
    }

    pub fn from_payload(payload: Bytes) -> Result<Self, CodecError> {
        let mut r = Reader::new(&payload);
        let id = r.varint().map_err(|_| CodecError::NoId)?;
        let body_start = r.position();
        Ok(Self {
            id,
            payload,
            body_start,
        })
    }

    pub fn body(&self) -> &[u8] {
        &self.payload[self.body_start..]
    }

    pub fn reader(&self) -> Reader<'_> {
        Reader::new(self.body())
    }

    /// Same body under another id (used when ids differ between states).
    pub fn with_id(&self, id: i32) -> Packet {
        if id == self.id {
            return self.clone();
        }
        Packet::new(id, self.body())
    }
}

fn decrypt(dec: &mut Dec, data: &mut [u8]) {
    // SAFETY: CFB8 has a block size of one byte, and `GenericArray<u8, U1>`
    // is a transparent wrapper around `[u8; 1]`, so a byte slice and a slice
    // of one-byte blocks have the same layout.
    let blocks = unsafe { &mut *(data as *mut [u8] as *mut [cfb8::cipher::Block<Dec>]) };
    dec.decrypt_blocks_mut(blocks);
}

fn encrypt(enc: &mut Enc, data: &mut [u8]) {
    // SAFETY: see `decrypt`.
    let blocks = unsafe { &mut *(data as *mut [u8] as *mut [cfb8::cipher::Block<Enc>]) };
    enc.encrypt_blocks_mut(blocks);
}

/// Reads packets from a byte stream.
pub struct PacketReader<R> {
    inner: R,
    buf: BytesMut,
    cipher: Option<Dec>,
    threshold: Option<usize>,
    inflater: Decompress,
    max_frame: usize,
}

impl<R: AsyncRead + Unpin> PacketReader<R> {
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            buf: BytesMut::with_capacity(8 * 1024),
            cipher: None,
            threshold: None,
            inflater: Decompress::new(true),
            max_frame: MAX_FRAME,
        }
    }

    /// Lower the largest accepted frame (used for players, who never need 2 MiB before login).
    pub fn set_max_frame(&mut self, max: usize) {
        self.max_frame = max.min(MAX_FRAME);
    }

    /// Turn on decryption. Bytes that are already buffered are decrypted too.
    pub fn enable_encryption(&mut self, key: &[u8; 16]) {
        self.enable_encryption_iv(key, key);
    }

    /// Same with a separate IV (the 26.4+ key exchange).
    pub fn enable_encryption_iv(&mut self, key: &[u8; 16], iv: &[u8; 16]) {
        let mut dec = Dec::new(key.into(), iv.into());
        decrypt(&mut dec, &mut self.buf);
        self.cipher = Some(dec);
    }

    pub fn set_compression(&mut self, threshold: Option<usize>) {
        self.threshold = threshold;
    }

    pub fn get_ref(&self) -> &R {
        &self.inner
    }

    /// Wait until at least one byte is buffered and return it without consuming it.
    pub async fn peek_byte(&mut self) -> Result<Option<u8>, CodecError> {
        while self.buf.is_empty() {
            if !self.fill().await? {
                return Ok(None);
            }
        }
        Ok(Some(self.buf[0]))
    }

    /// Wait until more than `n` bytes are buffered. False if the other side is done.
    pub async fn wait_for_more(&mut self, n: usize) -> Result<bool, CodecError> {
        while self.buf.len() <= n {
            if !self.fill().await? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Everything buffered, for a connection that goes on as raw bytes.
    pub fn take_buffered(&mut self) -> BytesMut {
        self.buf.split()
    }

    pub fn get_mut(&mut self) -> &mut R {
        &mut self.inner
    }

    /// Bytes buffered but not yet parsed.
    pub fn buffered(&self) -> &[u8] {
        &self.buf
    }

    async fn fill(&mut self) -> Result<bool, CodecError> {
        let start = self.buf.len();
        self.buf.reserve(4096);
        let n = self.inner.read_buf(&mut self.buf).await?;
        if n == 0 {
            return Ok(false);
        }
        if let Some(dec) = &mut self.cipher {
            decrypt(dec, &mut self.buf[start..]);
        }
        Ok(true)
    }

    /// Next packet, or `None` when the other side closed the connection cleanly.
    pub async fn read(&mut self) -> Result<Option<Packet>, CodecError> {
        loop {
            if let Some(p) = self.try_frame()? {
                return Ok(Some(p));
            }
            if !self.fill().await? {
                if self.buf.is_empty() {
                    return Ok(None);
                }
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
            }
        }
    }

    /// A packet that is already fully buffered, without waiting for the socket.
    pub fn try_next(&mut self) -> Result<Option<Packet>, CodecError> {
        self.try_frame()
    }

    fn try_frame(&mut self) -> Result<Option<Packet>, CodecError> {
        // Frame length: a varint of at most 3 bytes.
        let mut len: usize = 0;
        let mut header = 0;
        loop {
            if header >= self.buf.len() {
                return Ok(None);
            }
            if header == 3 {
                return Err(CodecError::BadLength);
            }
            let b = self.buf[header];
            len |= ((b & 0x7F) as usize) << (7 * header);
            header += 1;
            if b & 0x80 == 0 {
                break;
            }
        }
        if len == 0 {
            return Err(CodecError::BadLength);
        }
        if len > self.max_frame {
            return Err(CodecError::TooLarge(len));
        }
        if self.buf.len() < header + len {
            self.buf.reserve(header + len - self.buf.len());
            return Ok(None);
        }
        self.buf.advance(header);
        let frame = self.buf.split_to(len).freeze();
        let payload = match self.threshold {
            None => frame,
            Some(threshold) => {
                let mut r = Reader::new(&frame);
                let data_len = r.varint().map_err(|_| CodecError::BadCompression)?;
                let rest = frame.slice(r.position()..);
                if data_len == 0 {
                    // Sent uncompressed. Vanilla rejects this above the threshold;
                    // we accept it, as BungeeCord does, to stay compatible.
                    rest
                } else {
                    if data_len < 0
                        || (data_len as usize) < threshold
                        || data_len as usize > MAX_DECOMPRESSED
                    {
                        return Err(CodecError::BadCompression);
                    }
                    Bytes::from(inflate(&mut self.inflater, &rest, data_len as usize)?)
                }
            }
        };
        if payload.is_empty() {
            return Err(CodecError::NoId);
        }
        Packet::from_payload(payload).map(Some)
    }

    pub fn into_parts(self) -> (R, BytesMut) {
        (self.inner, self.buf)
    }
}

fn inflate(d: &mut Decompress, input: &[u8], expected: usize) -> Result<Vec<u8>, CodecError> {
    d.reset(true);
    let mut out = Vec::with_capacity(expected);
    match d.decompress_vec(input, &mut out, FlushDecompress::Finish) {
        Ok(Status::StreamEnd) if out.len() == expected => Ok(out),
        _ => Err(CodecError::BadCompression),
    }
}

/// Writes packets to a byte stream.
pub struct PacketWriter<W> {
    inner: W,
    cipher: Option<Enc>,
    threshold: Option<usize>,
    deflater: Compress,
    level: u32,
    out: BytesMut,
    scratch: Vec<u8>,
}

impl<W: AsyncWrite + Unpin> PacketWriter<W> {
    pub fn new(inner: W) -> Self {
        Self {
            inner,
            cipher: None,
            threshold: None,
            deflater: Compress::new(Compression::new(4), true),
            level: 4,
            out: BytesMut::with_capacity(8 * 1024),
            scratch: Vec::new(),
        }
    }

    pub fn enable_encryption(&mut self, key: &[u8; 16]) {
        self.enable_encryption_iv(key, key);
    }

    /// Same with a separate IV (the 26.4+ key exchange).
    pub fn enable_encryption_iv(&mut self, key: &[u8; 16], iv: &[u8; 16]) {
        self.cipher = Some(Enc::new(key.into(), iv.into()));
    }

    pub fn set_compression(&mut self, threshold: Option<usize>, level: u32) {
        self.threshold = threshold;
        if level != self.level {
            self.level = level.min(9);
            self.deflater = Compress::new(Compression::new(self.level), true);
        }
    }

    pub fn compression(&self) -> Option<usize> {
        self.threshold
    }

    /// Queue a packet given as id + body.
    pub fn queue(&mut self, id: i32, body: &[u8]) {
        let mut payload = std::mem::take(&mut self.scratch);
        payload.clear();
        payload.put_varint(id);
        payload.extend_from_slice(body);
        self.queue_payload(&payload);
        self.scratch = payload;
    }

    /// Queue a packet given as its full payload (id varint + body).
    pub fn queue_payload(&mut self, payload: &[u8]) {
        let start = self.out.len();
        match self.threshold {
            None => {
                self.out.put_varint(payload.len() as i32);
                self.out.extend_from_slice(payload);
            }
            Some(t) if payload.len() < t => {
                self.out.put_varint(payload.len() as i32 + 1);
                self.out.put_u8(0);
                self.out.extend_from_slice(payload);
            }
            Some(_) => {
                self.deflater.reset();
                let mut z = Vec::with_capacity(payload.len() / 2 + 64);
                loop {
                    let before_in = self.deflater.total_in() as usize;
                    let status = self
                        .deflater
                        .compress_vec(&payload[before_in..], &mut z, FlushCompress::Finish)
                        .expect("deflate cannot fail on valid input");
                    if status == Status::StreamEnd {
                        break;
                    }
                    z.reserve(z.capacity().max(1024));
                }
                let data_len = payload.len() as i32;
                self.out.put_varint((varint_len(data_len) + z.len()) as i32);
                self.out.put_varint(data_len);
                self.out.extend_from_slice(&z);
            }
        }
        if let Some(enc) = &mut self.cipher {
            encrypt(enc, &mut self.out[start..]);
        }
    }

    pub fn queue_packet(&mut self, p: &Packet) {
        self.queue_payload(&p.payload);
    }

    pub async fn flush(&mut self) -> io::Result<()> {
        if !self.out.is_empty() {
            self.inner.write_all(&self.out).await?;
            self.out.clear();
        }
        Ok(())
    }

    pub async fn send(&mut self, id: i32, body: &[u8]) -> io::Result<()> {
        self.queue(id, body);
        self.flush().await
    }

    pub async fn send_packet(&mut self, p: &Packet) -> io::Result<()> {
        self.queue_packet(p);
        self.flush().await
    }

    /// Write bytes exactly as given (legacy ping replies).
    pub async fn send_raw(&mut self, data: &[u8]) -> io::Result<()> {
        self.flush().await?;
        self.inner.write_all(data).await
    }

    pub fn get_mut(&mut self) -> &mut W {
        &mut self.inner
    }

    pub async fn shutdown(&mut self) -> io::Result<()> {
        let _ = self.flush().await;
        self.inner.shutdown().await
    }

    pub fn get_ref(&self) -> &W {
        &self.inner
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn roundtrip(
        threshold: Option<usize>,
        key: Option<[u8; 16]>,
        packets: &[(i32, Vec<u8>)],
    ) {
        let (a, b) = tokio::io::duplex(1 << 20);
        let mut w = PacketWriter::new(a);
        let mut r = PacketReader::new(b);
        w.set_compression(threshold, 6);
        r.set_compression(threshold);
        if let Some(k) = key {
            w.enable_encryption(&k);
            r.enable_encryption(&k);
        }
        for (id, body) in packets {
            w.queue(*id, body);
        }
        w.flush().await.unwrap();
        for (id, body) in packets {
            let p = r.read().await.unwrap().unwrap();
            assert_eq!(p.id, *id);
            assert_eq!(p.body(), &body[..]);
        }
    }

    #[tokio::test]
    async fn plain_compressed_encrypted() {
        let big = (0..100_000u32).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        let packets = vec![
            (0, vec![]),
            (5, vec![1, 2, 3]),
            (0x7f, big.clone()),
            (300, b"hello".to_vec()),
        ];
        roundtrip(None, None, &packets).await;
        roundtrip(Some(256), None, &packets).await;
        roundtrip(Some(256), Some([7u8; 16]), &packets).await;
        roundtrip(None, Some([9u8; 16]), &packets).await;
    }

    #[tokio::test]
    async fn encryption_enabled_mid_buffer() {
        // The client may send its first encrypted bytes in the same TCP read as
        // the last plain packet; the reader must decrypt what it already holds.
        let (a, b) = tokio::io::duplex(1 << 16);
        let mut w = PacketWriter::new(a);
        let mut r = PacketReader::new(b);
        let key = [3u8; 16];
        w.queue(1, b"plain");
        w.enable_encryption(&key);
        w.queue(2, b"secret");
        w.flush().await.unwrap();
        let p = r.read().await.unwrap().unwrap();
        assert_eq!((p.id, p.body()), (1, &b"plain"[..]));
        r.enable_encryption(&key);
        let p = r.read().await.unwrap().unwrap();
        assert_eq!((p.id, p.body()), (2, &b"secret"[..]));
    }

    #[tokio::test]
    async fn rejects_bad_frames() {
        let (mut a, b) = tokio::io::duplex(1024);
        let mut r = PacketReader::new(b);
        a.write_all(&[0xff, 0xff, 0xff, 0x7f]).await.unwrap();
        assert!(r.read().await.is_err());

        let (mut a, b) = tokio::io::duplex(1024);
        let mut r = PacketReader::new(b);
        r.set_max_frame(100);
        let mut f = Vec::new();
        f.put_varint(5000);
        a.write_all(&f).await.unwrap();
        assert!(matches!(r.read().await, Err(CodecError::TooLarge(5000))));
    }
}
