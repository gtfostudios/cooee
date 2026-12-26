//! Public-safe, `#![forbid(unsafe_code)]` cryptographic digest and RFC 2104 HMAC helpers.
//!
//! Provides standard MD5, SHA-1, SHA-256, and HMAC-SHA256 primitives plus lowercase hex encoding
//! so GTFO Rust services and CLIs never duplicate hash boilerplate or hand-rolled hex loops.

use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256};

/// Supported standard digest algorithms for file checksums, HTTP auth, and signing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashAlgorithm {
    Md5,
    Sha1,
    Sha256,
}

impl HashAlgorithm {
    /// Parses a case-insensitive algorithm token (`md5`, `sha1`/`sha-1`, `sha256`/`sha-256`).
    pub fn from_name(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "md5" => Some(Self::Md5),
            "sha1" | "sha-1" | "sha" => Some(Self::Sha1),
            "sha256" | "sha-256" => Some(Self::Sha256),
            _ => None,
        }
    }

    pub fn as_rfc_str(self) -> &'static str {
        match self {
            Self::Md5 => "MD5",
            Self::Sha1 => "SHA-1",
            Self::Sha256 => "SHA-256",
        }
    }

    pub fn hex_len(self) -> usize {
        match self {
            Self::Md5 => 32,
            Self::Sha1 => 40,
            Self::Sha256 => 64,
        }
    }

    pub fn hash_hex(self, data: &[u8]) -> String {
        match self {
            Self::Md5 => md5_hex(data),
            Self::Sha1 => sha1_hex(data),
            Self::Sha256 => sha256_hex(data),
        }
    }
}

/// Encodes raw bytes as lowercase ASCII hexadecimal.
#[inline]
pub fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Computes raw 16-byte MD5 digest.
#[inline]
pub fn md5_bytes(data: &[u8]) -> [u8; 16] {
    Md5::digest(data).into()
}

/// Computes lowercase hex MD5 digest (32 chars).
#[inline]
pub fn md5_hex(data: &[u8]) -> String {
    hex_lower(&md5_bytes(data))
}

/// Computes raw 20-byte SHA-1 digest.
#[inline]
pub fn sha1_bytes(data: &[u8]) -> [u8; 20] {
    Sha1::digest(data).into()
}

/// Computes lowercase hex SHA-1 digest (40 chars).
#[inline]
pub fn sha1_hex(data: &[u8]) -> String {
    hex_lower(&sha1_bytes(data))
}

/// Computes raw 32-byte SHA-256 digest.
#[inline]
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Computes lowercase hex SHA-256 digest (64 chars).
#[inline]
pub fn sha256_hex(data: &[u8]) -> String {
    hex_lower(&sha256_bytes(data))
}

/// Computes RFC 2104 HMAC-SHA256 (`32` bytes) with zero external HMAC crate overhead.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK_LEN: usize = 64;
    let mut key_block = [0u8; BLOCK_LEN];
    if key.len() > BLOCK_LEN {
        let hashed = sha256_bytes(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_LEN];
    let mut opad = [0x5cu8; BLOCK_LEN];
    for i in 0..BLOCK_LEN {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

/// Computes lowercase hex RFC 2104 HMAC-SHA256 (64 chars).
#[inline]
pub fn hmac_sha256_hex(key: &[u8], data: &[u8]) -> String {
    hex_lower(&hmac_sha256(key, data))
}

/// Decodes an ASCII hexadecimal string into raw bytes (returns `None` on odd length or invalid hex).
pub fn hex_decode(hex: &str) -> Option<Vec<u8>> {
    let bytes = hex.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let (pairs, _) = bytes.as_chunks::<2>();
    for &[hi, lo] in pairs {
        let h = hex_nibble(hi)?;
        let l = hex_nibble(lo)?;
        out.push((h << 4) | l);
    }
    Some(out)
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Encodes raw bytes using RFC 4648 §7 Base32hex (lowercase, no padding — DNSSEC NSEC3 format).
pub fn base32hex_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";
    let mut out = String::with_capacity((bytes.len() * 8).div_ceil(5));
    let mut acc: u32 = 0;
    let mut bits: u8 = 0;
    for &b in bytes {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((acc >> bits) & 0x1F) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((acc << (5 - bits)) & 0x1F) as usize] as char);
    }
    out
}

/// Decodes RFC 4648 §7 Base32hex (`0-9`, `A-V` / `a-v`, optional `=` padding) into raw bytes.
pub fn base32hex_decode(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity((input.len() * 5) / 8);
    let mut acc: u32 = 0;
    let mut bits: u8 = 0;
    for b in input.bytes() {
        let val: u32 = match b {
            b'0'..=b'9' => u32::from(b - b'0'),
            b'A'..=b'V' => u32::from(b - b'A' + 10),
            b'a'..=b'v' => u32::from(b - b'a' + 10),
            b'=' => continue,
            _ => return None,
        };
        acc = (acc << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xFF) as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_standard_rfc_vectors() {
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(sha1_hex(b"abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // RFC 4231 Test Case 2: key = "Jefe", data = "what do ya want for nothing?"
        assert_eq!(
            hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // Key longer than 64-byte block size (RFC 4231 Test Case 6)
        let long_key = [0xaau8; 131];
        assert_eq!(
            hmac_sha256_hex(
                &long_key,
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            ),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
        // RFC 4648 §10 Base32hex test vectors
        assert_eq!(base32hex_encode(b"foobar"), "cpnmuoj1e8");
        assert_eq!(base32hex_decode("CPNMUOJ1E8======").unwrap(), b"foobar");
        assert_eq!(hex_decode("deadBEEF").unwrap(), &[0xde, 0xad, 0xbe, 0xef]);
        assert!(hex_decode("abc").is_none());
    }
}
