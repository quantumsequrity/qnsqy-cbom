//! Parsers shared by the readers: ASN.1 in BER and DER, PEM blocks, and
//! small helpers for bytes and text.

pub mod ber;
pub mod derw;
pub mod ecpoint;
pub mod lineno;
pub mod memory;
pub mod pem;
pub mod prime;
pub mod standin;

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// The text of a file: see [`text`].
#[derive(Debug)]
pub enum Text<'a> {
    /// The bytes of the file, which are UTF-8
    AsItIs(&'a str),
    /// A copy with a sign in place of what is no UTF-8. It may hold keys, and
    /// is wiped when it is dropped.
    Repaired(Zeroizing<String>),
}

impl std::ops::Deref for Text<'_> {
    type Target = str;

    fn deref(&self) -> &str {
        match self {
            Text::AsItIs(text) => text,
            Text::Repaired(text) => text,
        }
    }
}

/// The bytes of a file as a text. Only where they are no UTF-8 a copy is
/// made.
#[must_use]
pub fn text(data: &[u8]) -> Text<'_> {
    match std::str::from_utf8(data) {
        Ok(text) => Text::AsItIs(text),
        Err(_) => Text::Repaired(Zeroizing::new(String::from_utf8_lossy(data).into_owned())),
    }
}

/// The SHA-256 of `data` in lower-case hexadecimal.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

/// Bytes in lower-case hexadecimal.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(char::from(
            DIGITS.get(usize::from(b >> 4)).copied().unwrap_or(b'0'),
        ));
        out.push(char::from(
            DIGITS.get(usize::from(b & 0x0f)).copied().unwrap_or(b'0'),
        ));
    }
    out
}

/// Whether `data` looks like text: no NUL byte in its first 8 KiB, and it is
/// valid UTF-8 there (a cut inside a character at the end is allowed).
#[must_use]
pub fn looks_like_text(data: &[u8]) -> bool {
    let sample = data.get(..data.len().min(8192)).unwrap_or(data);
    if sample.is_empty() || sample.contains(&0) {
        return false;
    }
    match std::str::from_utf8(sample) {
        Ok(_) => true,
        Err(e) => e.error_len().is_none() && e.valid_up_to() + 4 > sample.len(),
    }
}

/// A name that a file gives, made safe to show: no control characters, and at
/// most `max` characters.
#[must_use]
pub fn shown(name: &str, max: usize) -> String {
    name.trim()
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .take(max)
        .collect()
}

/// A big-endian unsigned integer of up to four bytes.
#[must_use]
pub fn be_u32(bytes: &[u8]) -> Option<u32> {
    let four: [u8; 4] = bytes.get(..4)?.try_into().ok()?;
    Some(u32::from_be_bytes(four))
}

/// A little-endian unsigned integer of four bytes.
#[must_use]
pub fn le_u32(bytes: &[u8]) -> Option<u32> {
    let four: [u8; 4] = bytes.get(..4)?.try_into().ok()?;
    Some(u32::from_le_bytes(four))
}

/// A little-endian unsigned integer of eight bytes.
#[must_use]
pub fn le_u64(bytes: &[u8]) -> Option<u64> {
    let eight: [u8; 8] = bytes.get(..8)?.try_into().ok()?;
    Some(u64::from_le_bytes(eight))
}

/// A little-endian unsigned integer of two bytes.
#[must_use]
pub fn le_u16(bytes: &[u8]) -> Option<u16> {
    let two: [u8; 2] = bytes.get(..2)?.try_into().ok()?;
    Some(u16::from_le_bytes(two))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_of_the_empty_input_is_the_known_value() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn hex_is_lower_case() {
        assert_eq!(hex(&[0x00, 0xab, 0xff]), "00abff");
    }

    #[test]
    fn text_detection() {
        assert!(looks_like_text(b"ssl_protocols TLSv1.2;\n"));
        assert!(!looks_like_text(b"\x30\x82\x01\x00\x00"));
        assert!(!looks_like_text(b""));
        assert!(looks_like_text("caf\u{e9}".as_bytes()));
        assert!(!looks_like_text(&[0xff, 0xfe, 0x41, 0x42]));
    }

    #[test]
    fn integers() {
        assert_eq!(be_u32(&[0, 0, 1, 0]), Some(256));
        assert_eq!(le_u32(&[0, 1, 0, 0]), Some(256));
        assert_eq!(le_u16(&[1, 2]), Some(0x0201));
        assert_eq!(be_u32(&[1, 2]), None);
    }
}
