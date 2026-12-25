//! The calls of Apple's CryptoKit, and of swift-crypto, which has the same
//! names on other systems.
//!
//! `HMAC<SHA256>.authenticationCode(for:using:)`: the hash function stands
//! between the signs behind the name. The calls without such a part are rows
//! of the tables ([`super::calls`]), and those of CommonCrypto are read as in
//! C.
//!
//! Source of the names: Apple, "Apple CryptoKit",
//! <https://developer.apple.com/documentation/cryptokit>, and the pages of
//! `Insecure`, `HMAC`, `HKDF`, `AES`, `ChaChaPoly`, `P256`, `Curve25519`,
//! `MLKEM768` and `MLDSA65` below it.

use super::Code;
use crate::knowledge::names;
use crate::model::Function;

/// Types that take a hash function between signs, and what they do.
pub(super) const WITH_HASH: &[(&str, Function)] =
    &[("HMAC", Function::Tag), ("HKDF", Function::Keyderive)];

/// The hash functions by the names of their types.
const HASHES: &[(&str, &str)] = &[
    ("MD5", "MD5"),
    ("SHA1", "SHA-1"),
    ("SHA256", "SHA-256"),
    ("SHA384", "SHA-384"),
    ("SHA512", "SHA-512"),
    ("SHA3_256", "SHA3-256"),
    ("SHA3_384", "SHA3-384"),
    ("SHA3_512", "SHA3-512"),
];

impl Code<'_> {
    /// Reads `HMAC<SHA256>(key: key)` and `HKDF<Insecure.SHA1>.deriveKey(...)`.
    /// Whether it was one. A type that is only named is no call.
    pub(super) fn hash_in_signs(&mut self, at: usize) -> bool {
        let name = self.text(at);
        let Some((_, function)) = WITH_HASH.iter().find(|(known, _)| *known == name) else {
            return false;
        };
        if !self.is_sign(at + 1, "<") {
            return false;
        }
        // `struct HMAC<H>` of the program itself.
        if self.begins_with_an_own_type(&self.path(at).0, at) {
            return true;
        }
        let Some(end) = (at + 2..at + 8).find(|at| self.is_sign(*at, ">")) else {
            return true;
        };
        let hash = end.checked_sub(1).and_then(|last| self.word(last));
        let hash = hash.and_then(|hash| HASHES.iter().find(|(known, _)| *known == hash));
        let method = self.word(end + 2).filter(|_| self.is_sign(end + 1, "."));
        let called = match method {
            None => self.is_sign(end + 1, "("),
            Some(_) => self.is_sign(end + 3, "("),
        };
        if !called {
            return true;
        }
        // `HMAC<H>` with a hash function that the code is given.
        let algorithm = hash.map_or_else(|| name.to_string(), |(_, hash)| format!("{name}-{hash}"));
        if let Some(spec) = names::parse(&algorithm) {
            let symbol = match method {
                Some(method) => format!("{name}.{method}"),
                None => name.to_string(),
            };
            self.add(at, spec, Some(*function), symbol, false);
        }
        true
    }
}
