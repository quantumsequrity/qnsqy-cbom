//! OpenPGP data (RFC 9580 and RFC 4880): keys and keyrings, encrypted
//! messages, and signatures, in binary form or ASCII armor.
//!
//! From keys the reader takes the algorithm and size, the creation time, the
//! usage flags and expiry that the key's own signatures state, the
//! fingerprint, and how a secret key is protected. From an encrypted message
//! it takes how the session key is wrapped for each recipient (which is what
//! decides whether the data can be harvested now and decrypted later) and
//! how the data itself is encrypted. The encrypted or signed data is never
//! read.

use super::keys::{self, Encryption, KeyFacts, KeyProtection};
use super::x509::rfc3339;
use super::{times, withheld, Ctx};
use crate::archive::{deflate_start, BlockCount};
use crate::error::Result;
use crate::fsio::FileView;
use crate::knowledge::{iana, oids};
use crate::model::inventory::{IN_OPENPGP, OF_PRIMARY_KEY, SELF_SIGNED};
use crate::model::{
    AlgorithmSpec, Asset, AssetKind, Basis, Curve, Family, Found, Function, HashAlg, KeyState,
    MaterialAsset, MaterialType, Mode, Occurrence, Related, RsaScheme,
};
use crate::parse::ber::oid_to_string;
use crate::parse::pem::PemBlock;
use crate::parse::{be_u32, hex};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::collections::HashSet;

/// What this reader looks for, for the `rules` listing.
pub const ABOUT: &str = "OpenPGP keys and keyrings, encrypted messages and signatures, binary or \
     armored: key algorithms and sizes, usage flags, expiry, fingerprints, the protection of \
     secret keys, the recipients and cipher of encrypted data";

/// Enough for any keyring a scan meets; a hostile file cannot make more work.
const MAX_PACKETS: usize = 20_000;
/// The most signatures of one file that are listed.
const MAX_SIGNATURES: usize = 1_000;

const OID_ED25519: &str = "1.3.101.112";
const OID_ED448: &str = "1.3.101.113";
const OID_X25519: &str = "1.3.101.110";
const OID_X448: &str = "1.3.101.111";

/// The bytes after a body that is written in parts. Each part has its own
/// length, and the last one has a length of the usual kind (RFC 9580,
/// 4.2.1.4). `None` when the data ends before the last part does.
fn after_parts(mut rest: &[u8]) -> Option<&[u8]> {
    loop {
        let (&first, after) = rest.split_first()?;
        match first {
            0..=191 => return after.get(usize::from(first)..),
            192..=223 => {
                let (&second, after) = after.split_first()?;
                let len = ((usize::from(first) - 192) << 8) + usize::from(second) + 192;
                return after.get(len..);
            }
            255 => {
                let len = usize::try_from(be_u32(after)?).ok()?;
                return after.get(4..)?.get(len..);
            }
            _ => rest = after.get(1usize << (first & 0x1f)..)?,
        }
    }
}

/// One packet at the start of `d`: tag, body, the bytes after it, and
/// whether the data ends inside it. Of a body that is written in parts, as
/// data from a pipe is, only the first part is given: it holds the headers.
fn packet(d: &[u8]) -> Option<(u8, &[u8], &[u8], bool)> {
    let (&first, rest) = d.split_first()?;
    if first & 0x80 == 0 {
        return None;
    }
    if first & 0x40 != 0 {
        // New format.
        let tag = first & 0x3f;
        let (&o1, rest) = rest.split_first()?;
        return match o1 {
            0..=191 => {
                let len = usize::from(o1);
                Some((tag, rest.get(..len)?, rest.get(len..)?, false))
            }
            192..=223 => {
                let (&o2, rest) = rest.split_first()?;
                let len = ((usize::from(o1) - 192) << 8) + usize::from(o2) + 192;
                Some((tag, rest.get(..len)?, rest.get(len..)?, false))
            }
            255 => {
                let len = usize::try_from(be_u32(rest)?).ok()?;
                let rest = rest.get(4..)?;
                Some((tag, rest.get(..len)?, rest.get(len..)?, false))
            }
            // A partial body length: the first part of streamed data.
            _ => {
                let len = 1usize << (o1 & 0x1f);
                let body = rest.get(..len.min(rest.len()))?;
                let after = rest.get(len..).and_then(after_parts);
                Some((tag, body, after.unwrap_or(&[]), after.is_none()))
            }
        };
    }
    // Old format.
    let tag = (first >> 2) & 0x0f;
    match first & 0x03 {
        0 => {
            let (&len, rest) = rest.split_first()?;
            let len = usize::from(len);
            Some((tag, rest.get(..len)?, rest.get(len..)?, false))
        }
        1 => {
            let hi = usize::from(*rest.first()?);
            let lo = usize::from(*rest.get(1)?);
            let len = (hi << 8) | lo;
            let rest = rest.get(2..)?;
            Some((tag, rest.get(..len)?, rest.get(len..)?, false))
        }
        2 => {
            let len = usize::try_from(be_u32(rest)?).ok()?;
            let rest = rest.get(4..)?;
            Some((tag, rest.get(..len)?, rest.get(len..)?, false))
        }
        // Indeterminate length: to the end of the data.
        _ => Some((tag, rest, &[][..], false)),
    }
}

/// A multiprecision integer at the start of `d`: its magnitude and the bytes
/// after it.
fn mpi(d: &[u8]) -> Option<(&[u8], &[u8])> {
    let bits = (usize::from(*d.first()?) << 8) | usize::from(*d.get(1)?);
    let len = bits.div_ceil(8);
    let rest = d.get(2..)?;
    Some((rest.get(..len)?, rest.get(len..)?))
}

/// A length-prefixed curve identifier at the start of `d`: its dotted form
/// and the bytes after it.
fn curve_oid(d: &[u8]) -> Option<(String, &[u8])> {
    let (&len, rest) = d.split_first()?;
    if len == 0 || len == 0xff {
        return None;
    }
    let len = usize::from(len);
    Some((oid_to_string(rest.get(..len)?)?, rest.get(len..)?))
}

/// The curve an OpenPGP curve identifier names.
fn named_curve(dotted: &str) -> Option<Curve> {
    match dotted {
        // Curve25519 for ECDH and Ed25519 for EdDSALegacy (RFC 9580, 9.2).
        "1.3.6.1.4.1.3029.1.5.1" | OID_X25519 => Some(Curve::Curve25519),
        "1.3.6.1.4.1.11591.15.1" | OID_ED25519 => Some(Curve::Ed25519),
        OID_X448 => Some(Curve::Curve448),
        OID_ED448 => Some(Curve::Ed448),
        other => oids::curve(other).and_then(|(curve, _)| curve),
    }
}

/// An OpenPGP symmetric cipher, with the mode it is used in.
pub(super) fn cipher(id: u8, mode: Option<Mode>) -> Option<AlgorithmSpec> {
    let spec = match id {
        1 => AlgorithmSpec::new(Family::Idea),
        2 => AlgorithmSpec::new(Family::TripleDes).bits(168),
        3 => AlgorithmSpec::new(Family::Cast5).bits(128),
        4 => AlgorithmSpec::new(Family::Blowfish).bits(128),
        7 => AlgorithmSpec::new(Family::Aes).bits(128),
        8 => AlgorithmSpec::new(Family::Aes).bits(192),
        9 => AlgorithmSpec::new(Family::Aes).bits(256),
        10 => AlgorithmSpec::new(Family::Twofish).bits(256),
        11 => AlgorithmSpec::new(Family::Camellia).bits(128),
        12 => AlgorithmSpec::new(Family::Camellia).bits(192),
        13 => AlgorithmSpec::new(Family::Camellia).bits(256),
        _ => return None,
    };
    Some(spec.maybe_mode(mode))
}

fn cipher_or_unknown(id: u8, mode: Option<Mode>) -> AlgorithmSpec {
    cipher(id, mode)
        .unwrap_or_else(|| AlgorithmSpec::unknown(format!("OpenPGP cipher {id} not recognised")))
}

/// An OpenPGP hash algorithm.
pub(super) fn hash(id: u8) -> Option<HashAlg> {
    Some(match id {
        1 => HashAlg::Md5,
        2 => HashAlg::Sha1,
        3 => HashAlg::Ripemd160,
        8 => HashAlg::Sha256,
        9 => HashAlg::Sha384,
        10 => HashAlg::Sha512,
        11 => HashAlg::Sha224,
        12 => HashAlg::Sha3_256,
        14 => HashAlg::Sha3_512,
        _ => return None,
    })
}

/// An OpenPGP AEAD mode.
fn aead(id: u8) -> Option<Mode> {
    match id {
        1 => Some(Mode::Eax),
        2 => Some(Mode::Ocb),
        3 => Some(Mode::Gcm),
        _ => None,
    }
}

fn aead_cipher(id: u8, mode: u8) -> AlgorithmSpec {
    if let Some(known) = aead(mode) {
        return cipher_or_unknown(id, Some(known));
    }
    let base = cipher_or_unknown(id, None);
    let mut spec = AlgorithmSpec::unknown(format!("OpenPGP {} AEAD mode {mode}", base.name()));
    spec.pieces = Some(Box::new(crate::model::Pieces {
        named: vec![base],
        ..Default::default()
    }));
    spec
}

fn hybrid(label: &str) -> AlgorithmSpec {
    let mut spec = AlgorithmSpec::new(Family::Hybrid);
    spec.label = Some(label.to_string());
    spec
}

/// The post-quantum algorithms of the OpenPGP registry, by their registered
/// name.
fn registered_post_quantum(id: u8) -> Option<AlgorithmSpec> {
    let name = iana::openpgp_public_key(id)?;
    if name.contains('+') && (name.starts_with("ML-KEM") || name.starts_with("ML-DSA")) {
        return Some(hybrid(name));
    }
    if name.starts_with("SLH-DSA-") {
        return Some(AlgorithmSpec::new(Family::SlhDsa).set(name));
    }
    if name.starts_with("ML-DSA-") {
        return Some(AlgorithmSpec::new(Family::MlDsa).set(name));
    }
    if name.starts_with("ML-KEM-") {
        return Some(AlgorithmSpec::new(Family::MlKem).set(name));
    }
    None
}

/// The public part of a key: what was read, and the length in bytes of the
/// algorithm-specific public fields (needed to find where a secret key's
/// protection starts).
fn public_key(algorithm: u8, fields: &[u8]) -> (KeyFacts, Option<usize>) {
    let unknown = |what: String| keys::bare_facts(AlgorithmSpec::unknown(what), Basis::Read);
    let consumed = |rest: &[u8]| Some(fields.len() - rest.len());
    match algorithm {
        1..=3 => {
            let parsed = (|| {
                let (n, rest) = mpi(fields)?;
                let (e, rest) = mpi(rest)?;
                Some((keys::rsa_from_magnitudes(n, e)?, consumed(rest)))
            })();
            match parsed {
                Some((mut facts, len)) => {
                    match algorithm {
                        2 => facts.spec.rsa_scheme = Some(RsaScheme::Pkcs1v15Encryption),
                        3 => facts.spec.rsa_scheme = Some(RsaScheme::Pkcs1v15Signature),
                        _ => {}
                    }
                    (facts, len)
                }
                None => (
                    keys::bare_facts(AlgorithmSpec::new(Family::Rsa), Basis::FamilyOnly),
                    None,
                ),
            }
        }
        16 | 20 => {
            let parsed = (|| {
                let (p, rest) = mpi(fields)?;
                let (_g, rest) = mpi(rest)?;
                let (_y, rest) = mpi(rest)?;
                Some((magnitude_bits(p)?, consumed(rest)))
            })();
            match parsed {
                Some((bits, len)) => (
                    keys::bare_facts(AlgorithmSpec::new(Family::ElGamal).bits(bits), Basis::Read),
                    len,
                ),
                None => (
                    keys::bare_facts(AlgorithmSpec::new(Family::ElGamal), Basis::FamilyOnly),
                    None,
                ),
            }
        }
        17 => {
            let parsed = (|| {
                let (p, rest) = mpi(fields)?;
                let (_q, rest) = mpi(rest)?;
                let (_g, rest) = mpi(rest)?;
                let (_y, rest) = mpi(rest)?;
                Some((magnitude_bits(p)?, consumed(rest)))
            })();
            match parsed {
                Some((bits, len)) => (
                    keys::bare_facts(AlgorithmSpec::new(Family::Dsa).bits(bits), Basis::Read),
                    len,
                ),
                None => (
                    keys::bare_facts(AlgorithmSpec::new(Family::Dsa), Basis::FamilyOnly),
                    None,
                ),
            }
        }
        18 | 19 | 22 => {
            let family = match algorithm {
                18 => Family::Ecdh,
                19 => Family::Ecdsa,
                _ => Family::EdDsa,
            };
            let parsed = (|| {
                let (dotted, rest) = curve_oid(fields)?;
                let (point, rest) = mpi(rest)?;
                // An ECDH key ends with its key-derivation parameters: a
                // length octet and that many octets.
                let rest = if algorithm == 18 {
                    let (&len, after) = rest.split_first()?;
                    after.get(usize::from(len)..)?
                } else {
                    rest
                };
                Some((dotted, point, consumed(rest)))
            })();
            match parsed {
                Some((dotted, point, len)) => match named_curve(&dotted) {
                    Some(curve @ (Curve::Curve25519 | Curve::Curve448)) if algorithm == 18 => {
                        // The point is a prefix octet 0x40 and the native key.
                        let raw = point.strip_prefix(&[0x40]).unwrap_or(point);
                        let oid = if curve == Curve::Curve448 {
                            OID_X448
                        } else {
                            OID_X25519
                        };
                        (
                            keys::raw_public_key(
                                AlgorithmSpec::new(Family::Xdh).on(curve),
                                oid,
                                raw,
                            ),
                            len,
                        )
                    }
                    Some(curve @ (Curve::Ed25519 | Curve::Ed448)) if algorithm == 22 => {
                        let raw = point.strip_prefix(&[0x40]).unwrap_or(point);
                        let oid = if curve == Curve::Ed448 {
                            OID_ED448
                        } else {
                            OID_ED25519
                        };
                        (
                            keys::raw_public_key(
                                AlgorithmSpec::new(Family::EdDsa).on(curve),
                                oid,
                                raw,
                            ),
                            len,
                        )
                    }
                    Some(curve) if algorithm != 22 => {
                        (keys::ec_from_point(family, curve, point), len)
                    }
                    Some(_) => (
                        unknown("OpenPGP EdDSA key on a curve not recognised".to_string()),
                        len,
                    ),
                    None => {
                        let name = oids::curve(&dotted)
                            .map_or_else(|| format!("curve OID {dotted}"), |(_, n)| n.to_string());
                        (
                            keys::bare_facts(AlgorithmSpec::new(family).set(name), Basis::Read),
                            len,
                        )
                    }
                },
                None => (
                    keys::bare_facts(AlgorithmSpec::new(family), Basis::FamilyOnly),
                    None,
                ),
            }
        }
        25 => fixed_key(Family::Xdh, Curve::Curve25519, OID_X25519, fields, 32),
        26 => fixed_key(Family::Xdh, Curve::Curve448, OID_X448, fields, 56),
        27 => fixed_key(Family::EdDsa, Curve::Ed25519, OID_ED25519, fields, 32),
        28 => fixed_key(Family::EdDsa, Curve::Ed448, OID_ED448, fields, 57),
        other => match registered_post_quantum(other) {
            Some(spec) => (keys::bare_facts(spec, Basis::Read), None),
            None => (
                unknown(format!(
                    "OpenPGP public-key algorithm {other} not recognised"
                )),
                None,
            ),
        },
    }
}

fn fixed_key(
    family: Family,
    curve: Curve,
    oid: &str,
    fields: &[u8],
    len: usize,
) -> (KeyFacts, Option<usize>) {
    match fields.get(..len) {
        Some(raw) => (
            keys::raw_public_key(AlgorithmSpec::new(family).on(curve), oid, raw),
            Some(len),
        ),
        None => (
            keys::bare_facts(AlgorithmSpec::new(family).on(curve), Basis::Read),
            None,
        ),
    }
}

/// The bit length of a magnitude.
fn magnitude_bits(m: &[u8]) -> Option<u32> {
    let digits: Vec<u8> = m.iter().copied().skip_while(|b| *b == 0).collect();
    let top = *digits.first()?;
    u32::try_from(digits.len() - 1)
        .ok()?
        .checked_mul(8)?
        .checked_add(8 - top.leading_zeros())
}

/// The count of an iterated and salted string-to-key specifier, from the one
/// octet that stands for it (RFC 9580, section 3.7.1.3). It is the number of
/// octets hashed, not of rounds.
pub(super) fn octets_hashed(count: u8) -> u64 {
    (16 + u64::from(count & 15)) << ((count >> 4) + 6)
}

/// A string-to-key specifier at the start of `d` (RFC 9580, section 3.7):
/// the key derivation it describes, and the bytes after it.
fn s2k(d: &[u8]) -> Option<(Encryption, &[u8])> {
    let (&kind, rest) = d.split_first()?;
    let mut enc = Encryption::default();
    let s2k_spec = |name: &str, id| match hash(id) {
        Some(digest) => AlgorithmSpec::new(Family::OpenPgpS2k)
            .set(name)
            .with_digest(digest),
        None => AlgorithmSpec::unknown(format!("OpenPGP {name} S2K hash {id}")),
    };
    match kind {
        0 => {
            let (&h, rest) = rest.split_first()?;
            enc.kdf = Some(s2k_spec("simple", h));
            enc.iterations = Some(1);
            Some((enc, rest))
        }
        1 => {
            let (&h, rest) = rest.split_first()?;
            enc.kdf = Some(s2k_spec("salted", h));
            enc.iterations = Some(1);
            Some((enc, rest.get(8..)?))
        }
        3 => {
            let (&h, rest) = rest.split_first()?;
            let rest = rest.get(8..)?;
            let (&c, rest) = rest.split_first()?;
            let count = octets_hashed(c);
            enc.kdf = Some(s2k_spec("iterated-salted", h));
            enc.notes
                .push(("kdf.s2k.octetsHashed".to_string(), count.to_string()));
            Some((enc, rest))
        }
        4 => {
            let rest = rest.get(16..)?;
            let (&t, rest) = rest.split_first()?;
            let (&p, rest) = rest.split_first()?;
            let (&m, rest) = rest.split_first()?;
            enc.kdf = Some(AlgorithmSpec::new(Family::Argon2).set("Argon2id"));
            enc.notes.push(("kdf.passes".to_string(), t.to_string()));
            enc.notes
                .push(("kdf.parallelism".to_string(), p.to_string()));
            if m < 40 {
                enc.notes
                    .push(("kdf.memoryKiB".to_string(), (1u64 << m).to_string()));
            }
            Some((enc, rest))
        }
        _ => {
            enc.kdf = Some(AlgorithmSpec::unknown(format!("OpenPGP S2K type {kind}")));
            // Only the enclosing packet tells us where the unknown specifier ends.
            Some((enc, &[]))
        }
    }
}

/// How the secret part of a key packet is protected.
#[derive(Debug)]
enum Secret {
    Clear,
    Password(Box<Encryption>),
    /// The secret is not in the file: a stub for a key kept on a smartcard,
    /// or a primary key that was taken out
    Stub(&'static str),
    NotRead,
}

/// The protection of a secret key, from the bytes after the public fields.
fn secret_protection(version: u8, d: &[u8]) -> Secret {
    let Some((&usage, rest)) = d.split_first() else {
        return Secret::NotRead;
    };
    match usage {
        0 => Secret::Clear,
        253..=255 => {
            // Versions 5 and 6 put the length of the parameters first.
            let rest = if version >= 5 {
                match rest.get(1..) {
                    Some(r) => r,
                    None => return Secret::NotRead,
                }
            } else {
                rest
            };
            let Some((&sym, rest)) = rest.split_first() else {
                return Secret::NotRead;
            };
            let (protection, rest) = if usage == 253 {
                match rest.split_first() {
                    Some((&a, r)) => (aead_cipher(sym, a), r),
                    None => return Secret::NotRead,
                }
            } else {
                (cipher_or_unknown(sym, Some(Mode::Cfb)), rest)
            };
            // Version 6 puts the length of the specifier before it.
            let rest = if version >= 6 {
                rest.get(1..).unwrap_or(rest)
            } else {
                rest
            };
            // GnuPG's extension: specifier type 101, "GNU", then a mode.
            if rest.first() == Some(&101) {
                return match rest.get(2..6) {
                    Some([b'G', b'N', b'U', 1]) => {
                        Secret::Stub("secret key not present (GnuPG stub)")
                    }
                    Some([b'G', b'N', b'U', 2]) => Secret::Stub("secret key on a smartcard"),
                    _ => Secret::NotRead,
                };
            }
            match s2k(rest) {
                Some((mut enc, _)) => {
                    enc.cipher = Some(protection);
                    if usage == 255 {
                        enc.notes
                            .push(("integrity".to_string(), "16-bit checksum only".to_string()));
                    }
                    Secret::Password(Box::new(enc))
                }
                None => Secret::NotRead,
            }
        }
        // Any other value is a cipher identifier: the key is encrypted under
        // a key that is the MD5 hash of the passphrase.
        sym => {
            let mut enc = Encryption {
                cipher: Some(cipher_or_unknown(sym, Some(Mode::Cfb))),
                kdf: Some(
                    AlgorithmSpec::new(Family::OpenPgpS2k)
                        .set("simple")
                        .with_digest(HashAlg::Md5),
                ),
                iterations: Some(1),
                ..Encryption::default()
            };
            enc.notes
                .push(("integrity".to_string(), "16-bit checksum only".to_string()));
            Secret::Password(Box::new(enc))
        }
    }
}

/// The protection of a secret key in words, as the agent of GnuPG keeps it
/// for a key that it took over unchanged (GnuPG, `agent/keyformat.txt`,
/// "OpenPGP Private Key Transfer Format"): the check against changes, the
/// cipher, and the mode, the hash and the count of the string-to-key
/// specifier. The packet of a key says the same in numbers. `None` where a
/// word is not known.
pub(super) fn protection_in_words(words: [&str; 5]) -> Option<Encryption> {
    let [check, cipher, mode, hash, count] = words;
    let usage = match check {
        "sha1" => 254,
        "sum" => 255,
        _ => return None,
    };
    // The names that GnuPG gives them (`openpgp_cipher_algo_name` and
    // `openpgp_md_algo_name` in `g10/misc.c`).
    let cipher = match cipher {
        "idea" => 1,
        "3des" => 2,
        "cast5" => 3,
        "blowfish" => 4,
        "aes" => 7,
        "aes192" => 8,
        "aes256" => 9,
        "twofish" => 10,
        "camellia128" => 11,
        "camellia192" => 12,
        "camellia256" => 13,
        _ => return None,
    };
    let hash = match hash {
        "md5" => 1,
        "sha1" => 2,
        "ripemd160" => 3,
        "sha256" => 8,
        "sha384" => 9,
        "sha512" => 10,
        "sha224" => 11,
        _ => return None,
    };
    let mode: u8 = mode.parse().ok()?;
    let mut packet = vec![usage, cipher, mode, hash];
    if matches!(mode, 1 | 3) {
        // The place of the salt, which says nothing of the protection.
        packet.extend([0; 8]);
    }
    if mode == 3 {
        packet.push(count.parse().ok()?);
    }
    match secret_protection(4, &packet) {
        Secret::Password(encryption) => Some(*encryption),
        _ => None,
    }
}

/// What a signature that a key made about itself states: over the key, over
/// one of its user IDs, or over the binding of a subkey.
#[derive(Debug, Default, Clone, Copy)]
struct Statement {
    made: u32,
    /// Whether it takes back what an earlier one stated
    taken_back: bool,
    flags: Option<u16>,
    expires_after: Option<u32>,
    hash: Option<HashAlg>,
}

impl Statement {
    /// Take a signature over the thing that `held` speaks of. "An
    /// implementation that encounters multiple self-signatures on the same
    /// object MUST select the most recent valid self-signature and ignore all
    /// other self-signatures" (RFC 9580, section 5.2.3.10).
    fn take(held: &mut Option<Self>, sig: &SignatureInfo) {
        let made = sig.made.unwrap_or(0);
        if held.is_some_and(|held| held.made > made) {
            return;
        }
        *held = Some(Self {
            made,
            taken_back: sig.kind == 0x30,
            flags: sig.key_flags,
            expires_after: sig.key_expires_after.filter(|after| *after > 0),
            hash: hash(sig.hash_algorithm),
        });
    }
}

/// One key or subkey packet, and what the signatures behind it state.
#[derive(Debug)]
struct KeyEntry {
    facts: KeyFacts,
    version: u8,
    created: u32,
    /// For how many days a key of version 2 or 3 holds, which its own packet
    /// states
    holds_for_days: Option<u16>,
    secret: Option<Secret>,
    subkey: bool,
    fingerprint: Option<String>,
    key_id: Option<KeyId>,
    /// What is stated over the key itself, or over the binding of a subkey
    own: Option<Statement>,
    /// What is stated over each user ID
    user_ids: Vec<Option<Statement>>,
    /// The code of the reason of each revocation, and the key that made it
    /// where that is another one
    revocations: Vec<(u8, Option<KeyId>)>,
    /// The keys that may revoke this one too
    revokers: HashSet<KeyId>,
}

/// What the signatures behind a key come to, taken together.
#[derive(Debug, Clone, Copy)]
struct Settled {
    stated: Option<Statement>,
    /// The code of the reason for a revocation
    revoked: Option<u8>,
    /// When its time is over, and whether it is
    ends: Option<i64>,
    over: bool,
}

impl KeyEntry {
    /// `revokers` are those of the key itself, or those of its primary key.
    fn settle(&self, revokers: &HashSet<KeyId>, now: i64) -> Settled {
        let stated = self.statement();
        let after = stated.and_then(|stated| stated.expires_after);
        // The time that a key of version 2 or 3 states itself is the longest
        // that it holds (`max_expiredate` in `g10/getkey.c` of GnuPG).
        let days = self.holds_for_days.map(|days| i64::from(days) * 86_400);
        let after = after.map(i64::from).into_iter().chain(days).min();
        let ends = after.map(|after| i64::from(self.created) + after);
        Settled {
            stated,
            revoked: self.revoked(revokers),
            ends,
            over: ends.is_some_and(|end| end <= now),
        }
    }

    /// What the key states of itself: over the key first, and what that
    /// leaves open by the latest signature over a user ID that states it
    /// (`merge_selfsigs_main` in `g10/getkey.c` of GnuPG).
    fn statement(&self) -> Option<Statement> {
        let mut over_user_ids: Vec<Statement> = self.user_ids.iter().flatten().copied().collect();
        over_user_ids.sort_by_key(|stated| std::cmp::Reverse(stated.made));
        let mut all = self.own.into_iter().chain(over_user_ids);
        let mut stated = all.by_ref().find(|stated| !stated.taken_back)?;
        for other in all.filter(|other| !other.taken_back) {
            stated.made = stated.made.max(other.made);
            stated.flags = stated.flags.or(other.flags);
            stated.expires_after = stated.expires_after.or(other.expires_after);
        }
        Some(stated)
    }

    /// The code of the reason for which the key is revoked. "Only Revocation
    /// Signatures by the key being revoked, or by a (deprecated) Revocation
    /// Key, should be considered valid" (RFC 9580, section 5.2.1.11). Their
    /// dates do not count: a key that is revoked stays so.
    fn revoked(&self, revokers: &HashSet<KeyId>) -> Option<u8> {
        let mut codes = self
            .revocations
            .iter()
            .filter(|(_, by)| by.as_ref().is_none_or(|by| revokers.contains(by)))
            .map(|(code, _)| *code);
        let first = codes.next()?;
        Some(codes.find(|code| *code == COMPROMISED).unwrap_or(first))
    }
}

/// The code of a revocation because the secret part of the key is known to
/// others (RFC 9580, section 5.2.3.31).
const COMPROMISED: u8 = 2;

impl Settled {
    /// The state of a key that is out of use, and why. A subkey falls with
    /// the primary key `above` it, as `merge_selfsigs` in `g10/getkey.c` of
    /// GnuPG has it.
    fn state(self, above: Option<Self>) -> Option<(KeyState, &'static str)> {
        let why = match self.revoked {
            Some(COMPROMISED) => return Some((KeyState::Compromised, "revoked as compromised")),
            Some(1) => "revoked as superseded",
            Some(3) => "revoked as retired",
            Some(_) => "revoked",
            None if above.is_some_and(|above| above.revoked.is_some()) => {
                "its primary key is revoked"
            }
            None if self.over => "expired at the time of the scan",
            None if above.is_some_and(|above| above.over) => {
                "its primary key expired before the scan"
            }
            None => return None,
        };
        Some((KeyState::Deactivated, why))
    }
}

/// The identifier by which one key names another.
type KeyId = [u8; 8];

/// The key ID that belongs to a fingerprint: its last 8 octets for version 4,
/// its first 8 for a later one (RFC 9580, section 5.5.4).
fn key_id_of(fingerprint: &[u8]) -> Option<KeyId> {
    if fingerprint.len() == 20 {
        fingerprint.last_chunk().copied()
    } else {
        fingerprint.first_chunk().copied()
    }
}

fn id_text(id: KeyId) -> String {
    hex(&id).to_uppercase()
}

/// A public or secret key or subkey packet.
fn key_packet(tag: u8, body: &[u8]) -> Option<KeyEntry> {
    let (&version, rest) = body.split_first()?;
    let created = be_u32(rest)?;
    let rest = rest.get(4..)?;
    // "The time in days that this key is valid. If this number is zero, then
    // it does not expire" (RFC 4880, section 5.5.2).
    let mut holds_for_days = None;
    let rest = match version {
        2 | 3 => {
            let days = rest.first_chunk().copied().map(u16::from_be_bytes)?;
            holds_for_days = Some(days).filter(|days| *days > 0);
            rest.get(2..)?
        }
        4..=6 => rest,
        _ => {
            return Some(KeyEntry {
                facts: keys::bare_facts(
                    AlgorithmSpec::unknown("OpenPGP key version not recognised"),
                    Basis::Assumed,
                ),
                version,
                created,
                holds_for_days,
                secret: matches!(tag, 5 | 7).then_some(Secret::NotRead),
                subkey: matches!(tag, 7 | 14),
                fingerprint: None,
                key_id: None,
                own: None,
                user_ids: Vec::new(),
                revocations: Vec::new(),
                revokers: HashSet::new(),
            })
        }
    };
    let (&algorithm, after_algorithm) = rest.split_first()?;
    // Versions 5 and 6 state the length of the public key material.
    let (fields, stated_len) = if version >= 5 {
        let len = usize::try_from(be_u32(after_algorithm)?).ok()?;
        (after_algorithm.get(4..)?, Some(len))
    } else {
        (after_algorithm, None)
    };
    let (mut facts, parsed_len) = public_key(algorithm, fields);
    let public_len = stated_len.or(parsed_len);
    let secret_packet = matches!(tag, 5 | 7);
    // The public part of the packet: what a fingerprint is computed over.
    let header_len = body.len() - fields.len();
    let public_part = public_len.and_then(|len| body.get(..header_len.checked_add(len)?));
    let fingerprint: Option<Vec<u8>> = public_part.and_then(|public| match version {
        4 => {
            let mut hasher = Sha1::new();
            hasher.update([0x99]);
            hasher.update(u16::try_from(public.len()).ok()?.to_be_bytes());
            hasher.update(public);
            Some(hasher.finalize().to_vec())
        }
        // Version 5 is that of GnuPG (draft-koch-librepgp, "Key IDs and
        // Fingerprints"), version 6 that of RFC 9580, section 5.5.4.3.
        5 | 6 => {
            let mut hasher = Sha256::new();
            hasher.update([if version == 5 { 0x9a } else { 0x9b }]);
            hasher.update(u32::try_from(public.len()).ok()?.to_be_bytes());
            hasher.update(public);
            Some(hasher.finalize().to_vec())
        }
        _ => None,
    });
    let key_id = match (&fingerprint, version) {
        (Some(fingerprint), _) => key_id_of(fingerprint),
        // "For a version 3 key, the 8-octet Key ID consists of the low 64
        // bits of the public modulus of the RSA key" (RFC 9580, 5.5.4.1).
        (None, 2 | 3) if matches!(algorithm, 1..=3) => {
            mpi(fields).and_then(|(n, _)| n.last_chunk().copied())
        }
        _ => None,
    };
    if facts.identity().is_none() {
        // No SubjectPublicKeyInfo could be built: the public part of the
        // packet identifies the key.
        facts.public_bytes = public_part.map(<[u8]>::to_vec);
    }
    let secret = if secret_packet {
        Some(match public_len.and_then(|len| fields.get(len..)) {
            Some(after_public) => secret_protection(version, after_public),
            None => Secret::NotRead,
        })
    } else {
        None
    };
    Some(KeyEntry {
        facts,
        version,
        created,
        holds_for_days,
        secret,
        subkey: matches!(tag, 7 | 14),
        fingerprint: fingerprint.map(|fingerprint| hex(&fingerprint).to_uppercase()),
        key_id,
        own: None,
        user_ids: Vec::new(),
        revocations: Vec::new(),
        revokers: HashSet::new(),
    })
}

/// What a signature packet states.
#[derive(Debug, Default)]
struct SignatureInfo {
    kind: u8,
    public_key_algorithm: u8,
    hash_algorithm: u8,
    issuer: Option<KeyId>,
    /// When it was made, and for how many seconds it holds
    made: Option<u32>,
    holds_for: Option<u32>,
    /// The first octet of the flags of a key, and the second one above it
    key_flags: Option<u16>,
    key_expires_after: Option<u32>,
    /// The code of the reason for a revocation
    revocation_code: u8,
    /// The keys that may revoke this one
    revokers: Vec<KeyId>,
}

/// The subpackets of a signature's subpacket area.
fn subpackets(mut area: &[u8], info: &mut SignatureInfo) {
    let mut guard = 0;
    while !area.is_empty() && guard < 256 {
        guard += 1;
        let Some((&o1, rest)) = area.split_first() else {
            return;
        };
        let (len, rest) = match o1 {
            0..=191 => (usize::from(o1), rest),
            192..=254 => match rest.split_first() {
                Some((&o2, r)) => (((usize::from(o1) - 192) << 8) + usize::from(o2) + 192, r),
                None => return,
            },
            255 => match (be_u32(rest), rest.get(4..)) {
                (Some(l), Some(r)) => (usize::try_from(l).unwrap_or(usize::MAX), r),
                _ => return,
            },
        };
        let Some(body) = rest.get(..len) else {
            return;
        };
        area = rest.get(len..).unwrap_or(&[]);
        let Some((&kind, data)) = body.split_first() else {
            continue;
        };
        match kind & 0x7f {
            2 => info.made = be_u32(data),
            3 => info.holds_for = be_u32(data),
            9 => info.key_expires_after = be_u32(data),
            // A key that may revoke this one: class, algorithm, fingerprint.
            // "Class octet must have bit 0x80 set" (section 5.2.3.23), and
            // the fingerprint has 20 or 32 octets (`parse_revkeys` in
            // `g10/parse-packet.c` of GnuPG).
            12 => {
                if let Some((&[class, _], fingerprint)) = data.split_first_chunk::<2>() {
                    if class & 0x80 != 0 && matches!(fingerprint.len(), 20 | 32) {
                        info.revokers.extend(key_id_of(fingerprint));
                    }
                }
            }
            16 if data.len() == 8 => info.issuer = data.first_chunk().copied(),
            // "If a list is shorter than an implementation expects, the
            // unstated flags are considered to be zero" (section 5.2.3.29).
            27 => {
                let octet = |at: usize| data.get(at).copied().map_or(0, u16::from);
                info.key_flags = Some(octet(0) | (octet(1) << 8));
            }
            29 => info.revocation_code = data.first().copied().unwrap_or(0),
            // Issuer fingerprint: a version octet, then the fingerprint.
            33 => info.issuer = data.get(1..).and_then(key_id_of),
            _ => {}
        }
    }
}

/// A signature packet. Version 2 is written like version 3, and version 5,
/// that of GnuPG, like version 4 (`parse_signature` in `g10/parse-packet.c`
/// of GnuPG; draft-koch-librepgp, section 5.2.3).
fn signature_packet(body: &[u8]) -> Option<SignatureInfo> {
    let (&version, rest) = body.split_first()?;
    let mut info = SignatureInfo::default();
    match version {
        2 | 3 => {
            // length of hashed material (5), type, creation time, key ID,
            // public-key algorithm, hash algorithm
            let rest = rest.get(1..)?;
            info.kind = *rest.first()?;
            info.made = rest.get(1..).and_then(be_u32);
            info.issuer = rest.get(5..).and_then(|id| id.first_chunk().copied());
            info.public_key_algorithm = *rest.get(13)?;
            info.hash_algorithm = *rest.get(14)?;
        }
        4..=6 => {
            info.kind = *rest.first()?;
            info.public_key_algorithm = *rest.get(1)?;
            info.hash_algorithm = *rest.get(2)?;
            let rest = rest.get(3..)?;
            let wide = version == 6;
            let read_len = |d: &[u8]| -> Option<(usize, usize)> {
                if wide {
                    Some((usize::try_from(be_u32(d)?).ok()?, 4))
                } else {
                    Some(((usize::from(*d.first()?) << 8) | usize::from(*d.get(1)?), 2))
                }
            };
            let (hashed_len, skip) = read_len(rest)?;
            let rest = rest.get(skip..)?;
            subpackets(rest.get(..hashed_len)?, &mut info);
            let rest = rest.get(hashed_len..)?;
            if let Some((unhashed_len, skip)) = read_len(rest) {
                if let Some(area) = rest.get(skip..).and_then(|r| r.get(..unhashed_len)) {
                    // The unhashed area is not covered by the signature:
                    // only the issuer is taken from it.
                    let mut loose = SignatureInfo::default();
                    subpackets(area, &mut loose);
                    if info.issuer.is_none() {
                        info.issuer = loose.issuer;
                    }
                }
            }
        }
        _ => return None,
    }
    Some(info)
}

/// The signature algorithm of a public-key algorithm and a hash.
fn signature_spec(public_key_algorithm: u8, hash_algorithm: u8) -> AlgorithmSpec {
    let digest = hash(hash_algorithm);
    let mut spec = match public_key_algorithm {
        1 | 3 => AlgorithmSpec::new(Family::Rsa)
            .scheme(RsaScheme::Pkcs1v15Signature)
            .maybe_digest(digest),
        17 => AlgorithmSpec::new(Family::Dsa).maybe_digest(digest),
        19 => AlgorithmSpec::new(Family::Ecdsa).maybe_digest(digest),
        22 => AlgorithmSpec::new(Family::EdDsa),
        27 => AlgorithmSpec::new(Family::EdDsa).on(Curve::Ed25519),
        28 => AlgorithmSpec::new(Family::EdDsa).on(Curve::Ed448),
        other => registered_post_quantum(other).unwrap_or_else(|| {
            AlgorithmSpec::unknown(format!(
                "OpenPGP public-key algorithm {other} not recognised"
            ))
        }),
    };
    if let Some(hash) = digest {
        spec.digest = Some(hash);
        spec
    } else {
        let mut unknown = AlgorithmSpec::unknown(format!(
            "OpenPGP {} signature with unknown hash {hash_algorithm}",
            spec.name()
        ));
        unknown.pieces = Some(Box::new(crate::model::Pieces {
            named: vec![spec],
            ..Default::default()
        }));
        unknown
    }
}

/// The property that holds the hash an OpenPGP signature is made over. Every
/// signature names one in its own packet (RFC 9580, section 5.2.4), also
/// where its algorithm has no hash in its name.
pub const SIGNATURE_HASH: &str = "openpgp.hash";

/// The entry of a signature's algorithm. One entry stands for every key and
/// every signature of an algorithm, so it holds only what its name says: the
/// hash of a signature by Ed25519, which the name does not carry, is kept
/// with the signature ([`SIGNATURE_HASH`]) and never on the entry, where it
/// would be lost, or would be held against a key that has nothing to do with
/// it.
fn entry_of(signed: &AlgorithmSpec) -> AlgorithmSpec {
    let mut entry = signed.clone();
    entry.digest = None;
    if entry.name() == signed.name() {
        entry
    } else {
        signed.clone()
    }
}

/// How a session key is wrapped for one recipient.
#[derive(Debug)]
struct Recipient {
    spec: AlgorithmSpec,
    basis: Basis,
    key_id: Option<KeyId>,
}

/// A public-key encrypted session key packet.
fn pkesk(body: &[u8]) -> Option<Recipient> {
    let (&version, rest) = body.split_first()?;
    let (key_id, algorithm) = match version {
        3 => {
            // All zeros means the recipient is hidden.
            let id = Some(*rest.first_chunk()?).filter(|id| *id != KeyId::default());
            (id, *rest.get(8)?)
        }
        6 => {
            // How long it is, the version of the key, its fingerprint.
            let (&n, rest) = rest.split_first()?;
            let n = usize::from(n);
            let id = if n > 1 {
                key_id_of(rest.get(1..n)?)
            } else {
                None
            };
            (id, *rest.get(n)?)
        }
        _ => {
            return Some(Recipient {
                spec: AlgorithmSpec::unknown("OpenPGP session key version not recognised"),
                basis: Basis::Assumed,
                key_id: None,
            })
        }
    };
    // The recipient key's size and curve are in the key, not in this packet.
    let (spec, basis) = match algorithm {
        1 | 2 => (
            AlgorithmSpec::new(Family::Rsa).scheme(RsaScheme::Pkcs1v15Encryption),
            Basis::FamilyOnly,
        ),
        16 | 20 => (AlgorithmSpec::new(Family::ElGamal), Basis::FamilyOnly),
        18 => (AlgorithmSpec::new(Family::Ecdh), Basis::FamilyOnly),
        25 => (
            AlgorithmSpec::new(Family::Xdh).on(Curve::Curve25519),
            Basis::Read,
        ),
        26 => (
            AlgorithmSpec::new(Family::Xdh).on(Curve::Curve448),
            Basis::Read,
        ),
        other => match registered_post_quantum(other) {
            Some(spec) => (spec, Basis::Read),
            None => (
                AlgorithmSpec::unknown(format!(
                    "OpenPGP public-key algorithm {other} not recognised"
                )),
                Basis::Read,
            ),
        },
    };
    Some(Recipient {
        spec,
        basis,
        key_id,
    })
}

/// A symmetric-key encrypted session key packet: the cipher and the key
/// derivation from the password.
fn skesk(body: &[u8]) -> Option<Encryption> {
    let (&version, rest) = body.split_first()?;
    match version {
        4 => {
            let (&sym, rest) = rest.split_first()?;
            let (mut enc, _) = s2k(rest)?;
            enc.cipher = Some(cipher_or_unknown(sym, Some(Mode::Cfb)));
            Some(enc)
        }
        5 | 6 => {
            // Version 6: a count, the cipher, the AEAD mode, the length of
            // the specifier, the specifier. Version 5 has no counts.
            let rest = if version == 6 { rest.get(1..)? } else { rest };
            let (&sym, rest) = rest.split_first()?;
            let (&mode, rest) = rest.split_first()?;
            let rest = if version == 6 { rest.get(1..)? } else { rest };
            let (mut enc, _) = s2k(rest)?;
            enc.cipher = Some(aead_cipher(sym, mode));
            Some(enc)
        }
        _ => Some(Encryption {
            kdf: Some(AlgorithmSpec::unknown(format!(
                "OpenPGP SKESK version {version}"
            ))),
            ..Encryption::default()
        }),
    }
}

/// What kind of encrypted data packet ends the readable part of a message.
#[derive(Debug, Clone, PartialEq, Eq)]
enum DataPacket {
    /// Tag 9: encrypted without integrity protection
    NoIntegrity,
    /// Tag 18 version 1: CFB with a modification detection code (SHA-1)
    Mdc,
    /// Tag 18 version 2 or tag 20: authenticated encryption
    Aead(AlgorithmSpec),
    /// Tag 18 of a version this tool does not know
    Other,
}

fn data_packet(tag: u8, body: &[u8]) -> DataPacket {
    match (tag, body.first()) {
        (9, _) => DataPacket::NoIntegrity,
        (18, Some(1)) => DataPacket::Mdc,
        (18, Some(2)) => match (body.get(1), body.get(2)) {
            (Some(&sym), Some(&mode)) => DataPacket::Aead(aead_cipher(sym, mode)),
            _ => DataPacket::Other,
        },
        (20, Some(1)) => match (body.get(1), body.get(2)) {
            (Some(&sym), Some(&mode)) => DataPacket::Aead(aead_cipher(sym, mode)),
            _ => DataPacket::Other,
        },
        _ => DataPacket::Other,
    }
}

/// Everything the packets of one OpenPGP object state.
#[derive(Debug, Default)]
struct Walk {
    keys: Vec<KeyEntry>,
    /// Which of them is the last primary key
    primary: Option<usize>,
    recipients: Vec<Recipient>,
    passwords: Vec<Encryption>,
    data: Option<DataPacket>,
    signatures: Vec<SignatureInfo>,
    one_pass: Vec<SignatureInfo>,
    packets: usize,
    partly_read: bool,
}

/// Whether a first packet with this tag and body can start an OpenPGP
/// object. The version octet of each packet type is checked, so that a file
/// of another kind whose first byte looks like a packet tag is turned away.
fn plausible_first(tag: u8, body: &[u8]) -> bool {
    let version = body.first().copied();
    match tag {
        1 => matches!(version, Some(3 | 6)),
        2 => matches!(version, Some(2..=6)),
        3 => matches!(version, Some(4..=6)),
        4 => matches!(version, Some(3 | 6)),
        5 | 6 => matches!(version, Some(2..=6)),
        // Compressed data: the first octet is the compression algorithm.
        8 => matches!(version, Some(0..=3)),
        10 => body == b"PGP",
        _ => false,
    }
}

fn walk(data: &[u8], now: i64) -> Option<Walk> {
    walk_packets(data, now, false)
}

/// How much of a compressed packet is unpacked.
const UNPACKED_START: usize = 64 * 1024;

/// How many blocks of compressed data are read for that. A program needs a few,
/// but a block may hold nothing.
const MAX_BLOCKS: u64 = 20_000;

/// The first bytes of what a compressed data packet holds (RFC 9580, section
/// 5.6: raw DEFLATE, or ZLIB). The packets of a signed message start with one
/// that names its algorithms, so the message itself is not unpacked. `None`
/// for a packet that cannot be unpacked. With them comes what stands behind the
/// end of the stream: a packet without a length of its own goes on to the end
/// of the file, and a second message there is taken for a part of it.
fn unpacked_start<'a>(
    body: &'a [u8],
    blocks: &BlockCount,
) -> Option<(zeroize::Zeroizing<Vec<u8>>, &'a [u8])> {
    let (&algorithm, data) = body.split_first()?;
    let (start, end) = match algorithm {
        0 => {
            let start = data.get(..data.len().min(UNPACKED_START));
            let start = start.unwrap_or_default().to_vec();
            (zeroize::Zeroizing::new(start), None)
        }
        1 | 2 => deflate_start(data, algorithm == 2, UNPACKED_START, blocks),
        _ => return None,
    };
    let behind = end.and_then(|end| data.get(end..)).unwrap_or_default();
    (!start.is_empty()).then_some((start, behind))
}

/// The packets of a file, or (`inside`) of a compressed packet in it.
fn walk_packets(data: &[u8], now: i64, inside: bool) -> Option<Walk> {
    let mut out = Walk::default();
    let mut not_unpacked = false;
    let mut rest = data;
    // Trailing zero bytes are padding; anything else is a packet that was cut
    // short, or is not a packet.
    let is_more = |rest: &[u8]| rest.iter().any(|b| *b != 0);
    while !rest.is_empty() {
        if out.packets >= MAX_PACKETS {
            out.partly_read = true;
            break;
        }
        let Some((tag, body, after, cut)) = packet(rest) else {
            out.partly_read |= out.packets > 0 && is_more(rest);
            break;
        };
        if out.packets == 0 && !plausible_first(tag, body) {
            // Avoid recognizing arbitrary binary data as a future SKESK.
            // Require an encrypted packet after that recipient.
            if tag != 3 || !matches!(packet(after), Some((9 | 18 | 20, _, _, _))) {
                return None;
            }
        }
        out.partly_read |= cut;
        out.packets += 1;
        rest = after;
        match tag {
            1 => match pkesk(body) {
                Some(r) => out.recipients.push(r),
                None => out.partly_read = true,
            },
            3 => match skesk(body) {
                Some(enc) => out.passwords.push(enc),
                None => out.partly_read = true,
            },
            5 | 6 | 7 | 14 => match key_packet(tag, body) {
                Some(key) => {
                    if !key.subkey {
                        out.primary = Some(out.keys.len());
                    }
                    out.keys.push(key);
                }
                None => out.partly_read = true,
            },
            // A user ID, or a picture: the signatures that follow are over it.
            13 | 17 => {
                if let Some(key) = out.keys.last_mut() {
                    key.user_ids.push(None);
                }
            }
            2 => match signature_packet(body) {
                Some(sig) if out.keys.is_empty() => out.signatures.push(sig),
                Some(sig) => apply_signature(&mut out, sig, now),
                None => out.partly_read = true,
            },
            4 => match one_pass_signature(body) {
                Some(sig) => out.one_pass.push(sig),
                None => out.partly_read = true,
            },
            9 | 18 | 20 => {
                out.data = Some(data_packet(tag, body));
                // Another message behind this one is not read.
                out.partly_read |= is_more(rest);
                break;
            }
            // A compressed message: the packets it starts with.
            8 if !inside => {
                let blocks = BlockCount::new(MAX_BLOCKS);
                // Another message behind this one is not read.
                out.partly_read |= is_more(rest);
                if let Some((inner, behind)) = unpacked_start(body, &blocks) {
                    out.partly_read |= is_more(behind);
                    if let Some(inner) = walk_packets(&inner, now, true) {
                        out.recipients.extend(inner.recipients);
                        out.passwords.extend(inner.passwords);
                        out.data = inner.data;
                        out.signatures.extend(inner.signatures);
                        out.one_pass.extend(inner.one_pass);
                    }
                } else {
                    // BZip2 is not unpacked.
                    not_unpacked = body.get(1..4) == Some(b"BZh");
                }
                not_unpacked |= blocks.is_over();
                out.partly_read |= not_unpacked;
                break;
            }
            // Literal data. The signatures over it follow, and what they say
            // stands in the one-pass signatures in front of it.
            8 | 11 => {
                out.partly_read |= !only_signatures(rest, out.one_pass.len());
                break;
            }
            _ => {}
        }
        if cut {
            break;
        }
    }
    if out.keys.is_empty()
        && out.recipients.is_empty()
        && out.passwords.is_empty()
        && out.data.is_none()
        && out.signatures.is_empty()
        && out.one_pass.is_empty()
        && !not_unpacked
    {
        return None;
    }
    Some(out)
}

/// Whether nothing stands behind the text of a message but its signatures, of
/// which there are at most so many, and padding.
fn only_signatures(mut rest: &[u8], mut signatures: usize) -> bool {
    while rest.iter().any(|b| *b != 0) {
        match packet(rest) {
            Some((2, _, after, false)) if signatures > 0 => {
                signatures -= 1;
                rest = after;
            }
            // A marker, or a packet of padding (RFC 9580, 5.8 and 5.14).
            Some((10 | 21, _, after, false)) => rest = after,
            _ => return false,
        }
    }
    true
}

/// A one-pass signature: version, type, hash and public-key algorithm, then
/// the signer. Version 6 has a salt before it (RFC 9580, section 5.4).
fn one_pass_signature(body: &[u8]) -> Option<SignatureInfo> {
    let (&[version, kind, hash_algorithm, public_key_algorithm], rest) =
        body.split_first_chunk::<4>()?;
    let issuer = match version {
        3 => rest.first_chunk().copied(),
        6 => {
            let (&salt, rest) = rest.split_first()?;
            let rest = rest.get(usize::from(salt)..)?;
            rest.get(..32).and_then(key_id_of)
        }
        _ => return None,
    };
    Some(SignatureInfo {
        kind,
        public_key_algorithm,
        hash_algorithm,
        issuer,
        ..SignatureInfo::default()
    })
}

/// Take what a signature behind a key states: what the key is for, how long
/// it holds, that it is revoked, and who else may revoke it. Behind a subkey
/// too it is the primary key that signs.
fn apply_signature(walk: &mut Walk, sig: SignatureInfo, now: i64) {
    let signer = walk.primary.and_then(|at| walk.keys.get(at)?.key_id);
    // A signature by another key carries that key's view, not the owner's.
    let by_another = sig
        .issuer
        .filter(|issuer| signer.is_some_and(|signer| signer != *issuer));
    // A revocation is made over the key itself, wherever it stands.
    if sig.kind == 0x20 {
        if let Some(key) = walk.primary.and_then(|at| walk.keys.get_mut(at)) {
            key.revocations.push((sig.revocation_code, by_another));
        }
        return;
    }
    let Some(key) = walk.keys.last_mut() else {
        return;
    };
    if sig.kind == 0x28 && key.subkey {
        key.revocations.push((sig.revocation_code, by_another));
        return;
    }
    let over = sig
        .holds_for
        .filter(|seconds| *seconds > 0)
        .is_some_and(|seconds| i64::from(sig.made.unwrap_or(0)) + i64::from(seconds) <= now);
    if by_another.is_some() || over {
        return;
    }
    match (sig.kind, key.subkey) {
        (0x18, true) => Statement::take(&mut key.own, &sig),
        (0x1f, false) => {
            Statement::take(&mut key.own, &sig);
            key.revokers.extend(sig.revokers);
        }
        // Over a user ID, or taken back there (0x30).
        (0x10..=0x13 | 0x30, false) => {
            if key.user_ids.is_empty() {
                key.user_ids.push(None);
            }
            if let Some(held) = key.user_ids.last_mut() {
                Statement::take(held, &sig);
            }
        }
        _ => {}
    }
}

/// The flags by which a key encrypts. The one in the second octet marks a key
/// that a message is encrypted for in addition (draft-koch-librepgp, "Key
/// Flags": "This key may be used to encrypt communications or storage").
const ENCRYPTS: u16 = 0x040c;
/// The flags by which it signs: certify, sign, authenticate, and for times.
const SIGNS: u16 = 0x0823;

fn flags_text(flags: u16) -> String {
    let mut parts = Vec::new();
    for (bit, name) in [
        (0x01, "certify"),
        (0x02, "sign"),
        (0x04, "encrypt-communications"),
        (0x08, "encrypt-storage"),
        (0x20, "authenticate"),
        (0x0400, "encrypt-additionally"),
        (0x0800, "timestamp"),
        (0x10, "split"),
        (0x80, "shared"),
    ] {
        if flags & bit != 0 {
            parts.push(name);
        }
    }
    if parts.is_empty() {
        parts.push("none");
    }
    parts.join(", ")
}

/// Write what was read of a key to the entry that was `added` for it.
fn annotate(
    added: &mut [Asset],
    bom_ref: &str,
    notes: &[(String, String)],
    created: Option<&str>,
    expires: Option<&str>,
    state: Option<(KeyState, &str)>,
) {
    for asset in added.iter_mut().filter(|a| a.bom_ref == bom_ref) {
        for (name, value) in notes {
            asset.properties.insert(name.clone(), value.clone());
        }
        if let AssetKind::Material(m) = &mut asset.kind {
            if m.created.is_none() {
                m.created = created.map(str::to_string);
            }
            if m.expires.is_none() {
                m.expires = expires.map(str::to_string);
            }
        }
        if let Some((state, why)) = state {
            times::withdraw(asset, state, &format!("{why}{IN_OPENPGP}"));
        }
    }
}

fn emit_keys(walk: &Walk, format: &str, occurrence: &Occurrence, now: i64, out: &mut Found) {
    let mut primary: Option<(&KeyEntry, Settled)> = None;
    for (index, key) in walk.keys.iter().enumerate() {
        let above = primary.filter(|_| key.subkey);
        let revokers = above.map_or(&key.revokers, |(primary, _)| &primary.revokers);
        let settled = key.settle(revokers, now);
        if !key.subkey {
            primary = Some((key, settled));
        }
        let role = if key.subkey { "subkey" } else { "primary key" };
        let state = settled.state(above.map(|(_, settled)| settled));
        let occ = Occurrence {
            context: Some(format!(
                "{} (OpenPGP {role} {}{}{})",
                occurrence.context.clone().unwrap_or_default(),
                index + 1,
                if state.is_some() { ", " } else { "" },
                state.map_or("", |(_, why)| why),
            )),
            ..occurrence.clone()
        };
        let flags = settled.stated.and_then(|stated| stated.flags);
        let mut facts = key.facts.clone();
        // The flags say what the key is for; an RSA key marked for
        // encryption only is an encryption key.
        if facts.spec.family == Family::Rsa && facts.spec.rsa_scheme.is_none() {
            if let Some(flags) = flags {
                let encrypts = flags & ENCRYPTS != 0;
                let signs = flags & SIGNS != 0;
                if encrypts && !signs {
                    facts.spec.rsa_scheme = Some(RsaScheme::Pkcs1v15Encryption);
                } else if signs && !encrypts {
                    facts.spec.rsa_scheme = Some(RsaScheme::Pkcs1v15Signature);
                }
            }
        }
        let mut notes: Vec<(String, String)> = vec![
            ("openpgp.keyVersion".to_string(), key.version.to_string()),
            ("openpgp.role".to_string(), role.to_string()),
        ];
        if let Some(fp) = &key.fingerprint {
            notes.push(("openpgp.fingerprint".to_string(), fp.clone()));
        }
        if let Some(id) = key.key_id {
            notes.push(("openpgp.keyId".to_string(), id_text(id)));
        }
        if let Some(fp) = above.and_then(|(primary, _)| primary.fingerprint.clone()) {
            notes.push((OF_PRIMARY_KEY.to_string(), fp));
        }
        if let Some(flags) = flags {
            notes.push(("openpgp.keyFlags".to_string(), flags_text(flags)));
            notes.push((
                "key.usedForConfidentiality".to_string(),
                (flags & ENCRYPTS != 0).to_string(),
            ));
        }
        let created = rfc3339(i64::from(key.created));
        let expires = settled.ends.and_then(rfc3339);
        if let Some(stated) = settled.stated {
            if let Some(h) = stated.hash {
                notes.push((
                    "openpgp.selfSignatureHash".to_string(),
                    h.name().to_string(),
                ));
            }
            // How long a subkey holds rests on the primary key too.
            let made = above
                .and_then(|(_, above)| above.stated)
                .map_or(stated.made, |above| above.made.max(stated.made));
            if let Some(made) = rfc3339(i64::from(made)).filter(|_| made > 0) {
                notes.push((SELF_SIGNED.to_string(), made));
            }
        }
        if settled.stated.is_some() || expires.is_some() {
            notes.push((
                "openpgp.expires".to_string(),
                expires.clone().unwrap_or_else(|| "never".to_string()),
            ));
        } else if let Some(expires) = &expires {
            notes.push(("openpgp.expires".to_string(), expires.clone()));
        }
        // Another copy of the key in this file keeps what is stated there.
        let before = out.assets.len();
        let bom_ref = match &key.secret {
            None => keys::emit_public_key(out, &facts, format, &occ),
            Some(secret) => {
                // Without a public identity the packet's place stands in, and
                // two keys of which nothing was read are two.
                let place = format!("openpgp secret key at {}", occ.location);
                let stand_in = format!(
                    "{place} {} {}",
                    out.count_before(&place),
                    key.fingerprint.clone().unwrap_or_default(),
                );
                let (how, stub) = match secret {
                    Secret::Clear => (KeyProtection::Clear, None),
                    Secret::Password(enc) => (KeyProtection::Password(enc), None),
                    Secret::Stub(why) => (KeyProtection::NotRead, Some(*why)),
                    Secret::NotRead => (KeyProtection::NotRead, None),
                };
                if let Some(why) = stub {
                    notes.push(("openpgp.secretKey".to_string(), why.to_string()));
                }
                keys::emit_private_key(out, &facts, format, how, stand_in.as_bytes(), &occ)
            }
        };
        let added = out.assets.get_mut(before..).unwrap_or_default();
        annotate(
            added,
            &bom_ref,
            &notes,
            created.as_deref(),
            expires.as_deref(),
            state,
        );
        if key.secret.is_some() {
            // The public half was added beside the private key.
            let public_ref = bom_ref.replacen("private-key", "public-key", 1);
            annotate(
                added,
                &public_ref,
                &notes,
                created.as_deref(),
                expires.as_deref(),
                state,
            );
        }
    }
}

fn emit_message(
    walk: &Walk,
    format: &str,
    size_bytes: u64,
    occurrence: &Occurrence,
    out: &mut Found,
) {
    let mut material = MaterialAsset::new(MaterialType::Ciphertext);
    material.format = Some(format.to_string());
    material.size_bits = size_bytes.checked_mul(8);
    let mut notes: Vec<(String, String)> = Vec::new();
    let mut references: Vec<String> = Vec::new();
    for (index, recipient) in walk.recipients.iter().enumerate() {
        let reference = keys::emit_algorithm(
            out,
            &recipient.spec,
            recipient.basis,
            occurrence,
            &[Function::Encrypt],
            None,
        );
        material
            .related
            .push(Related::new("keyEncryptionAlgorithm", &reference));
        references.push(reference);
        notes.push((
            format!("openpgp.recipient.{}.keyId", index + 1),
            recipient
                .key_id
                .map_or_else(|| "hidden".to_string(), id_text),
        ));
    }
    for (index, enc) in walk.passwords.iter().enumerate() {
        // What one password costs to try. With several, each has its own.
        let rounds = enc.iterations.iter();
        let costs = rounds
            .map(|rounds| ("kdf.iterations", rounds.to_string()))
            .chain(enc.notes.iter().map(|(n, v)| (n.as_str(), v.clone())));
        for (name, value) in costs {
            let name = if walk.passwords.len() == 1 {
                format!("protection.{name}")
            } else {
                format!("openpgp.password.{}.{name}", index + 1)
            };
            notes.push((name, value));
        }
        for spec in enc.kdf.iter() {
            let reference = keys::emit_algorithm(
                out,
                spec,
                Basis::Read,
                occurrence,
                &[Function::Keyderive],
                None,
            );
            material
                .related
                .push(Related::new("keyDerivation", &reference));
            references.push(reference);
        }
        for spec in enc.cipher.iter() {
            let reference = keys::emit_algorithm(
                out,
                spec,
                Basis::Read,
                occurrence,
                &[Function::Encrypt],
                None,
            );
            material
                .related
                .push(Related::new("contentEncryptionAlgorithm", &reference));
            references.push(reference);
        }
    }
    notes.push((
        "openpgp.publicKeyRecipients".to_string(),
        walk.recipients.len().to_string(),
    ));
    notes.push((
        "openpgp.passwordRecipients".to_string(),
        walk.passwords.len().to_string(),
    ));
    match &walk.data {
        Some(DataPacket::NoIntegrity) => {
            notes.push(("integrity".to_string(), "none".to_string()));
        }
        Some(DataPacket::Mdc) => {
            notes.push((
                "integrity".to_string(),
                "modification detection code (SHA-1)".to_string(),
            ));
        }
        Some(DataPacket::Aead(spec)) => {
            let reference = keys::emit_algorithm(
                out,
                spec,
                Basis::Read,
                occurrence,
                &[Function::Encrypt],
                None,
            );
            material.algorithm = Some(reference.clone());
            material
                .related
                .push(Related::new("contentEncryptionAlgorithm", &reference));
            references.push(reference);
            notes.push((
                "integrity".to_string(),
                "authenticated encryption".to_string(),
            ));
        }
        Some(DataPacket::Other) | None => {}
    }
    material.related.sort();
    material.related.dedup();
    let id = keys::id_by_place(out, &format!("openpgp message at {}", occurrence.location));
    let bom_ref = format!("crypto/ciphertext/{id}");
    let name = occurrence
        .location
        .rsplit('/')
        .next()
        .unwrap_or(&occurrence.location);
    let basis = walk
        .recipients
        .iter()
        .map(|r| r.basis)
        .min()
        .unwrap_or(Basis::Read);
    let mut asset = Asset::new(
        bom_ref.clone(),
        format!("OpenPGP encrypted data: {name}"),
        AssetKind::Material(Box::new(material)),
        basis,
        occurrence.clone(),
    )
    .with("kind", "encrypted-data")
    .described(
        "Data encrypted with OpenPGP. The session key is wrapped for each recipient; the wrapping \
         algorithm decides whether a copy made today can be decrypted later.",
    );
    for (n, v) in notes {
        asset.properties.insert(n, v);
    }
    out.add(asset);
    references.sort();
    references.dedup();
    for reference in references {
        out.uses(&bom_ref, &reference);
    }
}

fn emit_signatures(walk: &Walk, format: &str, occurrence: &Occurrence, out: &mut Found) {
    let all = walk.signatures.iter().chain(walk.one_pass.iter());
    for (index, sig) in all.enumerate() {
        if index >= MAX_SIGNATURES {
            out.partly_read = true;
            break;
        }
        let signed = signature_spec(sig.public_key_algorithm, sig.hash_algorithm);
        let spec = entry_of(&signed);
        let reference =
            keys::emit_algorithm(out, &spec, Basis::Read, occurrence, &[Function::Sign], None);
        let mut material = MaterialAsset::new(MaterialType::Signature);
        material.format = Some(format.to_string());
        material.algorithm = Some(reference.clone());
        material.related.push(Related::new("algorithm", &reference));
        let id = keys::id_by_place(
            out,
            &format!("openpgp signature {} at {}", index + 1, occurrence.location),
        );
        let bom_ref = format!("crypto/signature/{id}");
        let mut asset = Asset::new(
            bom_ref.clone(),
            format!("OpenPGP signature ({})", spec.name()),
            AssetKind::Material(Box::new(material)),
            Basis::Read,
            occurrence.clone(),
        )
        .with("kind", "signature")
        .with("openpgp.signatureType", format!("0x{:02x}", sig.kind));
        if let Some(digest) = signed.digest {
            asset = asset.with(SIGNATURE_HASH, digest.name());
        }
        if let Some(issuer) = sig.issuer {
            asset = asset.with("openpgp.issuerKeyId", id_text(issuer));
        }
        out.add(asset);
        out.uses(&bom_ref, &reference);
    }
}

/// Read binary OpenPGP packets, at the time `now` in seconds since 1970.
/// Returns whether the data was OpenPGP.
pub fn packets(
    data: &[u8],
    format: &str,
    size_bytes: u64,
    now: i64,
    occurrence: &Occurrence,
    out: &mut Found,
) -> bool {
    let Some(walk) = walk(data, now) else {
        return false;
    };
    out.partly_read |= walk.partly_read;
    if !walk.keys.is_empty() {
        emit_keys(&walk, format, occurrence, now, out);
    }
    if !walk.recipients.is_empty() || !walk.passwords.is_empty() || walk.data.is_some() {
        emit_message(&walk, format, size_bytes, occurrence, out);
    }
    if walk.keys.is_empty() {
        emit_signatures(&walk, format, occurrence, out);
    }
    true
}

/// An armored OpenPGP block found by the PEM reader.
pub fn armored_block(block: &PemBlock, occurrence: &Occurrence, cx: &Ctx<'_>, out: &mut Found) {
    let format = match block.label.as_str() {
        "PGP PUBLIC KEY BLOCK" => "OpenPGP public keys (armored)",
        "PGP PRIVATE KEY BLOCK" => "OpenPGP secret keys (armored)",
        "PGP SIGNATURE" => "OpenPGP signature (armored)",
        "PGP MESSAGE" => "OpenPGP message (armored)",
        _ => "OpenPGP (armored)",
    };
    let size = u64::try_from(block.data.len()).unwrap_or(u64::MAX);
    let now = cx.now_unix;
    if !block.decoded || !packets(&block.data, format, size, now, occurrence, out) {
        // Armor that could not be read: recorded, not guessed.
        let spec = AlgorithmSpec::unknown(format!("{} not read", withheld::label(&block.label)));
        let asset = Asset::algorithm(spec, Basis::Assumed, occurrence.clone())
            .with("read", "false")
            .with("read.reason", "the OpenPGP armor could not be decoded");
        out.add(asset);
    }
}

/// Read a binary OpenPGP file.
///
/// # Errors
///
/// When the file cannot be read.
pub fn read(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    let head = view.head();
    // Every OpenPGP packet starts with a byte whose top bit is set.
    if head.first().is_none_or(|b| b & 0x80 == 0) {
        return Ok(());
    }
    let rel = view.rel().to_string();
    let size = view.size();
    let occurrence = Occurrence::at(&rel).context("OpenPGP data".to_string());
    // A key ring may have more packets beyond the file limit.
    let whole = view.full(cx.limits.max_file_bytes)?;
    let (data, cut): (Vec<u8>, bool) = match whole {
        Some(bytes) => (bytes.to_vec(), false),
        None => (view.head().to_vec(), true),
    };
    let data = zeroize::Zeroizing::new(data);
    let (format, now) = ("OpenPGP (binary)", cx.now_unix);
    let mut found = Found::new();
    if packets(&data, format, size, now, &occurrence, &mut found) {
        found.partly_read |= cut;
        out.absorb(found);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Inventory, MaterialType};

    /// The time of the scan: 2024-03-09T16:00:00Z. The keys below were made
    /// on 2023-11-14, 116 days earlier.
    const NOW: i64 = 1_710_000_000;

    fn packets(data: &[u8], format: &str, size: u64, at: &Occurrence, out: &mut Found) -> bool {
        super::packets(data, format, size, NOW, at, out)
    }

    fn walk(data: &[u8]) -> Option<Walk> {
        super::walk(data, NOW)
    }

    fn new_packet(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![0xc0 | tag];
        if body.len() < 192 {
            out.push(u8::try_from(body.len()).unwrap());
        } else {
            out.push(255);
            out.extend(u32::try_from(body.len()).unwrap().to_be_bytes());
        }
        out.extend_from_slice(body);
        out
    }

    fn mpi_of(bytes: &[u8]) -> Vec<u8> {
        let bits = u16::try_from(bytes.len() * 8).unwrap()
            - u16::try_from(bytes.first().unwrap().leading_zeros()).unwrap();
        let mut out = bits.to_be_bytes().to_vec();
        out.extend_from_slice(bytes);
        out
    }

    fn rsa_public_fields(bytes: usize) -> Vec<u8> {
        let mut n = vec![0xc5];
        n.extend(std::iter::repeat_n(0x5a, bytes - 1));
        [mpi_of(&n), mpi_of(&[0x01, 0x00, 0x01])].concat()
    }

    fn v4_key_body(algorithm: u8, fields: &[u8]) -> Vec<u8> {
        let mut body = vec![4];
        body.extend(1_700_000_000u32.to_be_bytes());
        body.push(algorithm);
        body.extend_from_slice(fields);
        body
    }

    fn self_signature(kind: u8, flags: u8, expires: u32, hash_id: u8) -> Vec<u8> {
        let mut hashed = Vec::new();
        hashed.extend([2, 27, flags]);
        hashed.extend([5, 9]);
        hashed.extend(expires.to_be_bytes());
        let mut body = vec![4, kind, 1, hash_id];
        body.extend(u16::try_from(hashed.len()).unwrap().to_be_bytes());
        body.extend(hashed);
        body.extend([0, 0]);
        body.extend([0xaa, 0xbb]);
        body
    }

    fn material(found: &Found, kind: MaterialType) -> Vec<&Asset> {
        found
            .assets
            .iter()
            .filter(|a| matches!(&a.kind, AssetKind::Material(m) if m.kind == kind))
            .collect()
    }

    #[test]
    fn a_public_keyring_gives_keys_flags_expiry_and_fingerprint() {
        let primary = new_packet(6, &v4_key_body(1, &rsa_public_fields(512)));
        let sig = new_packet(2, &self_signature(0x13, 0x03, 86_400 * 365, 8));
        let mut curve_fields = vec![8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
        let point = crate::parse::ecpoint::sample::point(crate::model::Curve::P256, 0x11);
        curve_fields.extend(mpi_of(&point));
        curve_fields.extend([3, 1, 8, 7]);
        let subkey = new_packet(14, &v4_key_body(18, &curve_fields));
        let binding = new_packet(2, &self_signature(0x18, 0x0c, 0, 8));
        let data = [primary, sig, subkey, binding].concat();
        let mut found = Found::new();
        assert!(packets(
            &data,
            "OpenPGP",
            0,
            &Occurrence::at("pub.gpg"),
            &mut found
        ));
        let keys = material(&found, MaterialType::PublicKey);
        assert_eq!(keys.len(), 2);
        let primary = keys.iter().find(|k| k.name.starts_with("RSA")).unwrap();
        assert_eq!(primary.name, "RSA-PKCS1-1.5-4096 public key");
        assert_eq!(
            primary.properties.get("openpgp.keyFlags").unwrap(),
            "certify, sign"
        );
        assert_eq!(
            primary.properties.get("openpgp.fingerprint").unwrap().len(),
            40
        );
        assert_eq!(primary.properties.get("openpgp.keyId").unwrap().len(), 16);
        let AssetKind::Material(m) = &primary.kind else {
            panic!()
        };
        assert_eq!(m.created.as_deref(), Some("2023-11-14T22:13:20Z"));
        assert!(m.expires.is_some());
        let sub = keys.iter().find(|k| k.name.starts_with("ECDH")).unwrap();
        assert_eq!(sub.name, "ECDH-P-256 public key");
        assert_eq!(
            sub.properties.get("openpgp.keyFlags").unwrap(),
            "encrypt-communications, encrypt-storage"
        );
        assert_eq!(
            sub.properties.get("key.usedForConfidentiality").unwrap(),
            "true"
        );
        assert_eq!(sub.properties.get("openpgp.expires").unwrap(), "never");
        assert!(sub.properties.contains_key("openpgp.primaryFingerprint"));
    }

    #[test]
    fn a_message_says_what_its_passwords_cost() {
        // Specifiers of the types 1, 3 (coded count 0) and 4, in version 4.
        let salted: Vec<u8> = [&[4, 9, 1, 8][..], &[7; 8]].concat();
        let iterated: Vec<u8> = [&[4, 9, 3, 8][..], &[7; 8], &[0]].concat();
        let argon2: Vec<u8> = [&[4, 9, 4][..], &[7; 16], &[1, 4, 21]].concat();
        let costs = |passwords: &[&Vec<u8>]| {
            let mut data: Vec<u8> = passwords.iter().flat_map(|p| new_packet(3, p)).collect();
            data.extend(new_packet(18, &[1, 2, 3]));
            let mut found = Found::new();
            let place = Occurrence::at("m.gpg");
            assert!(packets(&data, "OpenPGP", 0, &place, &mut found));
            let message = material(&found, MaterialType::Ciphertext);
            assert_eq!(message.len(), 1);
            let of_a_password = |name: &str| name.contains(".kdf.");
            message[0]
                .properties
                .iter()
                .filter(|(name, _)| of_a_password(name))
                .map(|(name, value)| format!("{name}={value}"))
                .collect::<Vec<String>>()
        };
        assert_eq!(costs(&[&salted]), ["protection.kdf.iterations=1"]);
        assert_eq!(
            costs(&[&iterated]),
            ["protection.kdf.s2k.octetsHashed=1024"]
        );
        assert_eq!(
            costs(&[&argon2]),
            [
                "protection.kdf.memoryKiB=2097152",
                "protection.kdf.parallelism=4",
                "protection.kdf.passes=1",
            ]
        );
        // Two passwords: each says its own cost.
        assert_eq!(
            costs(&[&iterated, &argon2]),
            [
                "openpgp.password.1.kdf.s2k.octetsHashed=1024",
                "openpgp.password.2.kdf.memoryKiB=2097152",
                "openpgp.password.2.kdf.parallelism=4",
                "openpgp.password.2.kdf.passes=1",
            ]
        );
        // Cut off within the salt: nothing is said of a cost, and the file
        // counts as read in part.
        let cut = new_packet(3, &iterated[..9]);
        let walk = walk(&[cut, new_packet(18, &[1, 2, 3])].concat()).unwrap();
        assert!(walk.passwords.is_empty() && walk.partly_read);
    }

    #[test]
    fn a_secret_key_states_its_protection() {
        // Iterated and salted S2K, SHA-256, AES-256, usage 254.
        let mut body = v4_key_body(1, &rsa_public_fields(256));
        body.extend([254, 9, 3, 8]);
        body.extend([7u8; 8]);
        body.push(0xff);
        body.extend([0u8; 16]);
        body.extend([0x42u8; 32]);
        let data = new_packet(5, &body);
        let mut found = Found::new();
        assert!(packets(
            &data,
            "OpenPGP",
            0,
            &Occurrence::at("sec.gpg"),
            &mut found
        ));
        let private = material(&found, MaterialType::PrivateKey);
        assert_eq!(private.len(), 1);
        assert_eq!(private[0].properties.get("protection").unwrap(), "password");
        assert_eq!(
            private[0]
                .properties
                .get("protection.kdf.s2k.octetsHashed")
                .unwrap(),
            "65011712"
        );
        // Octets are no rounds.
        assert!(!private[0]
            .properties
            .contains_key("protection.kdf.iterations"));
        let names: Vec<&str> = found.assets.iter().map(|a| a.name.as_str()).collect();
        assert!(names.contains(&"AES-256-CFB"));
        assert!(names.contains(&"OpenPGP-S2K-iterated-salted-SHA-256"));

        // The same key stored in the clear.
        let mut clear = v4_key_body(1, &rsa_public_fields(256));
        clear.push(0);
        clear.extend([0x42u8; 32]);
        let mut found = Found::new();
        assert!(packets(
            &new_packet(5, &clear),
            "OpenPGP",
            0,
            &Occurrence::at("s"),
            &mut found
        ));
        let private = material(&found, MaterialType::PrivateKey);
        assert_eq!(private[0].properties.get("protection").unwrap(), "none");
        assert!(!format!("{found:?}").contains("66, 66, 66, 66"));
    }

    #[test]
    fn a_gnupg_stub_is_not_reported_as_a_stored_secret() {
        let mut body = v4_key_body(1, &rsa_public_fields(256));
        body.extend([254, 9, 101, 2, b'G', b'N', b'U', 2]);
        let mut found = Found::new();
        assert!(packets(
            &new_packet(5, &body),
            "OpenPGP",
            0,
            &Occurrence::at("s"),
            &mut found
        ));
        let private = material(&found, MaterialType::PrivateKey);
        assert_eq!(private[0].properties.get("protection").unwrap(), "not read");
        assert_eq!(
            private[0].properties.get("openpgp.secretKey").unwrap(),
            "secret key on a smartcard"
        );
    }

    #[test]
    fn an_encrypted_message_lists_its_recipients_and_integrity() {
        let mut pk = vec![3];
        pk.extend([0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
        pk.push(1);
        pk.extend([0u8; 10]);
        let mut hidden = vec![3];
        hidden.extend([0u8; 8]);
        hidden.push(18);
        hidden.extend([0u8; 10]);
        let data = [
            new_packet(1, &pk),
            new_packet(1, &hidden),
            new_packet(18, &[1, 0xde, 0xad, 0xbe, 0xef]),
        ]
        .concat();
        let mut found = Found::new();
        assert!(packets(
            &data,
            "OpenPGP",
            4096,
            &Occurrence::at("a/b/secret.gpg"),
            &mut found
        ));
        let ct = material(&found, MaterialType::Ciphertext);
        assert_eq!(ct.len(), 1);
        assert_eq!(ct[0].name, "OpenPGP encrypted data: secret.gpg");
        assert_eq!(
            ct[0].properties.get("openpgp.recipient.1.keyId").unwrap(),
            "1122334455667788"
        );
        assert_eq!(
            ct[0].properties.get("openpgp.recipient.2.keyId").unwrap(),
            "hidden"
        );
        assert!(ct[0].properties.get("integrity").unwrap().contains("SHA-1"));
        assert_eq!(ct[0].basis, Basis::FamilyOnly);
        let names: Vec<&str> = found.assets.iter().map(|a| a.name.as_str()).collect();
        assert!(names.contains(&"RSA-PKCS1-1.5"));
        assert!(names.contains(&"ECDH"));
        let AssetKind::Material(m) = &ct[0].kind else {
            panic!()
        };
        assert_eq!(m.size_bits, Some(32768));
        // The padding has a finding, once and at the message.
        let mut inv = crate::model::Inventory::new(100);
        inv.absorb(found);
        inv.finish();
        crate::assess::assess(&mut inv);
        let said: Vec<&str> = inv
            .findings
            .iter()
            .filter(|f| f.rule == "weak/rsa-encryption-padding")
            .map(|f| f.asset_name.as_str())
            .collect();
        assert_eq!(said, ["OpenPGP encrypted data: secret.gpg"]);
    }

    #[test]
    fn a_password_encrypted_message_states_cipher_and_derivation() {
        let mut sk = vec![4, 9, 3, 2];
        sk.extend([1u8; 8]);
        sk.push(96);
        let data = [new_packet(3, &sk), new_packet(9, &[0xaa; 20])].concat();
        let mut found = Found::new();
        assert!(packets(
            &data,
            "OpenPGP",
            100,
            &Occurrence::at("x.gpg"),
            &mut found
        ));
        let ct = material(&found, MaterialType::Ciphertext);
        assert_eq!(ct[0].properties.get("integrity").unwrap(), "none");
        assert_eq!(
            ct[0].properties.get("openpgp.passwordRecipients").unwrap(),
            "1"
        );
        let names: Vec<&str> = found.assets.iter().map(|a| a.name.as_str()).collect();
        assert!(names.contains(&"AES-256-CFB"));
        assert!(names.contains(&"OpenPGP-S2K-iterated-salted-SHA-1"));
    }

    #[test]
    fn edwards_signatures_keep_the_packet_hash_and_flag_unknown_hashes() {
        for alg in [22, 27, 28] {
            assert_eq!(signature_spec(alg, 2).digest, Some(HashAlg::Sha1));
            assert_eq!(signature_spec(alg, 255).family, Family::Unknown);
        }
    }

    #[test]
    fn a_detached_signature_gives_its_algorithm() {
        let sig = self_signature(0x00, 0, 0, 10);
        let mut found = Found::new();
        assert!(packets(
            &new_packet(2, &sig),
            "OpenPGP",
            0,
            &Occurrence::at("f.sig"),
            &mut found
        ));
        let sigs = material(&found, MaterialType::Signature);
        assert_eq!(sigs.len(), 1);
        assert_eq!(sigs[0].name, "OpenPGP signature (RSA-PKCS1-1.5-SHA-512)");
    }

    #[test]
    fn registered_post_quantum_algorithms_are_named_from_the_registry() {
        let mut pk = vec![3];
        pk.extend([1u8; 8]);
        pk.push(35);
        let data = [new_packet(1, &pk), new_packet(18, &[2, 9, 3, 6])].concat();
        let mut found = Found::new();
        assert!(packets(
            &data,
            "OpenPGP",
            10,
            &Occurrence::at("pq.gpg"),
            &mut found
        ));
        let names: Vec<&str> = found.assets.iter().map(|a| a.name.as_str()).collect();
        assert!(names.contains(&"ML-KEM-768+X25519"));
        assert!(names.contains(&"AES-256-GCM"));
    }

    #[test]
    fn files_of_other_kinds_are_turned_away() {
        let mut found = Found::new();
        // PNG: first byte 0x89 looks like an old-format signature packet.
        let png = [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 13];
        assert!(!packets(
            &png,
            "OpenPGP",
            0,
            &Occurrence::at("a.png"),
            &mut found
        ));
        assert!(!packets(
            &[0xff, 0xd8, 0xff, 0xe0],
            "OpenPGP",
            0,
            &Occurrence::at("a.jpg"),
            &mut found
        ));
        assert!(!packets(
            b"plain text",
            "OpenPGP",
            0,
            &Occurrence::at("a.txt"),
            &mut found
        ));
        assert!(!packets(
            &[],
            "OpenPGP",
            0,
            &Occurrence::at("empty"),
            &mut found
        ));
        assert!(found.assets.is_empty());
    }

    #[test]
    fn a_key_with_an_unknown_algorithm_is_reported_as_unknown() {
        let data = new_packet(6, &v4_key_body(99, &[1, 2, 3]));
        let mut found = Found::new();
        assert!(packets(
            &data,
            "OpenPGP",
            0,
            &Occurrence::at("k"),
            &mut found
        ));
        assert!(found
            .assets
            .iter()
            .any(|a| a.name.contains("99 not recognised")));
    }

    #[test]
    fn a_new_primary_owns_the_subkeys_that_follow_it() {
        let data = [
            new_packet(6, &v4_key_body(1, &rsa_public_fields(128))),
            new_packet(6, &v4_key_body(1, &rsa_public_fields(256))),
            new_packet(14, &v4_key_body(1, &rsa_public_fields(384))),
        ]
        .concat();
        let mut found = Found::new();
        assert!(packets(
            &data,
            "OpenPGP",
            0,
            &Occurrence::at("ring.gpg"),
            &mut found
        ));
        let keys = material(&found, MaterialType::PublicKey);
        assert_eq!(
            keys[2].properties["openpgp.primaryFingerprint"],
            keys[1].properties["openpgp.fingerprint"]
        );
        let mut cut = data;
        cut.extend([0xce, 0xe9, 4]);
        assert!(walk(&cut).unwrap().partly_read);
    }

    #[test]
    fn unknown_password_parameters_and_modes_remain_visible() {
        for (body, label) in [
            (vec![4, 9, 0, 99], "hash 99"),
            (vec![5, 9, 90, 0, 8], "mode 90"),
            (vec![4, 9, 123], "type 123"),
            (vec![17, 9, 0, 8], "version 17"),
        ] {
            let data = [new_packet(3, &body), new_packet(18, &[1, 2, 3])].concat();
            let mut found = Found::new();
            assert!(packets(
                &data,
                "OpenPGP",
                0,
                &Occurrence::at("m.gpg"),
                &mut found
            ));
            assert!(
                found.assets.iter().any(|a| a.name.contains(label)),
                "{label}"
            );
        }
    }

    #[test]
    fn a_cleartext_message_has_only_one_armored_signature() {
        use base64::Engine;
        let encoded = base64::engine::general_purpose::STANDARD
            .encode(new_packet(2, &self_signature(1, 0, 0, 8)));
        let text = format!("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\ntext\n-----BEGIN PGP SIGNATURE-----\n\n{encoded}\n-----END PGP SIGNATURE-----\n");
        let limits = crate::limits::Limits::default();
        let cx = Ctx {
            limits: &limits,
            now_unix: 1_800_000_000,
        };
        let mut view = FileView::from_bytes("clear.asc", text.into_bytes(), &limits);
        let mut found = Found::new();
        crate::readers::pemfile::read(&mut view, &cx, &mut found).unwrap();
        assert_eq!(material(&found, MaterialType::Signature).len(), 1);
        assert!(!found
            .assets
            .iter()
            .any(|a| a.properties.contains_key("read.reason")));
    }

    /// `data` between the markers of an armored block.
    fn armored(label: &str, data: &[u8]) -> String {
        use base64::Engine;
        let encoded = base64::engine::general_purpose::STANDARD.encode(data);
        format!("-----BEGIN {label}-----\n\n{encoded}\n-----END {label}-----\n")
    }

    /// The entries of one kind that a text gives, as a scan joins them: the
    /// name, the line and the identifier of each, in the order of the lines.
    fn in_a_text(text: &str, kind: MaterialType) -> Vec<(String, Vec<Option<u32>>, String)> {
        let limits = crate::limits::Limits::default();
        let cx = Ctx {
            limits: &limits,
            now_unix: 1_800_000_000,
        };
        let mut view = FileView::from_bytes("notes.txt", text.as_bytes().to_vec(), &limits);
        let mut found = Found::new();
        crate::readers::pemfile::read(&mut view, &cx, &mut found).unwrap();
        let mut inventory = crate::model::Inventory::new(100);
        inventory.absorb(found);
        inventory.finish();
        let mut entries: Vec<(String, Vec<Option<u32>>, String)> = inventory
            .assets()
            .filter(|a| matches!(&a.kind, AssetKind::Material(m) if m.kind == kind))
            .map(|a| {
                let lines = a.occurrences.iter().map(|o| o.line).collect();
                (a.name.clone(), lines, a.bom_ref.clone())
            })
            .collect();
        entries.sort_by(|a, b| a.1.cmp(&b.1));
        entries
    }

    #[test]
    fn two_armored_blocks_in_one_text_are_two_entries() {
        let mut by_dsa = self_signature(0x00, 0, 0, 8);
        by_dsa[2] = 17;
        let first = armored(
            "PGP SIGNATURE",
            &new_packet(2, &self_signature(0x00, 0, 0, 2)),
        );
        let second = armored("PGP SIGNATURE", &new_packet(2, &by_dsa));
        let two = in_a_text(&format!("{first}{second}"), MaterialType::Signature);
        let said: Vec<_> = two.iter().map(|e| (e.0.as_str(), e.1.clone())).collect();
        assert_eq!(
            said,
            [
                ("OpenPGP signature (RSA-PKCS1-1.5-SHA-1)", vec![Some(1)]),
                ("OpenPGP signature (DSA-SHA-256)", vec![Some(5)])
            ]
        );
        // The first has the identifier that it has alone.
        assert_eq!(in_a_text(&first, MaterialType::Signature), two[..1]);
        // Two messages: one for the key of a person, one for a password.
        let mut to_a_key = vec![3u8];
        to_a_key.extend([0x11; 8]);
        to_a_key.push(1);
        to_a_key.extend([0u8; 10]);
        let mut to_a_password = vec![4u8, 2, 3, 2];
        to_a_password.extend([1u8; 8]);
        to_a_password.push(96);
        let data = new_packet(18, &[1, 0xde, 0xad]);
        let message = |body: &[u8], tag: u8| {
            armored(
                "PGP MESSAGE",
                &[new_packet(tag, body), data.clone()].concat(),
            )
        };
        let (first, second) = (message(&to_a_key, 1), message(&to_a_password, 3));
        let two = in_a_text(&format!("{first}{second}"), MaterialType::Ciphertext);
        let lines: Vec<_> = two.iter().map(|e| e.1.clone()).collect();
        assert_eq!(lines, [vec![Some(1)], vec![Some(5)]]);
        assert_eq!(in_a_text(&first, MaterialType::Ciphertext), two[..1]);
    }

    #[test]
    fn two_keys_of_which_nothing_is_read_are_two_entries() {
        // Keys of a version that nobody knows, behind one that is read.
        let known = new_packet(6, &v4_key_body(1, &rsa_public_fields(256)));
        for (tag, kind, other, name) in [
            (
                6,
                MaterialType::PublicKey,
                MaterialType::PrivateKey,
                "public key (OpenPGP key version not recognised)",
            ),
            (
                5,
                MaterialType::PrivateKey,
                MaterialType::PublicKey,
                "private key (OpenPGP key version not recognised)",
            ),
        ] {
            let key = |filler: u8| new_packet(tag, &[9, 1, 2, 3, 4, filler, filler]);
            let data = [known.clone(), key(1), key(2)].concat();
            let text = armored("PGP PUBLIC KEY BLOCK", &data);
            let named = |kind| {
                let mut names: Vec<String> =
                    in_a_text(&text, kind).into_iter().map(|e| e.0).collect();
                names.retain(|n| n.contains("not recognised"));
                names
            };
            assert_eq!(named(kind), [name, name]);
            assert!(named(other).is_empty());
        }
    }

    #[test]
    fn a_message_from_a_pipe_is_read_whole() {
        // A session key packet, then the data in parts of 512 bytes, the
        // last with a length of the usual kind.
        let recipient = new_packet(
            1,
            &[&[3u8][..], &[7; 8], &[1], &mpi_of(&[0xC5; 256])].concat(),
        );
        let mut data = recipient.clone();
        data.push(0xC0 | 18);
        for part in 0..3u8 {
            data.push(224 + 9);
            data.extend([if part == 0 { 1 } else { 9 }; 1]);
            data.extend([9u8; 511]);
        }
        data.push(5);
        data.extend([9u8; 5]);
        let walked = walk(&data).unwrap();
        assert!(!walked.partly_read);
        assert_eq!(walked.recipients.len(), 1);
        assert!(walked.data.is_some());
        // What follows the last part is a packet again.
        let mut signed = vec![0xC0 | 11, 224 + 9];
        signed.extend([b'x'; 512]);
        signed.push(0);
        assert_eq!(packet(&signed).unwrap().2.len(), 0);
        assert!(!packet(&signed).unwrap().3);
        // Cut inside a part: said.
        assert!(walk(&data[..data.len() - 300]).unwrap().partly_read);
        assert!(walk(&data[..data.len() - 1]).unwrap().partly_read);
    }

    #[test]
    fn a_packet_cut_short_marks_the_file_partly_read() {
        let mut data = new_packet(6, &v4_key_body(1, &rsa_public_fields(256)));
        data.extend([0xc6, 200, 4, 0, 0]);
        let mut found = Found::new();
        assert!(packets(
            &data,
            "OpenPGP",
            0,
            &Occurrence::at("k"),
            &mut found
        ));
        assert!(found.partly_read);
    }

    #[test]
    fn a_weak_hash_stays_with_its_signature_and_never_reaches_a_key() {
        use crate::assess::assess;
        use crate::model::Inventory;
        // A detached signature: its algorithm and its hash.
        let signature = |algorithm: u8, hash: u8| {
            let mut found = Found::new();
            let body = [4, 0, algorithm, hash, 0, 0, 0, 0, 0xaa, 0xbb];
            assert!(packets(
                &new_packet(2, &body),
                "OpenPGP",
                0,
                &Occurrence::at("m.sig"),
                &mut found
            ));
            found
        };
        // An ordinary key of the same algorithm, from another file.
        let key = |spec: AlgorithmSpec| {
            let mut found = Found::new();
            let facts = keys::raw_public_key(spec, "1.3.101.112", &[0x33; 32]);
            keys::emit_public_key(&mut found, &facts, "test", &Occurrence::at("k.pub"));
            found
        };
        let ed25519 = || AlgorithmSpec::new(Family::EdDsa).on(Curve::Ed25519);
        for (hash, rule) in [
            (1, Some("weak/broken-hash")),
            (2, Some("weak/sha1-signature")),
            (8, None),
        ] {
            for key_first in [true, false] {
                let mut parts = [signature(27, hash), key(ed25519())];
                if key_first {
                    parts.reverse();
                }
                let mut inventory = Inventory::new(10);
                for part in parts {
                    inventory.absorb(part);
                }
                inventory.finish();
                assess(&mut inventory);
                let weak = |kind: &str| -> Vec<&str> {
                    inventory
                        .findings
                        .iter()
                        .filter(|f| f.asset.contains(kind) && f.rule.starts_with("weak/"))
                        .map(|f| f.rule)
                        .collect()
                };
                assert_eq!(
                    weak("signature"),
                    rule.into_iter().collect::<Vec<_>>(),
                    "hash {hash}, key first: {key_first}"
                );
                assert!(weak("public-key").is_empty(), "hash {hash}");
                assert!(weak("algorithm").is_empty(), "hash {hash}");
            }
        }
        // An algorithm whose name carries the hash keeps it in its name, and
        // one that this tool does not know states its hash all the same.
        for (algorithm, name) in [(1, "RSA-PKCS1-1.5-SHA-1"), (99, "not recognised")] {
            let mut inventory = Inventory::new(10);
            inventory.absorb(signature(algorithm, 2));
            inventory.finish();
            assess(&mut inventory);
            let of_signature: Vec<&crate::model::Finding> = inventory
                .findings
                .iter()
                .filter(|f| f.asset.contains("signature") && f.rule == "weak/sha1-signature")
                .collect();
            assert_eq!(of_signature.len(), 1, "{algorithm}");
            assert!(of_signature[0].message.contains(name), "{algorithm}");
            let asset = inventory.get(&of_signature[0].asset).unwrap();
            assert_eq!(asset.properties[SIGNATURE_HASH], "SHA-1");
        }
    }

    #[test]
    fn a_signed_message_that_is_compressed_states_its_algorithms() {
        // One-pass signature (RSA over SHA-1), the message, the signature.
        let one_pass = new_packet(4, &[3, 0, 2, 1, 1, 2, 3, 4, 5, 6, 7, 8, 1]);
        let literal = |bytes: usize| {
            let mut body = vec![b'b', 0, 0, 0, 0, 0];
            body.extend((0..bytes).map(|n| (n % 251) as u8));
            new_packet(11, &body)
        };
        let read = |data: &[u8]| {
            let mut found = Found::new();
            let known = packets(data, "OpenPGP", 0, &Occurrence::at("m.gpg"), &mut found);
            (known, found)
        };
        let deflate = |data: &[u8]| miniz_oxide::deflate::compress_to_vec(data, 6);
        let zlib = |data: &[u8]| miniz_oxide::deflate::compress_to_vec_zlib(data, 6);
        for length in [10usize, 1_000_000] {
            let inner = [one_pass.clone(), literal(length)].concat();
            for body in [
                [vec![0], inner.clone()].concat(),
                [vec![1], deflate(&inner)].concat(),
                [vec![2], zlib(&inner)].concat(),
            ] {
                // gpg writes the packet with an open length.
                let (known, found) = read(&[vec![0xa3], body.clone()].concat());
                assert!(known && !found.partly_read, "{length} {}", body[0]);
                let signature = found
                    .assets
                    .iter()
                    .find(|a| a.name.starts_with("OpenPGP signature"))
                    .unwrap();
                assert_eq!(signature.properties[SIGNATURE_HASH], "SHA-1");
            }
        }
        // A message that is not signed names nothing.
        let plain = [vec![0xa3, 1], deflate(&literal(20))].concat();
        assert!(read(&plain).1.assets.is_empty());
        // A packet inside a packet inside a packet is not followed.
        let once = [vec![0xa3, 1], deflate(&one_pass)].concat();
        let twice = [vec![0xa3, 1], deflate(&once)].concat();
        assert_eq!(read(&once).1.assets.len(), 2);
        assert!(read(&twice).1.assets.is_empty());
        // BZip2 is said, and other bytes behind such a start are nothing.
        assert!(read(b"\xa3\x03BZh91AY&SY").1.partly_read);
        // So are more blocks without content than are read.
        for (count, all) in [(1000, true), (30_000, false)] {
            let blocks = crate::archive::empty_blocks(count);
            let empty = read(&[vec![0xa3, 1], blocks].concat()).1;
            assert!(empty.assets.is_empty() && empty.partly_read != all);
        }
        for other in [
            &b"\xa3\x03abcdef"[..],
            b"\xa3\x01\xff\xff\xff",
            b"\xa3\x02\0\0",
        ] {
            let (_, found) = read(other);
            assert!(found.is_empty() && !found.partly_read, "{other:?}");
        }
    }

    /// A key packet of filler bytes, Ed25519 for a primary key and X25519 for
    /// a subkey, and its key ID.
    fn key_of(tag: u8, fill: u8) -> (Vec<u8>, String) {
        let algorithm = if matches!(tag, 5 | 6) { 27 } else { 25 };
        let mut body = v4_key_body(algorithm, &[fill; 32]);
        let id = id_text(key_packet(6, &body).unwrap().key_id.unwrap());
        if matches!(tag, 5 | 7) {
            body.push(0);
            body.extend([fill; 34]);
        }
        (new_packet(tag, &body), id)
    }

    fn bytes_of(digits: &str) -> Vec<u8> {
        (0..digits.len() / 2)
            .map(|at| u8::from_str_radix(&digits[at * 2..at * 2 + 2], 16).unwrap())
            .collect()
    }

    /// A signature that a key made a number of days after the keys were made,
    /// with its hashed subpackets. The key ID of the signer stands in the
    /// part that is not hashed, as GnuPG writes it.
    fn signature_by(id: &str, kind: u8, days: u32, parts: &[(u8, &[u8])]) -> Vec<u8> {
        let mut hashed = vec![5, 2];
        hashed.extend((1_700_000_000 + days * 86_400).to_be_bytes());
        for (kind, content) in parts {
            hashed.push(u8::try_from(content.len() + 1).unwrap());
            hashed.push(*kind);
            hashed.extend_from_slice(content);
        }
        let mut body = vec![4, kind, 27, 10];
        body.extend(u16::try_from(hashed.len()).unwrap().to_be_bytes());
        body.extend(hashed);
        body.extend([0, 10, 9, 16]);
        body.extend(bytes_of(id));
        body.extend([0xaa, 0xbb]);
        new_packet(2, &body)
    }

    fn in_seconds(days: u32) -> [u8; 4] {
        (days * 86_400).to_be_bytes()
    }

    fn state_text(asset: &Asset) -> String {
        let AssetKind::Material(key) = &asset.kind else {
            panic!("a key");
        };
        match (key.state, asset.properties.get("key.state.reason")) {
            (None, None) => "-".to_string(),
            (Some(state), Some(reason)) => format!("{}: {reason}", state.as_str()),
            other => panic!("{other:?}"),
        }
    }

    /// Each key of a ring: the note of its place, and its state.
    fn states(ring: &[&[u8]], kind: MaterialType) -> Vec<(String, String)> {
        let at = Occurrence::at("ring.gpg").context("OpenPGP data");
        let mut found = Found::new();
        assert!(packets(&ring.concat(), "OpenPGP", 0, &at, &mut found));
        assert!(!found.partly_read);
        material(&found, kind)
            .iter()
            .map(|asset| {
                // How a private key is kept stands behind the bracket.
                let note = asset.occurrences[0].context.as_deref().unwrap();
                let note = note.split_inclusive(')').next().unwrap();
                (note.to_string(), state_text(asset))
            })
            .collect()
    }

    #[test]
    fn a_revoked_key_is_out_of_use_with_its_subkeys() {
        let (_, id) = key_of(6, 1);
        let (_, other) = key_of(6, 3);
        let user_id = new_packet(13, b"a@test.invalid");
        let certified = signature_by(&id, 0x13, 0, &[(27, &[3])]);
        let bound = signature_by(&id, 0x18, 0, &[(27, &[12])]);
        // The key that may revoke this one: its class, its algorithm, and
        // its fingerprint, of which the key ID is the end.
        let named = [vec![0x80, 27], vec![0; 12], bytes_of(&other)].concat();
        let names_another = signature_by(&id, 0x1f, 0, &[(12, &named)]);
        let revoked = |code: u8| signature_by(&id, 0x20, 5, &[(29, &[code, b'x'])]);
        let bare = signature_by(&id, 0x20, 5, &[]);
        let by_another = signature_by(&other, 0x20, 5, &[(29, &[1])]);
        let mut version_3 = vec![3, 5, 0x20, 0x65, 0x53, 0xf1, 0];
        version_3.extend(bytes_of(&id));
        version_3.extend([1, 8, 0xaa, 0xbb]);
        let version_3 = new_packet(2, &version_3);
        let mut nameless = vec![4, 0x20, 27, 10, 0, 0, 0, 0];
        nameless.extend([0xaa, 0xbb]);
        let nameless = new_packet(2, &nameless);

        let none: &[u8] = &[];
        let two = |first: &[u8], second: &[u8]| [first, second].concat();
        for (behind_the_key, at_the_end, want) in [
            (none.to_vec(), none, None),
            (bare.clone(), none, Some(("deactivated", "revoked"))),
            (revoked(0), none, Some(("deactivated", "revoked"))),
            (
                revoked(1),
                none,
                Some(("deactivated", "revoked as superseded")),
            ),
            (
                revoked(2),
                none,
                Some(("compromised", "revoked as compromised")),
            ),
            (
                revoked(3),
                none,
                Some(("deactivated", "revoked as retired")),
            ),
            (revoked(100), none, Some(("deactivated", "revoked"))),
            (version_3, none, Some(("deactivated", "revoked"))),
            (nameless, none, Some(("deactivated", "revoked"))),
            // The worst of two reasons counts, in either order.
            (
                two(&revoked(1), &revoked(2)),
                none,
                Some(("compromised", "revoked as compromised")),
            ),
            (
                two(&revoked(2), &revoked(1)),
                none,
                Some(("compromised", "revoked as compromised")),
            ),
            // It is made over the key wherever it stands.
            (none.to_vec(), &bare[..], Some(("deactivated", "revoked"))),
            // Another key revokes nothing, unless the key names it for that.
            (by_another.clone(), none, None),
            (names_another.clone(), none, None),
            (
                two(&names_another, &by_another),
                none,
                Some(("deactivated", "revoked as superseded")),
            ),
            (
                two(&by_another, &names_another),
                none,
                Some(("deactivated", "revoked as superseded")),
            ),
        ] {
            // A public ring, and a secret one with both halves of each key.
            for (tags, kinds) in [
                ([6, 14], &[MaterialType::PublicKey][..]),
                ([5, 7], &[MaterialType::PublicKey, MaterialType::PrivateKey]),
            ] {
                let (primary, subkey) = (key_of(tags[0], 1).0, key_of(tags[1], 2).0);
                let ring = [
                    &primary[..],
                    &behind_the_key,
                    &user_id,
                    &certified,
                    &subkey,
                    &bound,
                    at_the_end,
                ];
                let want: Vec<(String, String)> = match want {
                    None => vec![
                        ("OpenPGP data (OpenPGP primary key 1)".into(), "-".into()),
                        ("OpenPGP data (OpenPGP subkey 2)".into(), "-".into()),
                    ],
                    Some((state, why)) => vec![
                        (
                            format!("OpenPGP data (OpenPGP primary key 1, {why})"),
                            format!("{state}: {why}, in OpenPGP"),
                        ),
                        (
                            "OpenPGP data (OpenPGP subkey 2, its primary key is revoked)".into(),
                            "deactivated: its primary key is revoked, in OpenPGP".into(),
                        ),
                    ],
                };
                for kind in kinds {
                    assert_eq!(states(&ring, *kind), want, "{kind:?}");
                }
            }
        }
    }

    #[test]
    fn a_revoked_subkey_or_user_id_leaves_the_key_in_use() {
        let (primary, id) = key_of(6, 1);
        let [(first, own), (second, _)] = [2, 4].map(|fill| key_of(14, fill));
        let (next, next_id) = key_of(6, 5);
        let (_, other) = key_of(6, 3);
        let bound = signature_by(&id, 0x18, 0, &[(27, &[12])]);
        let later = signature_by(&id, 0x18, 9, &[(27, &[12])]);
        let user_id = new_packet(13, b"a@test.invalid");
        let revoked = |by: &str, kind: u8| signature_by(by, kind, 5, &[(29, &[3])]);
        let ring = |of_the_first: &[Vec<u8>], over_the_user_id: &[u8]| {
            let behind = of_the_first.concat();
            states(
                &[
                    &primary,
                    &user_id,
                    over_the_user_id,
                    &first,
                    &behind,
                    &second,
                    &bound,
                    &next,
                    &revoked(&next_id, 0x20),
                ],
                MaterialType::PublicKey,
            )
            .into_iter()
            .map(|(_, state)| state)
            .collect::<Vec<_>>()
        };
        let retired = "deactivated: revoked as retired, in OpenPGP";
        for (of_the_first, state) in [
            // "Subkey Revocation Signature... Subkey Binding Signature",
            // and the other way round. A later binding takes nothing back.
            (vec![revoked(&id, 0x28), bound.clone()], retired),
            (vec![bound.clone(), revoked(&id, 0x28)], retired),
            (vec![revoked(&id, 0x28), later], retired),
            (vec![bound.clone()], "-"),
            // Only the primary key revokes a subkey.
            (vec![bound.clone(), revoked(&other, 0x28)], "-"),
            (vec![bound.clone(), revoked(&own, 0x28)], "-"),
        ] {
            for over_the_user_id in [&[][..], &revoked(&id, 0x30), &revoked(&id, 0x28)] {
                assert_eq!(
                    ring(&of_the_first, over_the_user_id),
                    ["-", state, "-", retired]
                );
            }
        }
    }

    /// What a key of 2023-11-14 states of itself: its flags, the end of its
    /// time, and its state.
    fn statement_of(signatures: &[Vec<u8>]) -> [String; 3] {
        let (primary, _) = key_of(6, 1);
        let mut found = Found::new();
        let data = [vec![primary], signatures.to_vec()].concat().concat();
        assert!(packets(
            &data,
            "OpenPGP",
            0,
            &Occurrence::at("k"),
            &mut found
        ));
        assert!(!found.partly_read);
        let keys = material(&found, MaterialType::PublicKey);
        let stated = |name: &str| keys[0].properties.get(name).cloned();
        let AssetKind::Material(key) = &keys[0].kind else {
            panic!("a key");
        };
        let expires = stated("openpgp.expires");
        // The field of the key and the property say the same.
        let end = expires.clone().filter(|expires| expires != "never");
        assert_eq!(key.expires, end);
        [
            stated("openpgp.keyFlags").unwrap_or_default(),
            expires.unwrap_or_default(),
            state_text(keys[0]),
        ]
    }

    /// RFC 9580, section 5.2.3.10: "An implementation that encounters
    /// multiple self-signatures on the same object MUST select the most
    /// recent valid self-signature and ignore all other self-signatures".
    #[test]
    fn the_latest_signature_says_what_a_key_is_for_and_how_long_it_holds() {
        let (_, id) = key_of(6, 1);
        let (_, other) = key_of(6, 3);
        let user_id = || new_packet(13, b"a@test.invalid");
        let over = |by: &str, kind: u8, days: u32, flags: u8, holds: Option<u32>| {
            let seconds = holds.map(in_seconds).unwrap_or_default();
            let mut parts: Vec<(u8, &[u8])> = Vec::new();
            let flags = [flags];
            parts.push((27, &flags));
            if holds.is_some() {
                parts.push((9, &seconds));
            }
            signature_by(by, kind, days, &parts)
        };
        let expired = "deactivated: expired at the time of the scan, in OpenPGP";
        let (day_30, day_400) = ("2023-12-14T22:13:20Z", "2024-12-18T22:13:20Z");
        for (signatures, want) in [
            (vec![], ["", "", "-"]),
            (vec![user_id()], ["", "", "-"]),
            // One user ID signed twice, in either order.
            (
                vec![
                    user_id(),
                    over(&id, 0x13, 0, 1, Some(30)),
                    over(&id, 0x13, 10, 3, None),
                ],
                ["certify, sign", "never", "-"],
            ),
            (
                vec![
                    user_id(),
                    over(&id, 0x13, 10, 3, None),
                    over(&id, 0x13, 0, 1, Some(30)),
                ],
                ["certify, sign", "never", "-"],
            ),
            (
                vec![
                    user_id(),
                    over(&id, 0x13, 10, 3, Some(30)),
                    over(&id, 0x13, 0, 1, None),
                ],
                ["certify, sign", day_30, expired],
            ),
            (
                vec![user_id(), over(&id, 0x10, 10, 3, Some(400))],
                ["certify, sign", day_400, "-"],
            ),
            // The key signed itself: that comes before its user IDs.
            (
                vec![
                    over(&id, 0x1f, 0, 1, Some(400)),
                    user_id(),
                    over(&id, 0x13, 10, 3, Some(30)),
                ],
                ["certify", day_400, "-"],
            ),
            // What it leaves open the latest of the user IDs says.
            (
                vec![
                    signature_by(&id, 0x1f, 0, &[]),
                    user_id(),
                    over(&id, 0x13, 0, 1, Some(30)),
                    user_id(),
                    over(&id, 0x13, 10, 3, Some(400)),
                ],
                ["certify, sign", day_400, "-"],
            ),
            // A user ID that is taken back says nothing, one that was signed
            // again after that does.
            (
                vec![
                    user_id(),
                    over(&id, 0x13, 0, 1, Some(30)),
                    user_id(),
                    over(&id, 0x13, 10, 3, Some(400)),
                    signature_by(&id, 0x30, 20, &[]),
                ],
                ["certify", day_30, expired],
            ),
            (
                vec![
                    user_id(),
                    over(&id, 0x13, 0, 1, Some(30)),
                    signature_by(&id, 0x30, 20, &[]),
                    over(&id, 0x13, 25, 3, Some(400)),
                ],
                ["certify, sign", day_400, "-"],
            ),
            // The view of another key is not that of the owner.
            (
                vec![
                    user_id(),
                    over(&id, 0x13, 0, 3, Some(400)),
                    over(&other, 0x10, 10, 1, Some(30)),
                    signature_by(&other, 0x30, 20, &[]),
                ],
                ["certify, sign", day_400, "-"],
            ),
            // A signature whose own time is over counts no more.
            (
                vec![
                    user_id(),
                    over(&id, 0x13, 0, 3, Some(400)),
                    signature_by(&id, 0x13, 10, &[(3, &in_seconds(20)), (27, &[1])]),
                ],
                ["certify, sign", day_400, "-"],
            ),
            (
                vec![
                    user_id(),
                    over(&id, 0x13, 0, 3, Some(400)),
                    signature_by(&id, 0x13, 10, &[(3, &in_seconds(200)), (27, &[1])]),
                ],
                ["certify", "never", "-"],
            ),
        ] {
            assert_eq!(statement_of(&signatures), want.map(str::to_string));
        }
    }

    #[test]
    fn the_end_of_a_key_counts_to_the_second_and_from_the_signed_part_only() {
        let (primary, id) = key_of(6, 1);
        let state_at = |now: i64, key: &[u8], signature: &[u8]| {
            let mut found = Found::new();
            let data = [key, signature].concat();
            let walk = super::walk(&data, now).unwrap();
            emit_keys(&walk, "OpenPGP", &Occurrence::at("k"), now, &mut found);
            state_text(material(&found, MaterialType::PublicKey)[0])
        };
        let expired = "deactivated: expired at the time of the scan, in OpenPGP";
        let end = 1_700_000_000 + 30 * 86_400;
        let signed = signature_by(&id, 0x1f, 0, &[(9, &in_seconds(30))]);
        assert_eq!(state_at(end - 1, &primary, &signed), "-");
        assert_eq!(state_at(end, &primary, &signed), expired);
        // Revoked and expired: it was taken back, whatever its time says.
        let both = [signed, signature_by(&id, 0x20, 1, &[])].concat();
        let revoked = "deactivated: revoked, in OpenPGP";
        assert_eq!(state_at(end, &primary, &both), revoked);
        // An end in the part that is not signed is no end.
        let mut loose = vec![4, 0x1f, 1, 8, 0, 6, 5, 2];
        loose.extend(1_700_000_000u32.to_be_bytes());
        loose.extend([0, 16, 5, 9]);
        loose.extend(in_seconds(30));
        loose.extend([9, 16]);
        loose.extend(bytes_of(&id));
        loose.extend([0xab, 0xcd, 0, 1, 1]);
        assert_eq!(state_at(end, &primary, &new_packet(2, &loose)), "-");
        // Version 3 states its days in the packet of the key: 0 is no end.
        for (days, now, want) in [
            (30u16, end - 1, "-"),
            (30, end, expired),
            (0, i64::from(u32::MAX) * 2, "-"),
            // More seconds than a number of 32 bits holds.
            (u16::MAX, 1_700_000_000 + 65_535 * 86_400 - 1, "-"),
            (u16::MAX, 1_700_000_000 + 65_535 * 86_400, expired),
        ] {
            let mut body = vec![3];
            body.extend(1_700_000_000u32.to_be_bytes());
            body.extend(days.to_be_bytes());
            body.push(1);
            body.extend(rsa_public_fields(256));
            assert_eq!(state_at(now, &new_packet(6, &body), &[]), want, "{days}");
        }
    }

    #[test]
    fn a_subkey_does_not_outlive_its_primary_key() {
        let (primary, id) = key_of(6, 1);
        let (subkey, _) = key_of(14, 2);
        let ring = |of_the_key: u32, of_the_subkey: u32| {
            let holds = |days: u32| in_seconds(days);
            states(
                &[
                    &primary,
                    &signature_by(&id, 0x1f, 0, &[(9, &holds(of_the_key))]),
                    &subkey,
                    &signature_by(&id, 0x18, 0, &[(9, &holds(of_the_subkey))]),
                ],
                MaterialType::PublicKey,
            )
            .into_iter()
            .map(|(_, state)| state)
            .collect::<Vec<_>>()
        };
        let expired = "deactivated: expired at the time of the scan, in OpenPGP";
        let above = "deactivated: its primary key expired before the scan, in OpenPGP";
        assert_eq!(ring(400, 400), ["-", "-"]);
        assert_eq!(ring(400, 30), ["-", expired]);
        assert_eq!(ring(30, 400), [expired, above]);
        assert_eq!(ring(30, 0), [expired, above]);
        assert_eq!(ring(0, 0), ["-", "-"]);
    }

    #[test]
    fn every_flag_of_a_key_is_named() {
        let (_, id) = key_of(6, 1);
        for (flags, names, encrypts) in [
            (&[0x02][..], "sign", "false"),
            (&[0x0c], "encrypt-communications, encrypt-storage", "true"),
            // The flag of the second octet: a key to encrypt for in addition.
            (&[0x00, 0x04], "encrypt-additionally", "true"),
            (&[0x20, 0x08], "authenticate, timestamp", "false"),
            (&[0x92], "sign, split, shared", "false"),
            (&[0x00], "none", "false"),
            (&[], "none", "false"),
        ] {
            let data = [key_of(6, 1).0, signature_by(&id, 0x1f, 0, &[(27, flags)])].concat();
            let mut found = Found::new();
            assert!(packets(
                &data,
                "OpenPGP",
                0,
                &Occurrence::at("k"),
                &mut found
            ));
            let keys = material(&found, MaterialType::PublicKey);
            assert_eq!(keys[0].properties["openpgp.keyFlags"], names);
            assert_eq!(keys[0].properties["key.usedForConfidentiality"], encrypts);
        }
    }

    #[test]
    fn keys_and_signatures_of_every_version_are_read() {
        let mut found = Found::new();
        // Version 6: the certificate of RFC 9580, appendix A.3.
        let certificate = "xioGY4d/4xsAAAAg+U2nu0jWCmHlZ3BqZYfQMxmZu52JGggkLq2EVD34laPCsQYf\
            GwoAAABCBYJjh3/jAwsJBwUVCg4IDAIWAAKbAwIeCSIhBssYbE8GCaaX5NUt+mxy\
            KwwfHifBilZwj2Ul7Ce62azJBScJAgcCAAAAAK0oIBA+LX0ifsDm185Ecds2v8lw\
            gyU2kCcUmKfvBXbAf6rhRYWzuQOwEn7E/aLwIwRaLsdry0+VcallHhSu4RN6HWaE\
            QsiPlR4zxP/TP7mhfVEe7XWPxtnMUMtf15OyA51YBM4qBmOHf+MZAAAAIIaTJINn\
            +eUBXbki+PSAld2nhJh/LVmFsS+60WyvXkQ1wpsGGBsKAAAALAWCY4d/4wKbDCIh\
            BssYbE8GCaaX5NUt+mxyKwwfHifBilZwj2Ul7Ce62azJAAAAAAQBIKbpGG2dWTX8\
            j+VjFM21J0hqWlEg+bdiojWnKfA5AQpWUWtnNwDEM0g12vYxoWM8Y81W+bHBw805\
            I8kWVkXU6vFOi+HWvv/ira7ofJu16NnoUkhclkUrk0mXubZvyl4GBg==";
        let certificate = crate::parse::pem::decode_base64(&certificate.replace(' ', "")).unwrap();
        let read = |data: &[u8], found: &mut Found| {
            assert!(packets(data, "OpenPGP", 0, &Occurrence::at("k"), found));
            assert!(!found.partly_read);
        };
        read(&certificate, &mut found);
        let of = |found: &Found, at: usize, name: &str| {
            let keys = material(found, MaterialType::PublicKey);
            keys[at].properties.get(name).cloned().unwrap_or_default()
        };
        let primary = "CB186C4F0609A697E4D52DFA6C722B0C1F1E27C18A56708F6525EC27BAD9ACC9";
        for (at, name, value) in [
            (0, "openpgp.fingerprint", primary),
            (0, "openpgp.keyId", "CB186C4F0609A697"),
            (0, "openpgp.keyFlags", "certify, sign"),
            (0, "openpgp.selfSignatureHash", "SHA-512"),
            (0, "openpgp.selfSignatureDate", "2022-11-30T16:08:03Z"),
            (0, "openpgp.expires", "never"),
            (
                1,
                "openpgp.fingerprint",
                "12C83F1E706F6308FE151A417743A1F033790E93E9978488D1DB378DA9930885",
            ),
            (1, "openpgp.primaryFingerprint", primary),
            (
                1,
                "openpgp.keyFlags",
                "encrypt-communications, encrypt-storage",
            ),
            (1, "openpgp.expires", "never"),
        ] {
            assert_eq!(of(&found, at, name), value, "{at} {name}");
        }

        // Version 5, as GnuPG writes it: a key with the length of its public
        // part, and a signature laid out like one of version 4.
        let mut key = vec![5];
        key.extend(1_700_000_000u32.to_be_bytes());
        key.extend([27, 0, 0, 0, 32]);
        key.extend([7; 32]);
        // Computed apart from this program: SHA-256 over 0x9a, the length in
        // four octets and the packet.
        let fingerprint = "CED3F6B1BF9FA831DB918356ADD44C9B238897A406C99302EBE3A1509F1F48AD";
        let id = "CED3F6B1BF9FA831";
        let mut signed = signature_by(id, 0x1f, 1, &[(27, &[2]), (9, &in_seconds(400))]);
        signed[2] = 5;
        let mut found = Found::new();
        read(&[new_packet(6, &key), signed.clone()].concat(), &mut found);
        for (name, value) in [
            ("openpgp.keyVersion", "5"),
            ("openpgp.fingerprint", fingerprint),
            ("openpgp.keyId", id),
            ("openpgp.keyFlags", "sign"),
            ("openpgp.expires", "2024-12-18T22:13:20Z"),
        ] {
            assert_eq!(of(&found, 0, name), value, "{name}");
        }

        // The secret part of version 5 has a count before its parameters.
        let mut secret = key.clone();
        secret.extend([254, 28, 9, 3, 8]);
        secret.extend([7; 8]);
        secret.push(0xff);
        secret.extend([0; 16]);
        secret.extend([0, 0, 0, 52]);
        secret.extend([0x42; 52]);
        let mut found = Found::new();
        read(&new_packet(5, &secret), &mut found);
        let private = material(&found, MaterialType::PrivateKey);
        assert_eq!(private[0].properties["protection"], "password");
        assert_eq!(
            private[0].properties["protection.kdf.s2k.octetsHashed"],
            "65011712"
        );
        assert!(found.assets.iter().any(|a| a.name == "AES-256-CFB"));

        // Version 3 has no fingerprint here, and the key ID that RFC 9580
        // describes in section 5.5.4.1.
        let mut key = vec![3];
        key.extend(1_700_000_000u32.to_be_bytes());
        key.extend([0, 0, 1]);
        key.extend(rsa_public_fields(128));
        let mut found = Found::new();
        read(&new_packet(6, &key), &mut found);
        assert_eq!(of(&found, 0, "openpgp.keyId"), "5A5A5A5A5A5A5A5A");
        assert_eq!(of(&found, 0, "openpgp.fingerprint"), "");

        // A signature on its own, in each version.
        let mut old = vec![2, 5, 0, 0x65, 0x53, 0xf1, 0];
        old.extend([0x11; 8]);
        old.extend([1, 2, 0xaa, 0xbb]);
        let mut newer = old.clone();
        newer[0] = 3;
        for (data, name, hash) in [
            (new_packet(2, &old), "RSA-PKCS1-1.5-SHA-1", "SHA-1"),
            (new_packet(2, &newer), "RSA-PKCS1-1.5-SHA-1", "SHA-1"),
            (signed, "Ed25519", "SHA-512"),
        ] {
            let mut found = Found::new();
            read(&data, &mut found);
            let signatures = material(&found, MaterialType::Signature);
            assert_eq!(signatures[0].name, format!("OpenPGP signature ({name})"));
            assert_eq!(signatures[0].properties[SIGNATURE_HASH], hash);
        }
    }

    #[test]
    fn what_stands_behind_a_message_and_is_not_read_is_said() {
        let read = |data: &[u8]| {
            let mut found = Found::new();
            assert!(packets(
                data,
                "OpenPGP",
                0,
                &Occurrence::at("m"),
                &mut found
            ));
            found.partly_read
        };
        let message = [
            new_packet(1, &[3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0]),
            new_packet(18, &[1; 40]),
        ]
        .concat();
        assert!(!read(&message));
        assert!(!read(&[message.clone(), vec![0; 9]].concat()));
        assert!(read(&[message.clone(), message.clone()].concat()));
        // A signature of a version that is not known, behind a key.
        let (key, id) = key_of(6, 1);
        let mut signature = signature_by(&id, 0x1f, 0, &[]);
        assert!(!read(&[key.clone(), signature.clone()].concat()));
        signature[2] = 9;
        assert!(read(&[key, signature].concat()));
    }

    #[test]
    fn copies_of_a_key_say_together_what_its_latest_signature_says() {
        let (primary, id) = key_of(6, 1);
        let (secret, _) = key_of(5, 1);
        let holds = |made: u32, days: u32| {
            [
                primary.clone(),
                signature_by(&id, 0x1f, made, &[(9, &in_seconds(days))]),
            ]
            .concat()
        };
        let (short, long) = (holds(0, 30), holds(20, 400));
        let (long_ago, short_since) = (holds(0, 400), holds(20, 30));
        // Both copies in one file, the later one first or last.
        let later_first = [long.clone(), short.clone()].concat();
        let later_last = [short.clone(), long.clone()].concat();
        let revoked = [short.clone(), signature_by(&id, 0x20, 1, &[])].concat();
        let compromised = [short.clone(), signature_by(&id, 0x20, 1, &[(29, &[2])])].concat();
        // The same key as sshd has it: a line of `authorized_keys`.
        let facts = keys::raw_public_key(
            AlgorithmSpec::new(Family::EdDsa).on(Curve::Ed25519),
            OID_ED25519,
            &[1; 32],
        );
        let of_ssh = || {
            let mut found = Found::new();
            let mut facts = facts.clone();
            facts
                .notes
                .push(("ssh.fingerprint".into(), "SHA256:x".into()));
            keys::emit_public_key(&mut found, &facts, "OpenSSH", &Occurrence::at("a"));
            found
        };
        let state = |rings: &[&Vec<u8>], ssh: bool, kind: MaterialType| {
            let files = || {
                let of_openpgp = rings.iter().enumerate().map(|(at, ring)| {
                    let mut found = Found::new();
                    let place = Occurrence::at(&format!("{at}.gpg"));
                    assert!(packets(ring, "OpenPGP", 0, &place, &mut found));
                    found
                });
                let mut files: Vec<Found> = of_openpgp.collect();
                files.extend(ssh.then(of_ssh));
                files
            };
            // The order of the files does not decide.
            let mut answers = Vec::new();
            for turn in 0..files().len() {
                let mut inventory = Inventory::new(10);
                let mut files = files();
                files.rotate_left(turn);
                for file in files {
                    inventory.absorb(file);
                }
                inventory.finish();
                let mut keys = inventory.assets().filter(
                    |asset| matches!(&asset.kind, AssetKind::Material(key) if key.kind == kind),
                );
                let key = keys.next().unwrap();
                let expires = key.properties.get("openpgp.expires").cloned();
                answers.push((state_text(key), expires.unwrap_or_default()));
            }
            assert!(
                answers.iter().all(|answer| *answer == answers[0]),
                "{answers:?}"
            );
            answers.swap_remove(0)
        };
        let public = MaterialType::PublicKey;
        let expired = "deactivated: expired at the time of the scan, in OpenPGP";
        let (day_30, day_400) = ("2023-12-14T22:13:20Z", "2024-12-18T22:13:20Z");
        for (rings, ssh, want) in [
            (vec![&short], false, (expired, day_30)),
            (vec![&short, &long], false, ("-", day_400)),
            (vec![&later_first], false, ("-", day_400)),
            (vec![&later_last], false, ("-", day_400)),
            (vec![&long_ago, &short_since], false, (expired, day_30)),
            (vec![&short, &primary], false, (expired, day_30)),
            // A revocation is not undone by another copy.
            (
                vec![&revoked, &long],
                false,
                ("deactivated: revoked, in OpenPGP", day_400),
            ),
            // sshd knows nothing of that and may take the key all the same.
            // That others know its secret part holds there too.
            (vec![&short], true, ("-", day_30)),
            (vec![&revoked, &long], true, ("-", day_400)),
            (
                vec![&compromised],
                true,
                ("compromised: revoked as compromised, in OpenPGP", day_30),
            ),
        ] {
            let have = state(&rings, ssh, public);
            assert_eq!((have.0.as_str(), have.1.as_str()), want);
        }
        // The private half lies in a file of its own that says nothing.
        let private = MaterialType::PrivateKey;
        assert_eq!(state(&[&secret], false, private).0, "-");
        let have = state(&[&secret, &revoked], false, private).0;
        assert_eq!(have, "deactivated: revoked, in OpenPGP");
    }

    /// The state of the key with this ID that all files together give, in each
    /// order of the files.
    fn over_files(files: &[&Vec<u8>], kind: MaterialType, id: &str) -> Vec<String> {
        let mut answers = Vec::new();
        for turn in 0..files.len() {
            let mut inventory = Inventory::new(10);
            let mut order: Vec<usize> = (0..files.len()).collect();
            order.rotate_left(turn);
            for at in order {
                let mut found = Found::new();
                let place = Occurrence::at(&format!("{at}.gpg"));
                assert!(packets(files[at], "OpenPGP", 0, &place, &mut found));
                inventory.absorb(found);
            }
            inventory.finish();
            let key = inventory
                .assets()
                .find(|asset| {
                    matches!(&asset.kind, AssetKind::Material(key) if key.kind == kind)
                        && asset.properties["openpgp.keyId"] == id
                })
                .unwrap();
            answers.push(state_text(key));
        }
        answers.dedup();
        answers
    }

    #[test]
    fn a_key_that_one_copy_calls_compromised_is_so_whatever_file_comes_first() {
        let compromised = "compromised: revoked as compromised, in OpenPGP";
        for (tag, kind) in [(6, MaterialType::PublicKey), (5, MaterialType::PrivateKey)] {
            let (key, id) = key_of(tag, 1);
            let with = |code: u8| {
                let revoked = signature_by(&id, 0x20, 1, &[(29, &[code])]);
                [key.clone(), revoked].concat()
            };
            let expired = [
                key.clone(),
                signature_by(&id, 0x1f, 0, &[(9, &in_seconds(30))]),
            ]
            .concat();
            for other in [&with(1), &with(3), &expired, &key] {
                assert_eq!(over_files(&[&with(2), other], kind, &id), [compromised]);
            }
            assert_eq!(
                over_files(&[&with(1), &with(1)], kind, &id),
                ["deactivated: revoked as superseded, in OpenPGP"]
            );
        }
        // The private half says one reason, and the public half elsewhere that.
        let (public, id) = key_of(6, 1);
        let secret = [key_of(5, 1).0, signature_by(&id, 0x20, 1, &[(29, &[1])])].concat();
        let public = [public, signature_by(&id, 0x20, 2, &[(29, &[2])])].concat();
        let have = over_files(&[&secret, &public], MaterialType::PrivateKey, &id);
        assert_eq!(have, [compromised]);
    }

    #[test]
    fn a_subkey_of_two_primary_keys_is_out_of_use_when_both_say_so() {
        // As `gpg --quick-add-adsk` makes it: the subkey of one key is added
        // to another one, and is in use there when its first owner is revoked.
        let ring = |fill: u8, more: &[(u8, u32)]| {
            let (primary, id) = key_of(6, fill);
            let mut ring = vec![primary];
            let mut behind = Vec::new();
            for (kind, days) in more {
                let part: &[(u8, &[u8])] = &[(9, &in_seconds(*days))];
                let part = if *days > 0 { part } else { &[] };
                if *kind == 0x20 {
                    ring.push(signature_by(&id, *kind, 1, &[]));
                } else {
                    behind.push(signature_by(&id, *kind, 1, part));
                }
            }
            ring.push(key_of(14, 9).0);
            ring.extend(behind);
            ring.concat()
        };
        let id = key_of(14, 9).1;
        let state = |files: &[&Vec<u8>]| over_files(files, MaterialType::PublicKey, &id);
        let used = ring(1, &[(0x18, 0)]);
        let fallen = ring(2, &[(0x20, 0), (0x18, 0)]);
        let revoked = ring(2, &[(0x18, 0), (0x28, 0)]);
        let expired = ring(2, &[(0x18, 30)]);
        for other in [&fallen, &revoked, &expired] {
            assert_eq!(state(&[&used, other]), ["-"]);
            assert_eq!(state(&[other, other, &used]), ["-"]);
            assert_ne!(state(&[other]), ["-"]);
        }
        let both = ring(1, &[(0x20, 0), (0x18, 0)]);
        assert_eq!(
            state(&[&both, &fallen]),
            ["deactivated: its primary key is revoked, in OpenPGP"]
        );
        // Another copy of the same binding does not undo it.
        let older = ring(2, &[(0x18, 0)]);
        assert_eq!(
            state(&[&older, &fallen]),
            ["deactivated: its primary key is revoked, in OpenPGP"]
        );
    }

    #[test]
    fn a_subkey_in_use_does_not_show_the_end_that_it_has_under_another_primary_key() {
        let ring = |fill: u8, day: u32, days: u32| {
            let (primary, id) = key_of(6, fill);
            let after = in_seconds(days);
            let part: &[(u8, &[u8])] = &[(9, &after)];
            let part = if days > 0 { part } else { &[] };
            let bound = signature_by(&id, 0x18, day, part);
            [primary, key_of(14, 9).0, bound].concat()
        };
        let id = key_of(14, 9).1;
        let ends = |files: [&Vec<u8>; 2]| {
            let mut inventory = Inventory::new(10);
            for file in files {
                let mut found = Found::new();
                assert!(packets(
                    file,
                    "OpenPGP",
                    0,
                    &Occurrence::at("k"),
                    &mut found
                ));
                inventory.absorb(found);
            }
            inventory.finish();
            let key = inventory
                .assets()
                .find(|asset| asset.properties.get("openpgp.keyId") == Some(&id))
                .unwrap();
            (state_text(key), key.properties["openpgp.expires"].clone())
        };
        // The signature under which it is over is older, as old, or newer.
        for day in [0, 1, 2] {
            let over = ring(2, day, 30);
            let used = ring(1, 1, 0);
            let have = ("-".to_string(), "never".to_string());
            assert_eq!(ends([&used, &over]), have, "{day}");
            assert_eq!(ends([&over, &used]), have, "{day}");
            // Under one key, the later signature alone counts.
            assert!(ends([&over, &over]).0.starts_with("deactivated"));
        }
        let older = ring(1, 0, 0);
        let newer = ring(1, 1, 30);
        assert!(ends([&older, &newer]).0.starts_with("deactivated"));
        assert!(ends([&newer, &older]).0.starts_with("deactivated"));
    }

    #[test]
    fn only_a_revoker_that_is_named_as_the_standard_has_it_counts() {
        let (key, id) = key_of(6, 1);
        let (_, other) = key_of(6, 2);
        let mut class = vec![0x80, 27];
        class.extend([7; 12]);
        class.extend(bytes_of(&other));
        let with = |content: &[u8]| {
            let named = signature_by(&id, 0x1f, 0, &[(12, content)]);
            let revoked = signature_by(&other, 0x20, 1, &[]);
            states(&[&key, &named, &revoked], MaterialType::PublicKey)[0]
                .1
                .clone()
        };
        assert_eq!(with(&class), "deactivated: revoked, in OpenPGP");
        for sensitive in [0xc0, 0x40, 0x00] {
            let mut class = class.clone();
            class[0] = sensitive;
            assert_eq!(with(&class) == "-", sensitive != 0xc0, "{sensitive}");
        }
        // Cut off, or with an octet too many in front.
        assert_eq!(with(&class[..21]), "-");
        assert_eq!(with(&[&[0x80, 27][..], &class[1..]].concat()), "-");
        assert_eq!(with(&[0x80]), "-");
    }

    #[test]
    fn a_key_of_an_old_version_says_for_how_many_days_it_holds() {
        let ring = |version: u8, days: u16| {
            let mut body = vec![version];
            body.extend(1_700_000_000u32.to_be_bytes());
            body.extend(days.to_be_bytes());
            body.push(1);
            body.extend(rsa_public_fields(256));
            new_packet(6, &body)
        };
        let read = |data: &[u8]| {
            let mut found = Found::new();
            assert!(packets(
                data,
                "OpenPGP",
                0,
                &Occurrence::at("k"),
                &mut found
            ));
            let key = material(&found, MaterialType::PublicKey)[0];
            let expires = key.properties.get("openpgp.expires").cloned();
            (state_text(key), expires.unwrap_or_default())
        };
        for version in [2, 3] {
            let (state, expires) = read(&ring(version, 30));
            assert_eq!(
                state,
                "deactivated: expired at the time of the scan, in OpenPGP"
            );
            assert_eq!(expires, "2023-12-14T22:13:20Z");
            let (state, expires) = read(&ring(version, 20_000));
            assert_eq!(
                (state.as_str(), expires.as_str()),
                ("-", "2078-08-17T22:13:20Z")
            );
            // Zero is no end.
            assert_eq!(read(&ring(version, 0)), ("-".to_string(), String::new()));
        }
    }

    #[test]
    fn a_message_behind_a_signed_one_is_said() {
        let one_pass = new_packet(4, &[3, 0, 8, 1, 1, 2, 3, 4, 5, 6, 7, 8, 1]);
        let literal = new_packet(11, b"b\0\0\0\0\0text");
        let signature = signature_by("0102030405060708", 0, 0, &[]);
        let signed = [one_pass.clone(), literal.clone(), signature.clone()].concat();
        let deflate = |data: &[u8]| miniz_oxide::deflate::compress_to_vec(data, 6);
        let zlib = |data: &[u8]| miniz_oxide::deflate::compress_to_vec_zlib(data, 6);
        let encrypted = [
            new_packet(1, &[3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0]),
            new_packet(18, &[1; 40]),
        ]
        .concat();
        let partly = |data: &[u8]| {
            let mut found = Found::new();
            assert!(packets(
                data,
                "OpenPGP",
                0,
                &Occurrence::at("m"),
                &mut found
            ));
            assert!(!material(&found, MaterialType::Signature).is_empty());
            found.partly_read
        };
        let padding = new_packet(21, &[5; 9]);
        let by_two = [one_pass.clone(), signed.clone(), signature.clone()].concat();
        // The form of old times: the signature stands in front of the text.
        let old = [signature.clone(), literal.clone()].concat();
        let open = |algorithm: u8, data: Vec<u8>| [vec![0xa3, algorithm], data].concat();
        for message in [
            signed.clone(),
            [one_pass.clone(), literal.clone()].concat(),
            by_two,
            old.clone(),
            new_packet(8, &[vec![1], deflate(&signed)].concat()),
            open(1, deflate(&signed)),
            open(2, zlib(&signed)),
        ] {
            assert!(!partly(&message));
            assert!(!partly(&[message.clone(), vec![0; 9]].concat()));
            for more in [&signed, &encrypted, &old, &open(1, deflate(&signed))] {
                assert!(partly(&[&message[..], more].concat()));
            }
        }
        assert!(!partly(&[signed.clone(), padding.clone()].concat()));
        assert!(partly(&[signed.clone(), padding, encrypted].concat()));
        // Cut off within the signature behind the text.
        assert!(partly(&signed[..signed.len() - 5]));
    }
}
