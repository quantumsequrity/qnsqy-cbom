//! Keys in old forms: SSH version 1, ssh.com, the key blobs of Microsoft's
//! CryptoAPI (`.pvk`, `.snk`) and the signed public key of a browser.
//!
//! What such a file states in the clear is read: the algorithm, the size,
//! the public key, and the cipher that protects the private part. No
//! private part is opened, and none reaches an output.
//!
//! Sources: the protocol of SSH version 1 (draft-ylonen-ssh-protocol-00) and
//! the manual of sshd before OpenSSH 7.6; the description of the format of
//! ssh.com in the notes of its importers; `PUBLICKEYSTRUC`, `RSAPUBKEY` and
//! `DSSPUBKEY` of Microsoft's `wincrypt.h`; ECMA-335, II.6.2.1.3 (public keys
//! of assemblies); and the `SignedPublicKeyAndChallenge` of Netscape.

use super::keys::{self, Encryption, KeyFacts, KeyProtection};
use super::{withheld, x509, Ctx};
use crate::error::Result;
use crate::fsio::FileView;
use crate::knowledge::ssh_names;
use crate::model::{AlgorithmSpec, Basis, Family, Found, HashAlg, Mode, Occurrence};
use crate::parse::{be_u32, le_u32, looks_like_text, pem};

/// What this reader looks for.
pub const ABOUT: &str = "Keys in old forms: SSH version 1 (private keys, and public keys in \
     authorized_keys and known_hosts), private keys of ssh.com, key blobs of Microsoft's CryptoAPI \
     (.pvk, .snk), and signed public keys of a browser (SPKAC)";

const SSH1: &[u8] = b"SSH PRIVATE KEY FILE FORMAT 1.1\n\0";
const SSH_COM: &str = "---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----";
const SSH_COM_END: &str = "---- END SSH2 ENCRYPTED PRIVATE KEY ----";
/// The first four bytes of the binary part of a key of ssh.com.
const SSH_COM_MAGIC: u32 = 0x3F6F_F9EB;
/// The first four bytes of a `.pvk` file.
const PVK_MAGIC: u32 = 0xB0B5_F11E;
/// Public keys of SSH version 1 that are read from one file.
const MAX_LINES: usize = 1000;

/// Reads a stretch of bytes from its start, numbers with the highest byte
/// first.
struct Bytes<'a>(&'a [u8]);

impl<'a> Bytes<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let taken = self.0.get(..n)?;
        self.0 = self.0.get(n..)?;
        Some(taken)
    }

    fn byte(&mut self) -> Option<u8> {
        self.take(1)?.first().copied()
    }

    fn u32(&mut self) -> Option<u32> {
        be_u32(self.take(4)?)
    }

    /// Bytes with their count in front.
    fn string(&mut self) -> Option<&'a [u8]> {
        let n = usize::try_from(self.u32()?).ok()?;
        self.take(n)
    }

    /// Text with its length in front.
    fn text(&mut self) -> Option<&'a str> {
        std::str::from_utf8(self.string()?).ok()
    }

    /// A number with its size in bits in front, which takes `width` bytes.
    fn number(&mut self, width: usize) -> Option<&'a [u8]> {
        let bits = self
            .take(width)?
            .iter()
            .fold(0usize, |n, b| n << 8 | usize::from(*b));
        self.take(bits.div_ceil(8))
    }
}

/// The bytes of a decimal number, the highest first.
fn from_decimal(digits: &[u8]) -> Vec<u8> {
    let mut parts: Vec<u32> = Vec::new();
    for chunk in digits.chunks(9) {
        let (mut carry, mut scale) = (0u64, 1u64);
        for digit in chunk {
            carry = carry * 10 + u64::from(digit.wrapping_sub(b'0') % 10);
            scale *= 10;
        }
        for part in &mut parts {
            let product = u64::from(*part) * scale + carry;
            *part = u32::try_from(product & 0xFFFF_FFFF).unwrap_or(0);
            carry = product >> 32;
        }
        if carry > 0 {
            parts.push(u32::try_from(carry).unwrap_or(0));
        }
    }
    let bytes: Vec<u8> = parts.iter().rev().flat_map(|p| p.to_be_bytes()).collect();
    let zeros = bytes.iter().take_while(|b| **b == 0).count();
    bytes.get(zeros..).unwrap_or_default().to_vec()
}

/// A cipher whose key is one pass of a hash over the password.
fn one_pass(cipher: AlgorithmSpec, digest: HashAlg, note: &str) -> Encryption {
    Encryption {
        kdf: Some(AlgorithmSpec::new(Family::EvpBytesToKey).with_digest(digest)),
        cipher: Some(cipher),
        iterations: Some(1),
        notes: vec![("kdf.note".to_string(), note.to_string())],
        ..Encryption::default()
    }
}

// ------------------------------------------------------------ SSH version 1

/// The private key file of SSH version 1. Its public key is in the clear
/// even when the private part is encrypted.
fn ssh1_private(data: &[u8], rel: &str, out: &mut Found) -> Option<()> {
    let mut r = Bytes(data.strip_prefix(SSH1)?);
    let cipher = r.byte()?;
    r.take(4)?;
    let bits = r.u32()?;
    let modulus = r.number(2)?;
    let exponent = r.number(2)?;
    let mut facts = keys::rsa_from_magnitudes(modulus, exponent)?;
    if facts.spec.key_bits != Some(bits) {
        return None;
    }
    facts
        .notes
        .push(("ssh.protocolVersion".to_string(), "1".to_string()));
    // The numbers of the ciphers are those of the protocol. A passphrase
    // gives a key of 16 bytes, so Triple DES runs with two keys.
    let spec = match cipher {
        0 => None,
        1 => Some(AlgorithmSpec::new(Family::Idea).bits(128).mode(Mode::Cfb)),
        2 => Some(AlgorithmSpec::new(Family::Des).mode(Mode::Cbc)),
        3 => Some(
            AlgorithmSpec::new(Family::TripleDes)
                .bits(112)
                .mode(Mode::Cbc),
        ),
        5 => Some(AlgorithmSpec::new(Family::Rc4).bits(128)),
        6 => Some(
            AlgorithmSpec::new(Family::Blowfish)
                .bits(128)
                .mode(Mode::Cbc),
        ),
        other => Some(AlgorithmSpec::unknown(format!(
            "cipher number {other} of SSH version 1"
        ))),
    };
    let sealed = spec.map(|spec| {
        one_pass(
            spec,
            HashAlg::Md5,
            "SSH version 1: MD5 of the passphrase, no salt, no stretching",
        )
    });
    let occurrence = Occurrence::at(rel)
        .offset(0)
        .context("SSH version 1 private key".to_string());
    let how = sealed
        .as_ref()
        .map_or(KeyProtection::Clear, KeyProtection::Password);
    keys::emit_private_key(out, &facts, "SSH version 1", how, data, &occurrence);
    Some(())
}

/// The public key of SSH version 1 in a line of `authorized_keys`,
/// `known_hosts` or a `.pub` file: the size in bits, the exponent and the
/// modulus as decimal numbers, with a host name or options in front.
fn ssh1_public(line: &[u8]) -> Option<KeyFacts> {
    let words = || {
        line.split(|b| matches!(b, b' ' | b'\t'))
            .filter(|w| !w.is_empty())
    };
    let digits = |word: &[u8]| word.iter().all(u8::is_ascii_digit);
    // The options in front may have any number of words.
    let mut threes = words().zip(words().skip(1)).zip(words().skip(2));
    threes.find_map(|((bits, exponent), modulus)| {
        if !digits(bits) || !digits(exponent) || !digits(modulus) || exponent.len() > 10 {
            return None;
        }
        let bits: u32 = std::str::from_utf8(bits).ok()?.parse().ok()?;
        if !(512..=16_384).contains(&bits) || modulus.len() > 4933 {
            return None;
        }
        let mut facts = keys::rsa_from_magnitudes(&from_decimal(modulus), &from_decimal(exponent))?;
        // Some old programs state one bit more than the modulus has.
        if facts.spec.key_bits?.abs_diff(bits) > 1 {
            return None;
        }
        facts
            .notes
            .push(("ssh.protocolVersion".to_string(), "1".to_string()));
        Some(facts)
    })
}

// ----------------------------------------------------------------- ssh.com

/// The blob of a public DSA key as SSH version 2 writes it, so that a key is
/// the same one in every file.
fn dsa_blob(numbers: [&[u8]; 4]) -> Vec<u8> {
    let mut blob = Vec::new();
    let mut add = |bytes: &[u8]| {
        blob.extend(u32::try_from(bytes.len()).unwrap_or(0).to_be_bytes());
        blob.extend_from_slice(bytes);
    };
    add(b"ssh-dss");
    for number in numbers {
        let zeros = number.iter().take_while(|b| **b == 0).count();
        let digits = number.get(zeros..).unwrap_or_default();
        if digits.first().is_some_and(|b| b & 0x80 != 0) {
            add(&[&[0], digits].concat());
        } else {
            add(digits);
        }
    }
    blob
}

/// The public part of a key of ssh.com that is not encrypted.
fn ssh_com_public(rsa: bool, sealed: &[u8]) -> Option<KeyFacts> {
    let mut r = Bytes(Bytes(sealed).string()?);
    if rsa {
        let exponent = r.number(4)?;
        let _private = r.number(4)?;
        return keys::rsa_from_magnitudes(r.number(4)?, exponent);
    }
    // A key with parameters that are only named is not read.
    if r.u32()? != 0 {
        return None;
    }
    let (p, g, q, y) = (r.number(4)?, r.number(4)?, r.number(4)?, r.number(4)?);
    let bits = u32::try_from(p.len()).ok()?.checked_mul(8)?;
    let mut facts = keys::bare_facts(AlgorithmSpec::new(Family::Dsa).bits(bits), Basis::Read);
    facts.public_bytes = Some(dsa_blob([p, q, g, y]));
    Some(facts)
}

/// One private key of ssh.com, from the text between its two lines. Gives
/// whether all of it could be read: a key that is damaged behind the names of
/// its type and its cipher still has these.
fn ssh_com(body: &str, occurrence: &Occurrence, out: &mut Found) -> Option<bool> {
    let blob = pem::decode_base64(body)?;
    let mut r = Bytes(&blob);
    if r.u32()? != SSH_COM_MAGIC {
        return None;
    }
    let _size = r.u32()?;
    let (kind, cipher) = (r.text()?, r.text()?);
    let sealed = r.string();
    let family = if kind.contains("rsa") {
        AlgorithmSpec::new(Family::Rsa)
    } else if kind.contains("dsa") {
        AlgorithmSpec::new(Family::Dsa)
    } else {
        AlgorithmSpec::unknown(format!(
            "key type {} of ssh.com",
            withheld::name_only(kind).unwrap_or(withheld::NOT_SHOWN)
        ))
    };
    let rsa = family.family == Family::Rsa;
    let bare = |family| keys::bare_facts(family, Basis::FamilyOnly);
    if cipher == "none" {
        let public = sealed.and_then(|sealed| ssh_com_public(rsa, sealed));
        let facts = public.unwrap_or_else(|| bare(family));
        let how = KeyProtection::Clear;
        keys::emit_private_key(out, &facts, "ssh.com", how, &blob, occurrence);
        return Some(sealed.is_some());
    }
    let spec = ssh_names::cipher(cipher).unwrap_or_else(|| {
        AlgorithmSpec::unknown(format!(
            "SSH cipher {}",
            withheld::name_only(cipher).unwrap_or(withheld::NOT_SHOWN)
        ))
    });
    let enc = one_pass(
        spec,
        HashAlg::Md5,
        "ssh.com: MD5 of the passphrase, no salt, no stretching",
    );
    let how = KeyProtection::Password(&enc);
    keys::emit_private_key(out, &bare(family), "ssh.com", how, &blob, occurrence);
    Some(sealed.is_some())
}

/// The private keys of ssh.com in a text.
fn ssh_com_keys(text: &str, rel: &str, out: &mut Found) {
    let mut body: Option<(u32, String)> = None;
    let mut continued = false;
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line == SSH_COM {
            let number = u32::try_from(index + 1).unwrap_or(u32::MAX);
            body = Some((number, String::new()));
        } else if line == SSH_COM_END {
            if let Some((start, body)) = body.take() {
                let occurrence = Occurrence::at(rel)
                    .line(start)
                    .context("private key of ssh.com".to_string());
                out.partly_read |= ssh_com(&body, &occurrence, out) != Some(true);
            }
        } else if let Some((_, body)) = &mut body {
            // A header has a colon, and goes on after a backslash.
            if continued || line.contains(':') {
                continued = line.ends_with('\\');
            } else if body.len() < 64 * 1024 {
                body.push_str(line);
            }
        }
    }
    out.partly_read |= body.is_some();
}

// --------------------------------------------------------------- Microsoft

/// A key blob of the CryptoAPI: a header of 8 bytes, a mark that says whether
/// the private part follows, the size, and the numbers, lowest byte first.
fn microsoft_blob(data: &[u8]) -> Option<(bool, KeyFacts)> {
    let [kind @ (6 | 7), 2, 0, 0, ..] = data else {
        return None;
    };
    let family = microsoft_algorithm(le_u32(data.get(4..)?)?)?;
    let private = *kind == 7;
    let mark = data.get(8..12)?;
    let bits = le_u32(data.get(12..)?)?;
    if !(384..=16_384).contains(&bits) || !bits.is_multiple_of(8) {
        return None;
    }
    let size = usize::try_from(bits / 8).ok()?;
    let mut rest = Bytes(data.get(16..)?);
    let mut number = |size: usize| {
        rest.take(size)
            .map(|bytes| bytes.iter().rev().copied().collect::<Vec<u8>>())
    };
    let facts = match (family, mark, private) {
        (Family::Rsa, b"RSA1", false) | (Family::Rsa, b"RSA2", true) => {
            let exponent = number(4)?;
            keys::rsa_from_magnitudes(&number(size)?, &exponent)?
        }
        (Family::Dsa, b"DSS1", false) => {
            let (p, q, g) = (number(size)?, number(20)?, number(size)?);
            let y = number(size)?;
            let mut facts = keys::bare_facts(AlgorithmSpec::new(family).bits(bits), Basis::Read);
            facts.public_bytes = Some(dsa_blob([&p, &q, &g, &y]));
            facts
        }
        // The private form holds the private number in place of the public.
        (Family::Dsa, b"DSS2", true) => {
            number(size)?;
            keys::bare_facts(AlgorithmSpec::new(family).bits(bits), Basis::Read)
        }
        _ => return None,
    };
    (facts.spec.key_bits == Some(bits)).then_some((private, facts))
}

/// The algorithm of a number of `wincrypt.h` (`ALG_ID`), for keys.
fn microsoft_algorithm(number: u32) -> Option<Family> {
    match number {
        0x0000_A400 | 0x0000_2400 => Some(Family::Rsa),
        0x0000_2200 => Some(Family::Dsa),
        _ => None,
    }
}

/// A private key file of Microsoft (`.pvk`): what protects the key, and the
/// blob with it. Of an encrypted one only the first 8 bytes are in the clear.
fn pvk(data: &[u8], rel: &str, out: &mut Found) -> Option<()> {
    let number = |at: usize| data.get(at..).and_then(le_u32);
    if number(0)? != PVK_MAGIC || number(4)? != 0 {
        return None;
    }
    let size = |at: usize| number(at).and_then(|n| usize::try_from(n).ok());
    let start = size(16)?.checked_add(24)?;
    let blob = data.get(start..start.checked_add(size(20)?)?)?;
    let occurrence = Occurrence::at(rel)
        .offset(0)
        .context("private key file of Microsoft (PVK)".to_string());
    if number(12)? == 0 {
        let (true, facts) = microsoft_blob(blob)? else {
            return None;
        };
        let how = KeyProtection::Clear;
        keys::emit_private_key(out, &facts, "Microsoft PVK", how, blob, &occurrence);
        return Some(());
    }
    let family = microsoft_algorithm(le_u32(blob.get(4..)?)?)?;
    let facts = keys::bare_facts(AlgorithmSpec::new(family), Basis::FamilyOnly);
    let mut enc = one_pass(
        AlgorithmSpec::new(Family::Rc4),
        HashAlg::Sha1,
        "PVK: SHA-1 of the salt and the password, no stretching",
    );
    enc.notes.push((
        "cipher.note".to_string(),
        "RC4 with a key of 128 or of 40 bits: the file does not say which".to_string(),
    ));
    let how = KeyProtection::Password(&enc);
    keys::emit_private_key(out, &facts, "Microsoft PVK", how, blob, &occurrence);
    Some(())
}

/// A file that is a key blob of Microsoft and nothing else: a pair of keys
/// for signing assemblies (`.snk`), or the public half with 12 bytes in front.
fn microsoft_key(data: &[u8], name: &str, rel: &str, out: &mut Found) -> Option<()> {
    let strong = name.to_ascii_lowercase().ends_with(".snk");
    let what = if strong {
        "strong name key of .NET"
    } else {
        "key blob of Microsoft's CryptoAPI"
    };
    let occurrence = Occurrence::at(rel).offset(0).context(what.to_string());
    if let Some((private, facts)) = microsoft_blob(data) {
        if private {
            let how = KeyProtection::Clear;
            keys::emit_private_key(out, &facts, "Microsoft key blob", how, data, &occurrence);
        } else {
            keys::emit_public_key(out, &facts, "Microsoft key blob", &occurrence);
        }
        return Some(());
    }
    // The number of the signature, that of the hash, and the size of the
    // blob that follows.
    let blob = data.get(12..)?;
    if le_u32(data.get(8..)?).and_then(|n| usize::try_from(n).ok()) != Some(blob.len()) {
        return None;
    }
    let (false, mut facts) = microsoft_blob(blob)? else {
        return None;
    };
    let hash = match le_u32(data.get(4..)?)? {
        0x0000_8003 => "MD5".to_string(),
        0x0000_8004 => "SHA-1".to_string(),
        0x0000_800C => "SHA-256".to_string(),
        0x0000_800D => "SHA-384".to_string(),
        0x0000_800E => "SHA-512".to_string(),
        other => format!("not known, number {other:#x}"),
    };
    facts.notes.push(("strongName.hash".to_string(), hash));
    keys::emit_public_key(out, &facts, "Microsoft key blob", &occurrence);
    Some(())
}

// ------------------------------------------------------------------- SPKAC

/// Lines `SPKAC=...`: a public key that a browser has made and signed.
fn signed_by_a_browser(text: &str, rel: &str, depth: u32, out: &mut Found) {
    for (index, line) in text.lines().enumerate() {
        let Some(value) = line.trim().strip_prefix("SPKAC=") else {
            continue;
        };
        let occurrence = Occurrence::at(rel)
            .line(u32::try_from(index + 1).unwrap_or(u32::MAX))
            .context("signed public key of a browser (SPKAC)".to_string());
        let read = pem::decode_base64(value.trim())
            .and_then(|der| x509::signed_public_key(&der, depth, &occurrence, out));
        out.partly_read |= read.is_none();
    }
}

/// Whether a number stands in a text that is as long as the one in the line
/// of a key of SSH version 1: 154 digits at least.
pub(super) fn has_long_number(bytes: &[u8]) -> bool {
    bytes
        .split(|b| !b.is_ascii_digit())
        .any(|digits| digits.len() >= 154)
}

/// Read one file.
///
/// # Errors
///
/// When the file cannot be read.
pub fn read(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    let head = view.head();
    let ssh1 = head.starts_with(SSH1);
    let locked = head.get(..4).and_then(le_u32) == Some(PVK_MAGIC);
    let blob = |at: usize| {
        matches!(head.get(at..at + 4), Some([6 | 7, 2, 0, 0]))
            && head
                .get(at + 8..at + 11)
                .is_some_and(|mark| mark == b"RSA" || mark == b"DSS")
    };
    let microsoft = blob(0) || blob(12);
    let text = !ssh1 && !locked && !microsoft && looks_like_text(head);
    let marked = |bytes: &[u8]| {
        pem::find(bytes, SSH_COM.as_bytes()).is_some() || pem::find(bytes, b"SPKAC=").is_some()
    };
    let named = matches!(
        view.name(),
        "authorized_keys" | "known_hosts" | "ssh_known_hosts"
    ) || view.ext() == "pub";
    if !ssh1 && !locked && !microsoft && !(text && (named || marked(head) || has_long_number(head)))
    {
        return Ok(());
    }
    let (rel, name) = (view.rel().to_string(), view.name().to_string());
    let Some(data) = view.full(cx.limits.max_file_bytes)? else {
        out.partly_read = true;
        return Ok(());
    };
    let data = zeroize::Zeroizing::new(data.to_vec());
    // What is not understood after all is left to the reader that says what
    // a file is by its first bytes.
    if ssh1 {
        let _ = ssh1_private(&data, &rel, out);
    } else if locked {
        let _ = pvk(&data, &rel, out);
    } else if microsoft {
        let _ = microsoft_key(&data, &name, &rel, out);
    } else {
        let text = zeroize::Zeroizing::new(String::from_utf8_lossy(&data).into_owned());
        if marked(&data) {
            ssh_com_keys(&text, &rel, out);
            signed_by_a_browser(&text, &rel, cx.limits.der_max_depth, out);
        }
        let mut count = 0usize;
        for (index, line) in data.split(|b| *b == b'\n').enumerate() {
            if line.len() <= 154 || !line.iter().any(u8::is_ascii_digit) {
                continue;
            }
            if index >= cx.limits.text_max_lines || count >= MAX_LINES {
                out.partly_read = true;
                break;
            }
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if let Some(facts) = ssh1_public(line) {
                count += 1;
                let occurrence = Occurrence::at(&rel)
                    .line(u32::try_from(index + 1).unwrap_or(u32::MAX))
                    .context("SSH version 1 public key".to_string());
                keys::emit_public_key(out, &facts, "SSH version 1", &occurrence);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::limits::Limits;
    use crate::model::{AssetKind, MaterialType};
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;

    fn scan(name: &str, bytes: &[u8]) -> Found {
        let limits = Limits::default();
        let mut view = FileView::from_bytes(name, bytes.to_vec(), &limits);
        let cx = Ctx {
            limits: &limits,
            now_unix: 1_800_000_000,
        };
        let mut out = Found::new();
        read(&mut view, &cx, &mut out).unwrap();
        out
    }

    /// The keys that were found: kind, algorithm, and what protects them.
    fn said(found: &Found) -> Vec<String> {
        found
            .assets
            .iter()
            .filter_map(|asset| {
                let AssetKind::Material(material) = &asset.kind else {
                    return None;
                };
                let kind = match material.kind {
                    MaterialType::PrivateKey => "private",
                    MaterialType::PublicKey => "public",
                    _ => "other",
                };
                let protection = asset.properties.get("protection").cloned();
                Some(format!(
                    "{kind} {} {}",
                    asset.name,
                    protection.unwrap_or_default()
                ))
            })
            .collect()
    }

    fn algorithms(found: &Found) -> Vec<String> {
        let mut names: Vec<String> = found
            .assets
            .iter()
            .filter_map(|asset| asset.spec().map(AlgorithmSpec::name))
            .collect();
        names.sort();
        names.dedup();
        names
    }

    /// Filler for a number of `n` bytes whose highest and lowest bits are set.
    fn number(n: usize) -> Vec<u8> {
        let mut bytes = vec![0x5A; n];
        bytes[0] = 0xC5;
        bytes[n - 1] = 0x5B;
        bytes
    }

    fn sized(width: usize, bytes: &[u8]) -> Vec<u8> {
        let bits = u32::try_from(bytes.len() * 8).unwrap().to_be_bytes();
        [&bits[4 - width..], bytes].concat()
    }

    fn string(bytes: &[u8]) -> Vec<u8> {
        let mut out = u32::try_from(bytes.len()).unwrap().to_be_bytes().to_vec();
        out.extend_from_slice(bytes);
        out
    }

    fn ssh1_file(cipher: u8) -> Vec<u8> {
        let mut out = SSH1.to_vec();
        out.push(cipher);
        out.extend([0; 4]);
        out.extend(1024u32.to_be_bytes());
        out.extend(sized(2, &number(128)));
        out.extend([0, 17, 1, 0, 1]);
        out.extend(string(b"old@host"));
        out.extend([0x42; 64]);
        out
    }

    fn ssh_com_file(kind: &str, cipher: &str, inner: &[u8]) -> Vec<u8> {
        let mut blob = SSH_COM_MAGIC.to_be_bytes().to_vec();
        blob.extend([0, 0, 1, 0]);
        blob.extend(string(kind.as_bytes()));
        blob.extend(string(cipher.as_bytes()));
        blob.extend(string(inner));
        let b64 = STANDARD.encode(&blob);
        let mut text = format!("{SSH_COM}\r\nSubject: old\r\nComment: \"1024-bit \\\r\nkey\"\r\n");
        for line in b64.as_bytes().chunks(70) {
            text.push_str(std::str::from_utf8(line).unwrap());
            text.push_str("\r\n");
        }
        text.push_str(SSH_COM_END);
        text.push('\n');
        text.into_bytes()
    }

    fn microsoft(kind: u8, algorithm: u32, mark: &[u8], rest: &[&[u8]]) -> Vec<u8> {
        let mut out = vec![kind, 2, 0, 0];
        out.extend(algorithm.to_le_bytes());
        out.extend_from_slice(mark);
        out.extend(1024u32.to_le_bytes());
        for part in rest {
            out.extend_from_slice(part);
        }
        out
    }

    /// The number with its lowest byte first.
    fn turned(n: usize) -> Vec<u8> {
        number(n).into_iter().rev().collect()
    }

    fn pvk_file(sealed: u32, blob: &[u8]) -> Vec<u8> {
        let salt = if sealed == 0 { 0u32 } else { 16 };
        let mut out = Vec::new();
        let size = u32::try_from(blob.len()).unwrap();
        for n in [PVK_MAGIC, 0, 2, sealed, salt, size] {
            out.extend(n.to_le_bytes());
        }
        out.extend(vec![0x11; salt as usize]);
        out.extend_from_slice(blob);
        out
    }

    fn rsa_pair(algorithm: u32) -> Vec<u8> {
        let rest: [&[u8]; 3] = [&[1, 0, 1, 0], &turned(128), &[0x42; 448]];
        microsoft(7, algorithm, b"RSA2", &rest)
    }

    /// 2^1023 + 1 as a decimal number, made from its bits.
    fn long_number() -> String {
        let mut digits = vec![1u8];
        for _ in 0..1023 {
            let mut carry = 0;
            for digit in digits.iter_mut().rev() {
                let double = *digit * 2 + carry;
                *digit = double % 10;
                carry = double / 10;
            }
            if carry > 0 {
                digits.insert(0, carry);
            }
        }
        *digits.last_mut().unwrap() += 1;
        digits.iter().map(|d| char::from(b'0' + d)).collect()
    }

    /// One file of every kind that this reader reads.
    pub(crate) fn all_kinds() -> Vec<(&'static str, Vec<u8>)> {
        let rsa = [
            sized(4, &[1, 0, 1]),
            sized(4, &number(128)),
            sized(4, &number(128)),
        ]
        .concat();
        vec![
            ("identity", ssh1_file(3)),
            (
                "id_rsa_1024_a",
                ssh_com_file("if-modn{sign{rsa-pkcs1-sha1}}", "none", &string(&rsa)),
            ),
            ("code.pvk", pvk_file(0, &rsa_pair(0x2400))),
            ("code.snk", rsa_pair(0x2400)),
            (
                "known_hosts",
                format!("host 1024 65537 {}\n", long_number()).into_bytes(),
            ),
        ]
    }

    #[test]
    fn a_decimal_number_becomes_its_bytes() {
        assert_eq!(from_decimal(b"65537"), [1, 0, 1]);
        assert_eq!(from_decimal(b"0"), Vec::<u8>::new());
        assert_eq!(from_decimal(b"4294967296"), [1, 0, 0, 0, 0]);
        assert_eq!(
            from_decimal(b"340282366920938463463374607431768211455"),
            [0xFF; 16]
        );
    }

    #[test]
    fn a_private_key_of_ssh_version_1_says_its_size_and_its_cipher() {
        let found = scan("identity", &ssh1_file(3));
        assert_eq!(
            said(&found),
            [
                "public RSA-1024 public key ",
                "private RSA-1024 private key password"
            ]
        );
        assert_eq!(
            algorithms(&found),
            ["3DES-112-CBC", "EVP_BytesToKey-MD5", "RSA-1024"]
        );
        let clear = scan("identity", &ssh1_file(0));
        assert_eq!(
            said(&clear),
            [
                "public RSA-1024 public key ",
                "private RSA-1024 private key none"
            ]
        );
        // The same key has the same identifier, encrypted or not.
        let id = |found: &Found| {
            found
                .assets
                .iter()
                .find(|a| a.bom_ref.starts_with("crypto/private-key/"))
                .map(|a| a.bom_ref.clone())
        };
        assert_eq!(id(&found), id(&clear));
        let other = scan("identity", &ssh1_file(9));
        assert!(algorithms(&other)
            .iter()
            .any(|name| name.contains("cipher number 9")));
        // Cut before its public key: nothing is claimed.
        assert!(scan("identity", &ssh1_file(3)[..60]).assets.is_empty());
    }

    #[test]
    fn public_keys_of_ssh_version_1_are_read_from_their_lines() {
        let modulus = long_number();
        let file = format!(
            "# old keys\nold.example.org,10.0.0.1 1024 65537 {modulus}\n\
             from=\"10.*\" 1024 35 {modulus} user@old\r\n1024 33 {}\n2048 65537 {modulus}\n",
            &modulus[..200]
        );
        let found = scan("known_hosts", file.as_bytes());
        assert_eq!(
            said(&found),
            ["public RSA-1024 public key ", "public RSA-1024 public key "]
        );
        let lines: Vec<Option<u32>> = found
            .assets
            .iter()
            .filter(|a| a.bom_ref.starts_with("crypto/public-key/"))
            .flat_map(|a| a.occurrences.iter().map(|o| o.line))
            .collect();
        assert_eq!(lines, [Some(2), Some(3)]);
        assert!(!found.partly_read);
    }

    #[test]
    fn a_key_of_ssh_version_1_has_the_finding_on_its_protocol_once() {
        let judged = |name: &str, bytes: &[u8]| -> usize {
            let mut inv = crate::model::Inventory::new(100);
            inv.absorb(scan(name, bytes));
            inv.finish();
            crate::assess::assess(&mut inv);
            let all = inv.findings.iter();
            all.filter(|f| f.rule == "weak/protocol-version")
                .inspect(|f| assert_eq!(f.severity, crate::model::Severity::High))
                .count()
        };
        let public = format!("1024 65537 {} a", long_number());
        assert_eq!(judged("identity", &ssh1_file(0)), 1);
        assert_eq!(judged("identity", &ssh1_file(3)), 1);
        assert_eq!(judged("identity.pub", public.as_bytes()), 1);
        // A comment, and a key of another kind
        assert_eq!(
            judged("authorized_keys", format!("#{public}").as_bytes()),
            0
        );
        assert_eq!(judged("a.pvk", &pvk_file(0, &rsa_pair(0x2400))), 0);
    }

    #[test]
    fn options_of_many_words_hide_no_public_key_of_ssh_version_1() {
        let modulus = long_number();
        let line = format!(
            "command=\"/usr/bin/rsync --server --sender -logDtpr . a b c d\",no-pty 1024 65537 {modulus} old\n"
        );
        let found = scan("authorized_keys", line.as_bytes());
        assert_eq!(said(&found), ["public RSA-1024 public key "]);
    }

    #[test]
    fn a_damaged_key_of_ssh_com_keeps_the_names_that_it_states() {
        let kind = "if-modn{sign{rsa-pkcs1-sha1},encrypt{rsa-pkcs1v2-oaep}}";
        for (cipher, protection) in [("3des-cbc", "password"), ("none", "none")] {
            let mut blob = SSH_COM_MAGIC.to_be_bytes().to_vec();
            blob.extend([0, 0, 1, 0]);
            blob.extend(string(kind.as_bytes()));
            blob.extend(string(cipher.as_bytes()));
            // The size of the last part is more than there is.
            blob.extend([0x5A; 64]);
            let text = format!("\n\n{SSH_COM}\n{}\n{SSH_COM_END}\n", STANDARD.encode(&blob));
            let found = scan("id_old", text.as_bytes());
            assert!(found.partly_read);
            let key = found
                .assets
                .iter()
                .find(|asset| matches!(asset.kind, AssetKind::Material(_)))
                .unwrap();
            assert_eq!(key.name, "RSA private key");
            assert_eq!(key.occurrences[0].line, Some(3));
            assert_eq!(key.properties.get("protection").unwrap(), protection);
        }
    }

    #[test]
    fn a_private_key_of_ssh_com_says_its_type_and_its_cipher() {
        let kind = "dl-modp{sign{dsa-nist-sha1},dh{plain}}";
        let sealed = scan("id_dsa_1024_a", &ssh_com_file(kind, "3des-cbc", &[7; 64]));
        assert_eq!(said(&sealed), ["private DSA private key password"]);
        assert_eq!(
            algorithms(&sealed),
            ["3DES-168-CBC", "DSA", "EVP_BytesToKey-MD5"]
        );
        let rsa = &all_kinds()[1].1;
        let found = scan("id_rsa_1024_a", rsa);
        assert_eq!(
            said(&found),
            [
                "public RSA-1024 public key ",
                "private RSA-1024 private key none"
            ]
        );
        let numbers = [
            vec![0; 4],
            sized(4, &number(128)),
            sized(4, &number(128)),
            sized(4, &number(20)),
            sized(4, &number(128)),
            sized(4, &number(20)),
        ]
        .concat();
        let dsa = scan("old", &ssh_com_file(kind, "none", &string(&numbers)));
        assert_eq!(
            said(&dsa),
            [
                "public DSA-1024 public key ",
                "private DSA-1024 private key none"
            ]
        );
        // Damaged: said as read in part, and no key is made up.
        let text = String::from_utf8(rsa.clone())
            .unwrap()
            .replace("P2/56", "AAAAA");
        let damaged = scan("id_rsa_1024_a", text.as_bytes());
        assert!(damaged.assets.is_empty() && damaged.partly_read);
    }

    #[test]
    fn keys_of_microsoft_are_read() {
        let found = scan("code.pvk", &pvk_file(0, &rsa_pair(0x2400)));
        assert_eq!(
            said(&found),
            [
                "public RSA-1024 public key ",
                "private RSA-1024 private key none"
            ]
        );
        let sealed = scan("code.pvk", &pvk_file(1, &rsa_pair(0xA400)));
        assert_eq!(said(&sealed), ["private RSA private key password"]);
        assert_eq!(algorithms(&sealed), ["EVP_BytesToKey-SHA-1", "RC4", "RSA"]);
        let pair = scan("code.snk", &rsa_pair(0x2400));
        assert_eq!(
            said(&pair),
            [
                "public RSA-1024 public key ",
                "private RSA-1024 private key none"
            ]
        );
        let rest: [&[u8]; 2] = [&[1, 0, 1, 0], &turned(128)];
        let public = microsoft(6, 0x2400, b"RSA1", &rest);
        let mut file = vec![0, 0x24, 0, 0, 4, 0x80, 0, 0];
        file.extend(u32::try_from(public.len()).unwrap().to_le_bytes());
        file.extend_from_slice(&public);
        let half = scan("public.snk", &file);
        assert_eq!(said(&half), ["public RSA-1024 public key "]);
        assert!(half.assets.iter().any(|a| a
            .properties
            .get("strongName.hash")
            .map(String::as_str)
            == Some("SHA-1")));
        let dsa: [&[u8]; 3] = [&turned(128), &turned(20), &[0x33; 300]];
        let dss = scan(
            "old.pvk",
            &pvk_file(0, &microsoft(7, 0x2200, b"DSS2", &dsa)),
        );
        assert_eq!(said(&dss), ["private DSA-1024 private key none"]);
        // A blob that is cut short is no key.
        assert!(scan("code.snk", &rsa_pair(0x2400)[..100]).assets.is_empty());
    }
}
