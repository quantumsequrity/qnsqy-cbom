//! SSH keys: OpenSSH public keys (key files, `authorized_keys`,
//! `known_hosts`), SSH certificates, RFC 4716 public keys, OpenSSH private
//! keys, and PuTTY keys; and the signatures of `ssh-keygen -Y sign`.
//!
//! A public key is identified by the same `SubjectPublicKeyInfo` a
//! certificate would carry for it, so an SSH key and a PEM or X.509 copy of
//! the same key are one asset.

use super::keys::{self, Encryption, KeyFacts, KeyProtection};
use super::{oldkeys, times, withheld, x509, Ctx};
use crate::error::Result;
use crate::fsio::FileView;
use crate::knowledge::{names, ssh_names};
use crate::model::inventory::{MARKED_REVOKED, PAST_ITS_EXPIRY_TIME, STATE_REASON};
use crate::model::{
    AlgorithmSpec, Asset, AssetKind, Basis, Curve, Family, Fingerprint, Found, Function, HashAlg,
    KeyState, MaterialAsset, MaterialType, Occurrence, Related,
};
use crate::parse::pem::{self, PemBlock};
use crate::parse::{be_u32, looks_like_text, sha256_hex, shown};
use base64::engine::general_purpose::STANDARD_NO_PAD;
use base64::Engine;
use sha2::{Digest, Sha256};
use std::collections::HashSet;

/// The `kind` of the entry of an SSH certificate.
pub(crate) const SSH_CERTIFICATE: &str = "ssh-certificate";

/// What this reader looks for, for the `rules` listing.
pub const ABOUT: &str = "SSH keys: OpenSSH public keys (key files, authorized_keys, \
     known_hosts), SSH certificates, RFC 4716 public keys, PuTTY keys, the protection of \
     OpenSSH and PuTTY private keys, and signatures of ssh-keygen and Git (SSH SIGNATURE)";

const OID_ED25519: &str = "1.3.101.112";
const OID_ED448: &str = "1.3.101.113";

/// A reader over the SSH wire encoding (RFC 4251, section 5).
struct Wire<'a>(&'a [u8]);

impl<'a> Wire<'a> {
    fn u32(&mut self) -> Option<u32> {
        let value = be_u32(self.0)?;
        self.0 = self.0.get(4..)?;
        Some(value)
    }

    fn u64(&mut self) -> Option<u64> {
        let hi = u64::from(self.u32()?);
        let lo = u64::from(self.u32()?);
        Some((hi << 32) | lo)
    }

    fn string(&mut self) -> Option<&'a [u8]> {
        let len = usize::try_from(self.u32()?).ok()?;
        let value = self.0.get(..len)?;
        self.0 = self.0.get(len..)?;
        Some(value)
    }
}

/// What a public key blob holds.
#[derive(Debug, Clone)]
pub struct SshKey {
    /// The key
    pub facts: KeyFacts,
    /// The key type name as written (`ssh-ed25519`)
    pub key_type: String,
    /// The conventional fingerprint (`SHA256:` and base64 without padding)
    pub fingerprint: String,
    /// For a certificate: the end of its validity in seconds since 1970
    /// (`u64::MAX` means no end)
    pub valid_before: Option<u64>,
    /// Whether the blob is an SSH certificate
    pub certificate: bool,
    /// What the certificate itself states, where its key was read
    issued: Option<Issued>,
}

/// What an SSH certificate states beside its key (PROTOCOL.certkeys of
/// OpenSSH). A field is empty where the certificate ends before it.
#[derive(Debug, Clone, Default)]
struct Issued {
    /// SHA-256 over the whole certificate
    sha256: String,
    /// Whom it is for: 1 a user, 2 a host
    kind: Option<u32>,
    /// From when on it holds, and up to when, in seconds since 1970
    valid_after: Option<u64>,
    valid_before: Option<u64>,
    /// The key that signed it
    signer: Option<Vec<u8>>,
    /// The name of the algorithm of that signature
    signature: Option<String>,
}

/// The end of a certificate that has none (`ssh-keygen -V always:forever`).
const FOREVER: u64 = u64::MAX;

impl Issued {
    /// Read the fields behind the key.
    fn read(blob: &[u8], wire: &mut Wire<'_>) -> Self {
        let mut issued = Self {
            sha256: sha256_hex(blob),
            ..Self::default()
        };
        // Up to where the certificate goes, its fields count.
        let _whole = issued.fields(wire);
        issued
    }

    fn fields(&mut self, wire: &mut Wire<'_>) -> Option<()> {
        let _serial = wire.u64()?;
        self.kind = Some(wire.u32()?);
        let _key_id = wire.string()?;
        let _principals = wire.string()?;
        self.valid_after = Some(wire.u64()?);
        self.valid_before = Some(wire.u64()?);
        let _critical_options = wire.string()?;
        let _extensions = wire.string()?;
        let _reserved = wire.string()?;
        self.signer = Some(wire.string()?.to_vec());
        let name = Wire(wire.string()?).string()?;
        self.signature = Some(shown(&String::from_utf8_lossy(name), 64));
        Some(())
    }

    /// The state at the time of the scan, and why: "valid after <= current
    /// time < valid before" (PROTOCOL.certkeys).
    fn state(&self, now: i64) -> Option<(KeyState, Option<&'static str>)> {
        // Before 1970 nothing holds that states a time.
        let now = u64::try_from(now).unwrap_or(0);
        let (after, before) = (self.valid_after?, self.valid_before?);
        Some(if after >= before {
            (
                KeyState::Deactivated,
                Some("never valid: its time ends before it begins"),
            )
        } else if now < after {
            (
                KeyState::PreActivation,
                Some("not yet valid at the time of the scan"),
            )
        } else if now >= before {
            (
                KeyState::Deactivated,
                Some("expired at the time of the scan"),
            )
        } else {
            (KeyState::Active, None)
        })
    }

    /// Add the certificate, the algorithm that it is signed with and the key
    /// that signed it. The key in the certificate is an entry of its own: it
    /// can be in use without this certificate, or with a later one.
    fn emit(&self, key_ref: &str, now: i64, occurrence: &Occurrence, out: &mut Found) {
        let whom = match self.kind {
            Some(1) => "user".to_string(),
            Some(2) => "host".to_string(),
            Some(other) => format!("type {other}, which is not known"),
            None => String::new(),
        };
        let what = match self.kind {
            Some(1) => "SSH certificate of a user",
            Some(2) => "SSH certificate of a host",
            _ => "SSH certificate",
        };
        let state = self.state(now);
        let mut note = what.to_string();
        if let Some(why) = state.and_then(|(_, why)| why) {
            note.push_str(", ");
            note.push_str(why);
        }
        let place = |note: String| occurrence.clone().context(note);
        let own_place = place(note);
        let signature = self.signature.as_deref().map(|name| {
            let named = name.strip_prefix("webauthn-").unwrap_or(name);
            let (spec, basis) = match ssh_names::key_algorithm(named) {
                Some(spec) => (spec, Basis::Read),
                None => (
                    AlgorithmSpec::unknown(format!("SSH signature algorithm {name}")),
                    Basis::Assumed,
                ),
            };
            keys::emit_algorithm(out, &spec, basis, &own_place, &[Function::Sign], None)
        });
        let signer = self.signer.as_deref().map(|blob| {
            let mut facts = public_blob(blob).map_or_else(|| unread_key(blob), |key| key.facts);
            facts.notes.push((
                "key.usedForConfidentiality".to_string(),
                "false".to_string(),
            ));
            let place = place("SSH public key that signed the certificate".to_string());
            keys::emit_public_key(out, &facts, "OpenSSH certificate", &place)
        });
        let bom_ref = format!(
            "crypto/ssh-certificate/{}",
            self.sha256.get(..32).unwrap_or(&self.sha256)
        );
        let mut material = MaterialAsset::new(MaterialType::Other);
        material.format = Some("OpenSSH certificate".to_string());
        material.fingerprint = Some(Fingerprint {
            alg: "SHA-256",
            hex: self.sha256.clone(),
        });
        // A number that is no date stands in the properties alone.
        let date = |time: Option<u64>| {
            let time = i64::try_from(time?).ok()?;
            x509::rfc3339(time)
        };
        material.activated = date(self.valid_after.filter(|after| *after > 0));
        material.expires = date(self.valid_before);
        material.state = state.map(|(state, _)| state);
        material.algorithm = signature.clone();
        material.related.push(Related::new("publicKey", key_ref));
        let mut used = vec![key_ref.to_string()];
        if let Some(reference) = signature {
            material.related.push(Related::new("algorithm", &reference));
            used.push(reference);
        }
        if let Some(reference) = signer {
            material.related.push(Related::new("issuerKey", &reference));
            used.push(reference);
        }
        let cut = self.signature.is_none();
        let file = occurrence.location.rsplit('/').next().unwrap_or_default();
        let mut asset = Asset::new(
            bom_ref.clone(),
            format!("SSH certificate: {file}"),
            AssetKind::Material(Box::new(material)),
            Basis::Read,
            own_place,
        )
        .with("kind", SSH_CERTIFICATE)
        .described("A certificate of OpenSSH: a key, whom it is for and how long, signed.");
        let time = |time: Option<u64>| time.map(|time| time.to_string());
        for (name, value) in [
            (
                "ssh.certificate.type",
                Some(whom).filter(|whom| !whom.is_empty()),
            ),
            ("ssh.certificate.validAfterUnix", time(self.valid_after)),
            (
                "ssh.certificate.validBeforeUnix",
                if self.valid_before == Some(FOREVER) {
                    Some("forever".to_string())
                } else {
                    time(self.valid_before)
                },
            ),
            (
                STATE_REASON,
                state.and_then(|(_, why)| why).map(str::to_string),
            ),
            ("read", cut.then(|| "false".to_string())),
            (
                "read.reason",
                cut.then(|| "the SSH certificate is cut off or damaged behind its key".to_string()),
            ),
        ] {
            if let Some(value) = value {
                asset = asset.with(name, value);
            }
        }
        out.partly_read |= cut;
        out.add(asset);
        for reference in used {
            out.uses(&bom_ref, &reference);
        }
    }
}

/// The SSH fingerprint of a key blob.
fn fingerprint(blob: &[u8]) -> String {
    format!("SHA256:{}", STANDARD_NO_PAD.encode(Sha256::digest(blob)))
}

/// The key fields that follow the type name (and, in a certificate, the
/// nonce).
fn key_fields(base_type: &str, wire: &mut Wire<'_>) -> Option<KeyFacts> {
    match base_type {
        "ssh-rsa" => {
            let e = wire.string()?;
            let n = wire.string()?;
            keys::rsa_from_magnitudes(n, e)
        }
        "ssh-dss" => {
            let p = wire.string()?;
            let _q = wire.string()?;
            let _g = wire.string()?;
            let _y = wire.string()?;
            let digits = p.iter().skip_while(|b| **b == 0).count();
            let top = p.iter().find(|b| **b != 0).copied().unwrap_or(0);
            let bits = u32::try_from(digits)
                .ok()?
                .checked_mul(8)?
                .checked_sub(top.leading_zeros())?;
            Some(keys::bare_facts(
                AlgorithmSpec::new(Family::Dsa).bits(bits),
                Basis::Read,
            ))
        }
        "ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp384" | "ecdsa-sha2-nistp521" => {
            let curve = match wire.string()? {
                b"nistp256" => Curve::P256,
                b"nistp384" => Curve::P384,
                b"nistp521" => Curve::P521,
                _ => return None,
            };
            let point = wire.string()?;
            Some(keys::ec_from_point(Family::Ecdsa, curve, point))
        }
        "ssh-ed25519" => {
            let public = wire.string()?;
            if public.len() != 32 {
                return None;
            }
            Some(keys::raw_public_key(
                AlgorithmSpec::new(Family::EdDsa).on(Curve::Ed25519),
                OID_ED25519,
                public,
            ))
        }
        "ssh-ed448" => {
            let public = wire.string()?;
            if public.len() != 57 {
                return None;
            }
            Some(keys::raw_public_key(
                AlgorithmSpec::new(Family::EdDsa).on(Curve::Ed448),
                OID_ED448,
                public,
            ))
        }
        // The public key of FIPS 204 as one string. Table 2 of the standard
        // gives its size: 1312, 1952 and 2592 bytes.
        "ssh-mldsa-44" | "ssh-mldsa-65" | "ssh-mldsa-87" => {
            let (set, oid, size) = match base_type {
                "ssh-mldsa-44" => ("ML-DSA-44", "2.16.840.1.101.3.4.3.17", 1312),
                "ssh-mldsa-65" => ("ML-DSA-65", "2.16.840.1.101.3.4.3.18", 1952),
                _ => ("ML-DSA-87", "2.16.840.1.101.3.4.3.19", 2592),
            };
            let public = wire.string().filter(|key| key.len() == size)?;
            Some(keys::raw_public_key(
                AlgorithmSpec::new(Family::MlDsa).set(set),
                oid,
                public,
            ))
        }
        // Two keys together. The name says which; the key as a whole is what
        // identifies it.
        "ssh-mldsa44-ed25519" | "ssh-mldsa87-p384" => {
            wire.string().filter(|key| !key.is_empty())?;
            Some(keys::bare_facts(
                ssh_names::key_algorithm(base_type)?,
                Basis::Read,
            ))
        }
        _ => None,
    }
}

/// What is said of a public key whose type is known and whose fields could
/// not be read.
fn unread_key(blob: &[u8]) -> KeyFacts {
    let spec = Wire(blob)
        .string()
        .and_then(|name| std::str::from_utf8(name).ok())
        .and_then(ssh_names::key_algorithm);
    let mut facts = match spec {
        // The type names the family. Nothing else of the key was read.
        Some(spec) => {
            let mut bare = AlgorithmSpec::new(spec.family);
            bare.curve = spec.curve;
            bare.label = spec.label;
            keys::bare_facts(bare, Basis::FamilyOnly)
        }
        None => keys::bare_facts(AlgorithmSpec::unknown("SSH public key"), Basis::Assumed),
    };
    facts.public_bytes = Some(blob.to_vec());
    facts.notes.push(("read".to_string(), "false".to_string()));
    facts.notes.push((
        "read.reason".to_string(),
        "the fields of the SSH public key could not be read".to_string(),
    ));
    facts
}

/// Read a public key blob (the base64 part of a public key line).
#[must_use]
pub fn public_blob(blob: &[u8]) -> Option<SshKey> {
    let mut wire = Wire(blob);
    let key_type = std::str::from_utf8(wire.string()?).ok()?.to_string();
    if key_type.is_empty() || key_type.len() > 64 || !key_type.is_ascii() {
        return None;
    }
    let security_key = key_type.starts_with("sk-");
    let stem = key_type.split('@').next().unwrap_or(&key_type);
    let certified = ssh_names::certified_type(stem);
    let certificate = certified.is_some() || key_type.contains("-cert-v0");
    let stem = certified.unwrap_or_else(|| stem.split("-cert-v0").next().unwrap_or(stem));
    let base_type = stem.strip_prefix("sk-").unwrap_or(stem);
    if certificate {
        let _nonce = wire.string()?;
    }
    let fields = key_fields(base_type, &mut wire);
    let key_known = fields.is_some();
    let mut facts = match fields {
        Some(facts) => facts,
        None => {
            if ssh_names::key_algorithm(&key_type).is_some() {
                // A known type whose fields could not be read.
                return None;
            }
            keys::bare_facts(
                AlgorithmSpec::unknown(format!("SSH key type {key_type}")),
                Basis::Read,
            )
        }
    };
    let mut issued = None;
    if certificate {
        if security_key {
            let _application = wire.string();
        }
        // Behind a key whose fields are not known nobody can say where the
        // next one begins. The format `-cert-v00` is not known here.
        if key_known && certified.is_some() {
            issued = Some(Issued::read(blob, &mut wire));
        }
        facts
            .notes
            .push(("ssh.certificate".to_string(), "true".to_string()));
    }
    if security_key {
        facts
            .notes
            .push(("ssh.securityKey".to_string(), "true".to_string()));
    }
    // A key whose public parts were not read into a standard encoding (a
    // DSA key, a type this tool does not know) is identified by its public
    // blob. Without that, every such key of one file would take the
    // identifier of the file and they would all be one asset.
    if facts.identity().is_none() {
        facts.public_bytes = Some(blob.to_vec());
    }
    let fp = fingerprint(blob);
    facts
        .notes
        .push(("ssh.keyType".to_string(), key_type.clone()));
    facts
        .notes
        .push(("ssh.fingerprint".to_string(), fp.clone()));
    Some(SshKey {
        facts,
        key_type,
        fingerprint: fp,
        valid_before: issued.as_ref().and_then(|issued| issued.valid_before),
        certificate,
        issued,
    })
}

/// The shortest base64 text that is taken for a key or the start of one.
const SHORTEST_KEY: usize = 20;
/// Up to this many bytes in front of a key are looked at for its options.
const LONGEST_OPTIONS: usize = 64 * 1024;

/// A public key in a line of text: `[options or hosts] <type> <base64>
/// [comment]`.
struct KeyInLine {
    /// The type, as the line and the key itself name it
    key_type: String,
    blob: Vec<u8>,
    /// What stands before the type. In a string of JSON several lines can
    /// stand in one: only the line of the key counts.
    before: String,
    /// Whether dots stand behind it, and a quote or a tag before it: the
    /// start of a key as an example
    example: bool,
}

/// The quotes of a line as sshd reads them (`sshkey_advance_past_options`):
/// a backslash before a quote takes away its meaning.
#[derive(Default)]
struct Quotes {
    /// Up to where the line was looked at
    at: usize,
    /// Behind the quote that is open there
    open: Option<usize>,
}

impl Quotes {
    fn read_to(&mut self, line: &str, end: usize) {
        let bytes = line.as_bytes();
        while self.at < end {
            match bytes.get(self.at) {
                Some(b'\\') if bytes.get(self.at + 1) == Some(&b'"') => self.at += 1,
                Some(b'"') => {
                    self.open = match self.open {
                        Some(_) => None,
                        None => Some(self.at + 1),
                    }
                }
                _ => {}
            }
            self.at += 1;
        }
    }
}

/// How many bytes of base64 a text begins with. Some writers of JSON put a
/// backslash before each `/`.
fn base64_run(text: &str) -> usize {
    let bytes = text.as_bytes();
    let mut length = 0usize;
    while let Some(byte) = bytes.get(length) {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=') {
            length += 1;
        } else if *byte == b'\\' && bytes.get(length + 1) == Some(&b'/') {
            length += 2;
        } else {
            break;
        }
    }
    length
}

/// The public keys of a line. The word before the base64 text ends in the
/// type that the key itself names, so a quote or a name may stand before it:
/// `public_key = "ssh-rsa AAAA..."`.
fn keys_in_line(line: &str) -> Vec<KeyInLine> {
    let mut keys = Vec::new();
    let mut quotes = Quotes::default();
    let mut from = 0usize;
    // The end of the key before this one.
    let mut behind = 0usize;
    while let Some(found) = line.get(from..).and_then(|rest| rest.find("AAAA")) {
        let at = from.saturating_add(found);
        let Some((head, rest)) = line.split_at_checked(at) else {
            break;
        };
        let length = base64_run(rest);
        from = at.saturating_add(length);
        let word = head.trim_end();
        if length < SHORTEST_KEY || word.len() == head.len() {
            continue;
        }
        let text = rest.get(..length).unwrap_or_default().replace('\\', "");
        let Some(blob) = pem::decode_base64_run(&text) else {
            continue;
        };
        let Some(key_type) = Wire(&blob)
            .string()
            .and_then(|name| std::str::from_utf8(name).ok())
            .filter(|name| !name.is_empty())
        else {
            continue;
        };
        let Some(before) = word.strip_suffix(key_type) else {
            continue;
        };
        // Behind a quote or a name only a known type counts.
        let whole = before.chars().next_back().is_none_or(char::is_whitespace);
        if !whole && ssh_names::key_algorithm(key_type).is_none() {
            continue;
        }
        quotes.read_to(line, before.len());
        let own = match quotes.open {
            Some(open) => {
                let text = before.get(open.max(behind)..).unwrap_or_default();
                let text = text.rsplit("\\n").next().unwrap_or_default();
                text.replace("\\\"", "\"")
            }
            None if before.len() <= LONGEST_OPTIONS => before.to_string(),
            None => before.get(behind..).unwrap_or_default().to_string(),
        };
        let dots = rest
            .get(length..)
            .is_some_and(|after| after.starts_with("...") || after.starts_with('\u{2026}'));
        keys.push(KeyInLine {
            key_type: key_type.to_string(),
            before: own,
            example: dots && (!whole || quotes.open.is_some()),
            blob: blob.to_vec(),
        });
        behind = from;
    }
    keys
}

/// The last word of a text. Blanks between quotes part no words.
fn last_word(text: &str) -> &str {
    let text = text.trim_end();
    let bytes = text.as_bytes();
    let (mut start, mut at, mut quoted) = (0usize, 0usize, false);
    while let Some(byte) = bytes.get(at) {
        match byte {
            b'\\' if bytes.get(at + 1) == Some(&b'"') => at += 1,
            b'"' => quoted = !quoted,
            b' ' | b'\t' if !quoted => start = at + 1,
            _ => {}
        }
        at += 1;
    }
    text.get(start..).unwrap_or_default()
}

/// The options of a line of `authorized_keys`: each name in small letters,
/// since "option keywords are case-insensitive", and its value without the
/// quotes (sshd(8), AUTHORIZED_KEYS FILE FORMAT).
fn options(word: &str) -> Vec<(String, String)> {
    let mut found = Vec::new();
    let mut rest = word;
    while !rest.is_empty() {
        let end = rest.find([',', '=']).unwrap_or(rest.len());
        let Some((name, after)) = rest.split_at_checked(end) else {
            break;
        };
        let mut value = String::new();
        rest = after;
        if let Some(quoted) = after.strip_prefix("=\"") {
            let mut signs = quoted.char_indices().peekable();
            let mut close = quoted.len();
            while let Some((at, sign)) = signs.next() {
                match sign {
                    '\\' if signs.peek().is_some_and(|(_, next)| *next == '"') => {
                        value.push('"');
                        signs.next();
                    }
                    '"' => {
                        close = at + 1;
                        break;
                    }
                    other => value.push(other),
                }
            }
            rest = quoted.get(close..).unwrap_or_default();
        } else if let Some(plain) = after.strip_prefix('=') {
            let end = plain.find(',').unwrap_or(plain.len());
            value.push_str(plain.get(..end).unwrap_or_default());
            rest = plain.get(end..).unwrap_or_default();
        }
        found.push((name.to_ascii_lowercase(), value));
        match rest.strip_prefix(',') {
            Some(next) => rest = next,
            None => break,
        }
    }
    found
}

/// The time of an `expiry-time`: `YYYYMMDD[Z]` or `YYYYMMDDHHMM[SS][Z]`, in
/// seconds since 1970 as if it was in UTC, and whether it is. Without the `Z`
/// it is in the time zone of the computer that reads the file (sshd(8);
/// `parse_absolute_time` of OpenSSH takes `UTC` for `Z` too).
fn expiry_time(text: &str) -> Option<(i64, bool)> {
    let upper = text.to_ascii_uppercase();
    let bare = upper
        .strip_suffix("UTC")
        .or_else(|| upper.strip_suffix('Z'));
    let digits = bare.unwrap_or(&upper);
    let rest = match digits.len() {
        8 => "000000",
        12 => "00",
        14 => "",
        _ => return None,
    };
    let seconds = times::of_digits(&format!("{digits}{rest}"))?;
    Some((seconds, bare.is_some()))
}

/// The rounds of bcrypt with which `ssh-keygen` locks a private key when its
/// option `-a` is not given (ssh-keygen(1)). Later versions take more. No
/// standard sets a limit, so fewer rounds are said and are no finding.
const BCRYPT_ROUNDS: u64 = 16;

/// What a line says of its key beside the key itself.
#[derive(Debug, Default, PartialEq, Eq)]
struct Said {
    /// The mark or the option that gives the key its part
    symbol: Option<&'static str>,
    /// Words for the note of the place
    words: Vec<String>,
    /// Why the key is out of use in this place
    ended: Option<&'static str>,
    /// Whether that holds for every host of the file
    everywhere: bool,
    /// Whether the key signs certificates
    certifies: bool,
    /// The names of the hosts that a line of `known_hosts` is for, without
    /// those that it leaves out (`!name`)
    hosts: Vec<String>,
    /// Whether it leaves out some
    but: bool,
}

/// A name of a host for a comparison: small and capital letters are the same,
/// but not in a hashed one.
fn host_name(host: &str) -> String {
    if host.starts_with('|') {
        host.to_string()
    } else {
        host.to_ascii_lowercase()
    }
}

/// The seconds by which the last time zone of a day lies behind UTC.
const LAST_ZONE: i64 = 12 * 3600;

/// Read the mark or the options in front of a key. Host names stand there in
/// `known_hosts`, and no options.
fn said(before: &str, known_hosts: bool, now: i64) -> Said {
    let mut said = Said::default();
    // The mark of a list or a quote is no part of the line.
    let line = before.trim_start_matches([' ', '\t', '-', '\'', '"']);
    let mut words = line.split_whitespace();
    if known_hosts {
        let list = line.split_whitespace().find(|word| !word.starts_with('@'));
        let (but, hosts): (Vec<&str>, Vec<&str>) = list
            .unwrap_or_default()
            .split(',')
            .filter(|host| !host.is_empty())
            .partition(|host| host.starts_with('!'));
        said.but = !but.is_empty();
        said.hosts = hosts.into_iter().map(host_name).collect();
    }
    match words.next() {
        Some("@revoked") => {
            said.symbol = Some("@revoked");
            said.words.push(MARKED_REVOKED.to_string());
            said.ended = Some(MARKED_REVOKED);
            let hosts = words.next().unwrap_or_default();
            said.everywhere = hosts.split(',').any(|host| host == "*") && !hosts.contains('!');
        }
        Some("@cert-authority") => {
            said.symbol = Some("@cert-authority");
            said.words.push("signs the certificates of hosts".into());
            said.certifies = true;
        }
        Some(_) if !known_hosts => {
            let mut end: Option<(i64, bool)> = None;
            for (name, value) in options(last_word(line)) {
                match name.as_str() {
                    "cert-authority" => {
                        said.symbol = Some("cert-authority");
                        said.words.push("signs the certificates of users".into());
                        said.certifies = true;
                    }
                    // Of several times the first one counts.
                    "expiry-time" => match expiry_time(&value) {
                        Some(time) => end = Some(end.map_or(time, |have| have.min(time))),
                        None => said
                            .words
                            .push("with an expiry-time that was not understood".into()),
                    },
                    _ => {}
                }
            }
            if let Some((seconds, utc)) = end {
                let time = x509::rfc3339(seconds).unwrap_or_default();
                said.words.push(if utc {
                    format!("accepted until {time}")
                } else {
                    let time = time.trim_end_matches('Z');
                    format!("accepted until {time} in the time zone of the system")
                });
                // Without a zone it is over when it is over in every zone.
                let last = if utc { seconds } else { seconds + LAST_ZONE };
                said.ended = (last < now).then_some(PAST_ITS_EXPIRY_TIME);
            }
        }
        _ => {}
    }
    said
}

fn emit_public(
    out: &mut Found,
    key: &SshKey,
    format: &str,
    now: i64,
    occurrence: &Occurrence,
) -> String {
    let bom_ref = keys::emit_public_key(out, &key.facts, format, occurrence);
    if let Some(end) = key.valid_before {
        if end != FOREVER {
            if let Some(asset) = out.assets.iter_mut().rev().find(|a| a.bom_ref == bom_ref) {
                asset.properties.insert(
                    "ssh.certificate.validBeforeUnix".to_string(),
                    end.to_string(),
                );
            }
        }
    }
    if let Some(issued) = &key.issued {
        issued.emit(&bom_ref, now, occurrence, out);
    }
    bom_ref
}

/// Read SSH public keys and PuTTY keys from a text file.
///
/// # Errors
///
/// When the file cannot be read.
pub fn read(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    let head = view.head();
    if !looks_like_text(head) {
        return Ok(());
    }
    let putty = head.starts_with(b"PuTTY-User-Key-File-");
    let named = matches!(
        view.name(),
        "authorized_keys" | "authorized_keys2" | "known_hosts" | "ssh_known_hosts"
    ) || view.ext() == "pub";
    let marked = |text: &[u8]| {
        (
            pem::find(text, b"---- BEGIN SSH2 PUBLIC KEY ----").is_some(),
            pem::find(text, b"AAAA").is_some(),
        )
    };
    let in_head = marked(head);
    let rel = view.rel().to_string();
    let name = view.name().to_string();
    let Some(data) = view.full(cx.limits.max_file_bytes)? else {
        out.partly_read |= putty || named || in_head.0 || in_head.1;
        return Ok(());
    };
    // A key may stand anywhere in a text, also far behind its start.
    let (rfc4716, key_lines) = marked(data);
    let rfc4716 = rfc4716 || named;
    if !putty && !rfc4716 && !key_lines {
        return Ok(());
    }
    let text = crate::parse::text(data);
    if putty {
        putty_key(&text, &rel, out);
        return Ok(());
    }
    if rfc4716 {
        rfc4716_keys(&text, &rel, cx.now_unix, out);
    }
    let format = match name.as_str() {
        "authorized_keys" | "authorized_keys2" => "OpenSSH authorized_keys",
        "known_hosts" | "ssh_known_hosts" => "OpenSSH known_hosts",
        _ => "OpenSSH public key",
    };
    let known_hosts = format == "OpenSSH known_hosts";
    // In these two files every line is a key, a comment or empty.
    let only_keys = (known_hosts || format == "OpenSSH authorized_keys") && !text.contains("----");
    // The keys that a line `@revoked *` takes out of use for every host.
    let mut revoked: HashSet<String> = HashSet::new();
    // Those that a line takes out of use for the hosts that it names, and the
    // hosts of the other lines, each with the place of its entry.
    let mut revoked_for: HashSet<(String, String)> = HashSet::new();
    let mut accepted_for: Vec<(usize, Vec<String>)> = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if index >= cx.limits.text_max_lines {
            out.partly_read = true;
            break;
        }
        let trimmed = line.trim_start_matches('\u{feff}').trim_start();
        if trimmed.starts_with('#') {
            continue;
        }
        let keys = keys_in_line(trimmed);
        // A line of a `.pub` file that begins with a type and holds no key of
        // it: cut off, or a key of another type, which OpenSSH refuses.
        let named = name.ends_with(".pub")
            && trimmed
                .split_once(' ')
                .is_some_and(|(kind, _)| ssh_names::key_algorithm(kind).is_some());
        if keys.is_empty() && (only_keys || named) && !trimmed.is_empty() {
            // The long numbers of a key of SSH version 1 have their own reader.
            out.partly_read |= !oldkeys::has_long_number(trimmed.as_bytes());
        }
        let line_no = u32::try_from(index + 1).unwrap_or(u32::MAX);
        for key in keys {
            let read = public_blob(&key.blob);
            // The line names the type and the key repeats it: this is an SSH
            // key, also when it was not read.
            if read.is_none() && (key.example || ssh_names::key_algorithm(&key.key_type).is_none())
            {
                continue;
            }
            let said = said(&key.before, known_hosts, cx.now_unix);
            let what = match &read {
                Some(read) if read.certificate => "SSH certificate",
                _ => "SSH public key",
            };
            let mut note = format!("{what} ({})", shown(&key.key_type, 64));
            for words in &said.words {
                note.push_str(", ");
                note.push_str(words);
            }
            let mut place = Occurrence::at(&rel).line(line_no).context(note);
            if let Some(symbol) = said.symbol {
                place = place.symbol(symbol);
            }
            let reference = match read {
                Some(mut read) => {
                    if said.certifies {
                        read.facts.notes.push((
                            "key.usedForConfidentiality".to_string(),
                            "false".to_string(),
                        ));
                    }
                    emit_public(out, &read, format, cx.now_unix, &place)
                }
                None => keys::emit_public_key(out, &unread_key(&key.blob), format, &place),
            };
            if let Some(reason) = said.ended {
                let mut entries = out.assets.iter_mut().rev();
                if let Some(entry) = entries.find(|a| a.bom_ref == reference) {
                    times::withdraw(entry, KeyState::Deactivated, reason);
                }
            }
            if said.everywhere {
                revoked.insert(reference);
            } else if said.ended.is_none() {
                let entry = out.assets.iter().rposition(|a| a.bom_ref == reference);
                accepted_for.extend(entry.map(|entry| (entry, said.hosts)));
            } else if !said.but {
                let hosts = said.hosts.into_iter();
                revoked_for.extend(hosts.map(|host| (reference.clone(), host)));
            }
        }
    }
    // "never accepted for authentication or as certification authorities"
    // (sshd(8)), whatever other lines of the file have the key.
    if !revoked.is_empty() {
        for entry in &mut out.assets {
            if revoked.contains(&entry.bom_ref) {
                times::withdraw(entry, KeyState::Deactivated, MARKED_REVOKED);
            }
        }
    }
    // A key that is revoked for a host is refused there, also when another
    // line accepts it (`check_key_not_revoked` in `hostfile.c` of OpenSSH).
    // So a line is out of use when each of its hosts stands in such a line.
    if !revoked_for.is_empty() {
        for (place, hosts) in accepted_for {
            let Some(entry) = out.assets.get_mut(place) else {
                continue;
            };
            let mut hosts = hosts.into_iter().map(|host| (entry.bom_ref.clone(), host));
            if hosts.len() > 0 && hosts.all(|pair| revoked_for.contains(&pair)) {
                times::withdraw(entry, KeyState::Deactivated, MARKED_REVOKED);
            }
        }
    }
    Ok(())
}

/// RFC 4716 public keys: base64 between `---- BEGIN SSH2 PUBLIC KEY ----`
/// and `---- END SSH2 PUBLIC KEY ----`, after optional header lines.
fn rfc4716_keys(text: &str, rel: &str, now: i64, out: &mut Found) {
    let mut body: Option<(u32, String)> = None;
    let mut continued = false;
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        let line_no = u32::try_from(index + 1).unwrap_or(u32::MAX);
        if line == "---- BEGIN SSH2 PUBLIC KEY ----" {
            body = Some((line_no, String::new()));
            continued = false;
            continue;
        }
        if line == "---- END SSH2 PUBLIC KEY ----" {
            if let Some((start, b64)) = body.take() {
                let blob = pem::decode_base64(&b64).unwrap_or_default();
                if let Some(key) = public_blob(&blob) {
                    let occurrence = Occurrence::at(rel)
                        .line(start)
                        .context(format!("SSH public key, RFC 4716 ({})", key.key_type));
                    emit_public(out, &key, "RFC 4716 SSH public key", now, &occurrence);
                } else {
                    let occurrence = Occurrence::at(rel)
                        .line(start)
                        .context("SSH public key, RFC 4716".to_string());
                    let mut facts = unread_key(&blob);
                    if blob.is_empty() {
                        facts.public_bytes = None;
                    }
                    keys::emit_public_key(out, &facts, "RFC 4716 SSH public key", &occurrence);
                }
            }
            continue;
        }
        if let Some((_, b64)) = body.as_mut() {
            // Header lines have a colon; a header value may continue on the
            // next line after a backslash.
            if continued || line.contains(':') {
                continued = line.ends_with('\\');
                continue;
            }
            if b64.len() < 64 * 1024 {
                b64.push_str(line);
            }
        }
    }
    // A block without its end line.
    out.partly_read |= body.is_some();
}

/// An OpenSSH private key (`-----BEGIN OPENSSH PRIVATE KEY-----`).
///
/// The file states the cipher and the key derivation in the clear, and holds
/// the public key in the clear even when the private part is encrypted.
pub fn openssh_private_key(block: &PemBlock, occurrence: &Occurrence, out: &mut Found) {
    const MAGIC: &[u8] = b"openssh-key-v1\0";
    let parsed = (|| {
        let rest = block.data.strip_prefix(MAGIC)?;
        let mut wire = Wire(rest);
        let cipher = std::str::from_utf8(wire.string()?).ok()?.to_string();
        let kdf = std::str::from_utf8(wire.string()?).ok()?.to_string();
        let kdf_options = wire.string()?;
        let count = wire.u32()?;
        if count == 0 || count > 16 {
            return None;
        }
        let mut publics = Vec::new();
        for _ in 0..count {
            publics.push(wire.string()?);
        }
        let private_section = wire.string()?;
        Some((cipher, kdf, kdf_options, publics, private_section))
    })();
    let Some((cipher, kdf, kdf_options, publics, private_section)) = parsed else {
        let spec = AlgorithmSpec::unknown("OpenSSH key, type undetermined");
        let mut facts = keys::bare_facts(spec, Basis::Assumed);
        facts.notes.push(("read".to_string(), "false".to_string()));
        facts.notes.push((
            "read.reason".into(),
            "OpenSSH key header or contents could not be read".into(),
        ));
        keys::emit_private_key(
            out,
            &facts,
            "OpenSSH",
            KeyProtection::NotRead,
            &block.data,
            occurrence,
        );
        return;
    };
    let protection = if cipher == "none" {
        None
    } else {
        let mut enc = Encryption {
            cipher: ssh_names::cipher(&cipher),
            ..Encryption::default()
        };
        if enc.cipher.is_none() {
            enc.cipher = Some(AlgorithmSpec::unknown(format!(
                "SSH cipher {}",
                withheld::name_only(&cipher).unwrap_or(withheld::NOT_SHOWN)
            )));
        }
        if kdf == "bcrypt" {
            enc.kdf = Some(AlgorithmSpec::new(Family::BcryptPbkdf));
            let mut options = Wire(kdf_options);
            let _salt = options.string();
            enc.iterations = options.u32().map(u64::from);
            match enc.iterations {
                Some(rounds) if rounds < BCRYPT_ROUNDS => enc.notes.push((
                    "kdf.note".to_string(),
                    format!(
                        "fewer rounds than ssh-keygen uses by default ({BCRYPT_ROUNDS}, in later \
                         versions more)"
                    ),
                )),
                Some(_) => {}
                None => enc.notes.push((
                    "kdf.notRecognised".to_string(),
                    "the rounds of bcrypt-pbkdf".to_string(),
                )),
            }
        } else {
            enc.kdf = Some(AlgorithmSpec::unknown(format!(
                "SSH key derivation {}",
                withheld::name_only(&kdf).unwrap_or(withheld::NOT_SHOWN)
            )));
        }
        Some(enc)
    };
    for blob in publics {
        let key = public_blob(blob);
        let facts = match &key {
            Some(k) => k.facts.clone(),
            None => {
                // The type of the key may still be read, as the label of a
                // PEM block is. The key itself was not, and it is said.
                let mut facts = unread_key(blob);
                facts.public_bytes = None;
                if facts.spec.family == Family::Unknown {
                    facts.spec = AlgorithmSpec::unknown("OpenSSH key, type undetermined");
                } else {
                    facts
                        .notes
                        .push(("key.familyFromLabel".to_string(), "true".to_string()));
                }
                facts
            }
        };
        let how = match &protection {
            Some(enc) => KeyProtection::Password(enc),
            None => KeyProtection::Clear,
        };
        keys::emit_private_key(out, &facts, "OpenSSH", how, private_section, occurrence);
    }
}

/// A signature of `ssh-keygen -Y sign` (`-----BEGIN SSH SIGNATURE-----`),
/// which Git makes too: `PROTOCOL.sshsig` of OpenSSH. It holds the public key
/// that checks it, or an SSH certificate with that key. Returns false when it
/// could not be read.
pub fn signature(block: &PemBlock, now: i64, occurrence: &Occurrence, out: &mut Found) -> bool {
    const FORMAT: &str = "OpenSSH signature";
    let parsed = (|| {
        let mut wire = Wire(block.data.strip_prefix(b"SSHSIG")?);
        // "Verifiers MUST reject signatures with versions greater than those
        // they support."
        if wire.u32()? != 1 {
            return None;
        }
        let key = wire.string()?;
        let _namespace = wire.string()?;
        let _reserved = wire.string()?;
        let hash = std::str::from_utf8(wire.string()?).ok()?;
        let mut made = Wire(wire.string()?);
        let algorithm = std::str::from_utf8(made.string()?).ok()?;
        made.string()?;
        Some((key, hash, algorithm))
    })();
    let Some((key, hash, algorithm)) = parsed else {
        return false;
    };
    match public_blob(key) {
        Some(key) => emit_public(out, &key, FORMAT, now, occurrence),
        None => keys::emit_public_key(out, &unread_key(key), FORMAT, occurrence),
    };
    let spec = ssh_names::key_algorithm(algorithm).unwrap_or_else(|| {
        let name = shown(algorithm, 64);
        AlgorithmSpec::unknown(format!("SSH signature algorithm {name}"))
    });
    let what = ("SSH signature", FORMAT);
    let made = keys::emit_signature(out, (&spec, None), what, occurrence);
    let hash = match names::digest(hash) {
        Some(hash) => hash.spec(),
        None => AlgorithmSpec::unknown(format!("hash of an SSH signature {}", shown(hash, 64))),
    };
    let place = occurrence
        .clone()
        .context("SSH signature, hash of the data");
    keys::emit_hash_under(out, &made, (&hash, None), &place);
    true
}

/// A PuTTY private key file (`PuTTY-User-Key-File-2` or `-3`).
fn putty_key(text: &str, rel: &str, out: &mut Found) {
    let mut version = 0u32;
    let mut key_type = String::new();
    let mut encryption = String::new();
    let mut kdf = String::new();
    let mut passes: Option<u64> = None;
    let mut memory: Option<u64> = None;
    let mut lanes: Option<u64> = None;
    let mut public_b64 = String::new();
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match name.trim() {
            "PuTTY-User-Key-File-2" => {
                version = 2;
                key_type = value.to_string();
            }
            "PuTTY-User-Key-File-3" => {
                version = 3;
                key_type = value.to_string();
            }
            "PuTTY-User-Key-File-1" => {
                version = 1;
                key_type = value.to_string();
            }
            "Encryption" => encryption = value.to_string(),
            "Key-Derivation" => kdf = value.to_string(),
            "Argon2-Passes" => passes = value.parse().ok(),
            "Argon2-Memory" => memory = value.parse().ok(),
            "Argon2-Parallelism" => lanes = value.parse().ok(),
            "Public-Lines" => {
                let public_lines = value.parse::<usize>().unwrap_or(0).min(4096);
                for _ in 0..public_lines {
                    match lines.next() {
                        Some(l) => public_b64.push_str(l.trim()),
                        None => break,
                    }
                }
            }
            _ => {}
        }
    }
    // In a file without its line ends the whole key stands behind the type.
    if !key_type.is_empty() && withheld::name_only(&key_type).is_none() {
        key_type = withheld::NOT_SHOWN.to_string();
    }
    let occurrence = Occurrence::at(rel).line(1).context(format!(
        "PuTTY private key, format version {version} ({key_type})"
    ));
    let key = pem::decode_base64(&public_b64).and_then(|blob| public_blob(&blob));
    let mut facts = match key {
        Some(k) => k.facts,
        None => {
            let mut facts = match ssh_names::key_algorithm(&key_type) {
                // The header names the family; the key body was not read.
                Some(spec) => {
                    let mut bare = AlgorithmSpec::new(spec.family);
                    bare.curve = spec.curve;
                    bare.label = spec.label;
                    let mut facts = keys::bare_facts(bare, Basis::FamilyOnly);
                    facts
                        .notes
                        .push(("key.familyFromLabel".to_string(), "true".to_string()));
                    facts
                }
                None => {
                    let label = if key_type.is_empty() {
                        "PuTTY key".to_string()
                    } else {
                        format!("PuTTY key type {key_type}")
                    };
                    keys::bare_facts(AlgorithmSpec::unknown(label), Basis::Assumed)
                }
            };
            facts.notes.push(("read".to_string(), "false".to_string()));
            facts.notes.push((
                "read.reason".to_string(),
                "the public key in the PuTTY file could not be read".to_string(),
            ));
            facts
        }
    };
    facts
        .notes
        .push(("putty.formatVersion".to_string(), version.to_string()));
    let protection = if encryption.is_empty() || encryption == "none" {
        None
    } else {
        let mut enc = Encryption {
            cipher: ssh_names::cipher(&encryption),
            ..Encryption::default()
        };
        if enc.cipher.is_none() {
            enc.cipher = Some(AlgorithmSpec::unknown(format!(
                "SSH cipher {}",
                withheld::name_only(&encryption).unwrap_or(withheld::NOT_SHOWN)
            )));
        }
        if version >= 3 {
            if matches!(kdf.as_str(), "Argon2id" | "Argon2i" | "Argon2d") {
                enc.kdf = Some(AlgorithmSpec::new(Family::Argon2).set(&kdf));
                for (name, cost) in [
                    ("kdf.passes", passes),
                    ("kdf.memoryKiB", memory),
                    ("kdf.parallelism", lanes),
                ] {
                    if let Some(cost) = cost {
                        enc.notes.push((name.to_string(), cost.to_string()));
                    }
                }
            } else {
                enc.kdf = Some(AlgorithmSpec::unknown(if kdf.is_empty() {
                    "PuTTY key derivation that the file does not name".to_string()
                } else {
                    let kdf = withheld::name_only(&kdf).unwrap_or(withheld::NOT_SHOWN);
                    format!("PuTTY key derivation {kdf}")
                }));
            }
        } else {
            // Versions 1 and 2 derive the cipher key from two SHA-1 hashes
            // of the passphrase, with no salt and no stretching.
            enc.kdf = Some(AlgorithmSpec::new(Family::EvpBytesToKey).with_digest(HashAlg::Sha1));
            enc.iterations = Some(1);
            enc.notes.push((
                "kdf.note".to_string(),
                "PuTTY format 2: SHA-1 of the passphrase, no salt, no stretching".to_string(),
            ));
        }
        Some(enc)
    };
    // The in-memory equality mark can recognise copies even without a public key.
    let how = match &protection {
        Some(enc) => KeyProtection::Password(enc),
        None if version == 0 => KeyProtection::NotRead,
        None => KeyProtection::Clear,
    };
    keys::emit_private_key(out, &facts, "PuTTY", how, text.as_bytes(), &occurrence);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Inventory;
    use base64::engine::general_purpose::STANDARD;

    fn s(bytes: &[u8]) -> Vec<u8> {
        let mut out = u32::try_from(bytes.len()).unwrap().to_be_bytes().to_vec();
        out.extend_from_slice(bytes);
        out
    }

    fn rsa_blob(modulus_bytes: usize) -> Vec<u8> {
        let mut n = vec![0x00, 0xc5];
        n.extend(std::iter::repeat_n(0x5a, modulus_bytes - 1));
        [s(b"ssh-rsa"), s(&[0x01, 0x00, 0x01]), s(&n)].concat()
    }

    fn ed25519_blob() -> Vec<u8> {
        [s(b"ssh-ed25519"), s(&[0x33; 32])].concat()
    }

    fn ecdsa_blob() -> Vec<u8> {
        let point = crate::parse::ecpoint::sample::point(crate::model::Curve::P256, 0x11);
        [s(b"ecdsa-sha2-nistp256"), s(b"nistp256"), s(&point)].concat()
    }

    fn dss_blob(fill: u8, modulus_bytes: usize) -> Vec<u8> {
        let mut p = vec![0x00, 0xc5];
        p.extend(std::iter::repeat_n(fill, modulus_bytes - 1));
        [
            s(b"ssh-dss"),
            s(&p),
            s(&[fill; 20]),
            s(&[fill; 8]),
            s(&[fill; 8]),
        ]
        .concat()
    }

    fn scan(name: &str, text: &str) -> Found {
        let limits = crate::limits::Limits::default();
        let cx = Ctx {
            limits: &limits,
            now_unix: 1_800_000_000,
        };
        let mut view = FileView::from_bytes(name, text.as_bytes().to_vec(), &limits);
        let mut found = Found::new();
        read(&mut view, &cx, &mut found).unwrap();
        found
    }

    /// The first key of a line: its type and its bytes.
    fn public_key_line(line: &str) -> Option<(String, Vec<u8>)> {
        let key = keys_in_line(line).into_iter().next()?;
        Some((key.key_type, key.blob))
    }

    /// `ssh-ed25519` and the base64 text of a key made of one filler byte.
    fn ed25519_line(fill: u8) -> String {
        let blob = [s(b"ssh-ed25519"), s(&[fill; 32])].concat();
        format!("ssh-ed25519 {}", STANDARD.encode(blob))
    }

    /// Every public key of a file with its line: the symbol and the note of
    /// the place, the state of the key and the reason for it.
    fn places(found: &Found) -> Vec<(u32, String)> {
        let mut out = Vec::new();
        for asset in &found.assets {
            let AssetKind::Material(key) = &asset.kind else {
                continue;
            };
            let place = &asset.occurrences[0];
            let state = key.state.map_or("no state", KeyState::as_str);
            let reason = asset.properties.get("key.state.reason");
            out.push((
                place.line.unwrap(),
                format!(
                    "{} | {} | {} | {state} | {}",
                    asset.name,
                    place.symbol.as_deref().unwrap_or("-"),
                    place.context.as_deref().unwrap_or("-"),
                    reason.map_or("-", String::as_str)
                ),
            ));
        }
        out
    }

    /// The files of one scan put together and judged: each public key with its
    /// state, and its findings.
    fn judged(files: &[(&str, String)]) -> Vec<(String, Option<KeyState>, Vec<String>)> {
        let mut inventory = crate::model::Inventory::new(10);
        for (name, text) in files {
            inventory.absorb(scan(name, text));
        }
        inventory.finish();
        crate::assess::assess(&mut inventory);
        inventory
            .assets()
            .filter_map(|asset| {
                let AssetKind::Material(key) = &asset.kind else {
                    return None;
                };
                let findings = inventory
                    .findings
                    .iter()
                    .filter(|found| found.asset == asset.bom_ref)
                    .map(|found| format!("{}: {}", found.rule, found.message))
                    .collect();
                Some((
                    asset.properties["ssh.fingerprint"].clone(),
                    key.state,
                    findings,
                ))
            })
            .collect()
    }

    #[test]
    fn a_key_marked_as_revoked_is_out_of_use() {
        let [one, two, three, four] = [1, 2, 3, 4].map(ed25519_line);
        let text = format!(
            "# @revoked * {one}\n\
             @revoked * {one}\n\
             host.test {one}\n\
             @revoked old.test,10.0.0.1 {two}\n\
             @revoked\t!new.test,*\t{three}\n\
             @cert-authority *.test {four}\n\
             |1|c2FsdA==|aGFzaA== {four}\n\
             @revokedhost {four}\n"
        );
        let found = scan("known_hosts", &text);
        let key = "Ed25519 public key";
        let note = "SSH public key (ssh-ed25519)";
        assert_eq!(
            places(&found),
            [
                (2, format!("{key} | @revoked | {note}, marked @revoked | deactivated | marked @revoked")),
                // The mark for every host holds for the other line too.
                (3, format!("{key} | - | {note} | deactivated | marked @revoked")),
                (4, format!("{key} | @revoked | {note}, marked @revoked | deactivated | marked @revoked")),
                (5, format!("{key} | @revoked | {note}, marked @revoked | deactivated | marked @revoked")),
                (6, format!("{key} | @cert-authority | {note}, signs the certificates of hosts | no state | -")),
                (7, format!("{key} | - | {note} | no state | -")),
                (8, format!("{key} | - | {note} | no state | -")),
            ]
        );
        assert!(!found.partly_read);
    }

    /// The states of the lines of a `known_hosts`, one letter for each key: `x`
    /// for one that is out of use.
    fn states(text: &str) -> String {
        places(&scan("known_hosts", text))
            .iter()
            .map(|(_, said)| match said.contains("| deactivated |") {
                true => 'x',
                false => '-',
            })
            .collect()
    }

    #[test]
    fn a_key_that_is_revoked_for_a_host_is_out_of_use_in_the_other_line_for_it() {
        let [one, two] = [1, 2].map(ed25519_line);
        for (lines, expected) in [
            // The order of the lines does not decide.
            (format!("a.test {one}\n@revoked a.test {one}\n"), "xx"),
            (format!("@revoked a.test {one}\na.test {one}\n"), "xx"),
            (
                format!("A.test {one}\n@revoked\tb.test,a.TEST\t{one}\n"),
                "xx",
            ),
            (
                format!("@cert-authority *.test {one}\n@revoked *.test {one}\n"),
                "xx",
            ),
            // Two lines take it out of use for one host each.
            (
                format!("a.test,b.test {one}\n@revoked a.test {one}\n@revoked b.test {one}\n"),
                "xxx",
            ),
            (
                format!("|1|c2FsdA==|aGFzaA== {one}\n@revoked |1|c2FsdA==|aGFzaA== {one}\n"),
                "xx",
            ),
            // For another host, for one of two, in a remark, with a host left
            // out, and another key of the same host.
            (format!("a.test {one}\n@revoked b.test {one}\n"), "-x"),
            (
                format!("a.test,b.test {one}\n@revoked a.test {one}\n"),
                "-x",
            ),
            (format!("a.test {one}\n#@revoked a.test {one}\n"), "-"),
            (
                format!("a.test {one}\n@revoked a.test,!a.test {one}\n"),
                "-x",
            ),
            (format!("a.test {two}\n@revoked a.test {one}\n"), "-x"),
            (
                format!("|1|c2FsdA==|aGFzaA== {one}\n@revoked |1|c2FsdA==|AGFzaA== {one}\n"),
                "-x",
            ),
        ] {
            assert_eq!(states(&lines), expected, "{lines}");
        }
        // The line without the mark accepts it no more, so the key as a whole
        // has the state, and its finding says it.
        let judged = judged(&[(
            "known_hosts",
            format!("a.test {one}\n@revoked a.test {one}\n"),
        )]);
        assert_eq!(judged[0].1, Some(KeyState::Deactivated));
        assert!(judged[0].2[0].ends_with(" The key is out of use: marked @revoked."));
    }

    #[test]
    fn a_key_that_another_file_accepts_is_not_out_of_use_as_a_whole() {
        let line = ed25519_line(1);
        let print = public_blob(&public_key_line(&line).unwrap().1)
            .unwrap()
            .fingerprint;
        let revoked = ("known_hosts", format!("@revoked * {line}\n"));
        let other = ("ssh_known_hosts", format!("@revoked a.test {line}\n"));
        let accepted = ("id.pub", format!("{line} me@host\n"));
        let words = " The key is out of use: marked @revoked.";
        // The order of the files does not decide.
        for (files, state) in [
            (vec![&revoked], Some(KeyState::Deactivated)),
            (vec![&revoked, &other], Some(KeyState::Deactivated)),
            (vec![&revoked, &accepted], None),
            (vec![&accepted, &revoked], None),
            (vec![&revoked, &accepted, &other], None),
            (vec![&accepted], None),
        ] {
            let files: Vec<(&str, String)> = files.into_iter().cloned().collect();
            let judged = judged(&files);
            assert_eq!(judged.len(), 1);
            let (key, have, findings) = &judged[0];
            assert_eq!((key, *have), (&print, state), "{files:?}");
            // It stays listed, and its finding says the state.
            assert_eq!(findings.len(), 1);
            assert!(findings[0].starts_with("quantum/signature: Signatures rest on Ed25519"));
            assert_eq!(findings[0].ends_with(words), state.is_some());
        }
    }

    #[test]
    fn a_key_whose_expiry_time_is_over_is_out_of_use() {
        // The time of the scan is 2027-01-15T08:00:00Z.
        let over = "deactivated | past its expiry-time at the time of the scan";
        let open = "no state | -";
        let zone = "in the time zone of the system";
        for (options, words, state) in [
            (
                "expiry-time=\"20200101Z\"",
                ", accepted until 2020-01-01T00:00:00Z".into(),
                over,
            ),
            (
                "restrict,expiry-time=\"20200101\"",
                format!(", accepted until 2020-01-01T00:00:00 {zone}"),
                over,
            ),
            (
                "EXPIRY-TIME=\"202001012359\",no-pty",
                format!(", accepted until 2020-01-01T23:59:00 {zone}"),
                over,
            ),
            (
                "from=\"10.0.0.0/8,*.test\",expiry-time=\"20200101235958z\"",
                ", accepted until 2020-01-01T23:59:58Z".into(),
                over,
            ),
            (
                "expiry-time=\"20300101UTC\"",
                ", accepted until 2030-01-01T00:00:00Z".into(),
                open,
            ),
            // The first of two times counts, wherever it stands.
            (
                "expiry-time=\"20300101Z\",expiry-time=\"20200101Z\"",
                ", accepted until 2020-01-01T00:00:00Z".into(),
                over,
            ),
            (
                "expiry-time=\"20200101Z\",expiry-time=\"20300101Z\"",
                ", accepted until 2020-01-01T00:00:00Z".into(),
                over,
            ),
            // One hour ago in UTC: without a zone nobody can say it.
            (
                "expiry-time=\"202701150700Z\"",
                ", accepted until 2027-01-15T07:00:00Z".into(),
                over,
            ),
            (
                "expiry-time=\"202701150700\"",
                format!(", accepted until 2027-01-15T07:00:00 {zone}"),
                open,
            ),
            (
                "expiry-time=\"202701141959\"",
                format!(", accepted until 2027-01-14T19:59:00 {zone}"),
                over,
            ),
            // No time, or not the option of this key.
            (
                "expiry-time=\"2020-01-01\"",
                ", with an expiry-time that was not understood".into(),
                open,
            ),
            (
                "expiry-time=\"20201301Z\"",
                ", with an expiry-time that was not understood".into(),
                open,
            ),
            (
                "command=\"echo expiry-time=\\\"20200101\\\" x\",no-pty",
                String::new(),
                open,
            ),
            (
                "environment=\"A=expiry-time=20200101\"",
                String::new(),
                open,
            ),
            ("no-pty", String::new(), open),
            ("", String::new(), open),
        ] {
            let text = format!("# a comment\n{options}\t{} me@host\n", ed25519_line(7));
            for file in ["authorized_keys", "keys.txt"] {
                let found = scan(file, &text);
                assert_eq!(
                    places(&found),
                    [(2, format!("Ed25519 public key | - | SSH public key (ssh-ed25519){words} | {state}"))],
                    "{options} in {file}"
                );
                assert!(!found.partly_read);
            }
        }
        // Host names stand there in `known_hosts`, and no options.
        let found = scan(
            "known_hosts",
            &format!("cert-authority {}\n", ed25519_line(7)),
        );
        assert_eq!(
            places(&found),
            [(
                1,
                "Ed25519 public key | - | SSH public key (ssh-ed25519) | no state | -".into()
            )]
        );
    }

    #[test]
    fn a_key_that_signs_certificates_is_a_key_for_signatures() {
        let rsa = format!("ssh-rsa {}", STANDARD.encode(rsa_blob(256)));
        for (file, before, symbol, words) in [
            (
                "authorized_keys",
                "cert-authority,principals=\"a b\"",
                "cert-authority",
                "signs the certificates of users",
            ),
            (
                "authorized_keys",
                "no-pty,CERT-AUTHORITY",
                "cert-authority",
                "signs the certificates of users",
            ),
            (
                "known_hosts",
                "@cert-authority *.test",
                "@cert-authority",
                "signs the certificates of hosts",
            ),
        ] {
            let text = format!("{before} {rsa}\n");
            assert_eq!(
                places(&scan(file, &text)),
                [(1, format!("RSA-2048 public key | {symbol} | SSH public key (ssh-rsa), {words} | no state | -"))]
            );
            let judged = judged(&[(file, text)]);
            assert!(
                judged[0].2[0].starts_with("quantum/signature: "),
                "{judged:?}"
            );
        }
        // Of a key without the option nothing says what it is for.
        let judged = judged(&[("authorized_keys", format!("no-pty {rsa}\n"))]);
        assert!(
            judged[0].2[0].starts_with("quantum/public-key: "),
            "{judged:?}"
        );
    }

    #[test]
    fn a_key_in_a_string_is_read_with_the_line_it_is_meant_to_stand_on() {
        let [one, two] = [1, 2].map(ed25519_line);
        let slashed = one.replace('/', "\\/");
        let plain = |line: u32| {
            (
                line,
                "Ed25519 public key | - | SSH public key (ssh-ed25519) | no state | -".to_string(),
            )
        };
        let over = |line: u32| {
            (line, "Ed25519 public key | - | SSH public key (ssh-ed25519), accepted until 2020-01-01T00:00:00Z | deactivated | past its expiry-time at the time of the scan".to_string())
        };
        let revoked = |line: u32| {
            (line, "Ed25519 public key | @revoked | SSH public key (ssh-ed25519), marked @revoked | deactivated | marked @revoked".to_string())
        };
        for (name, text, places_of_keys) in [
            ("main.tf", format!("resource \"key\" \"a\" {{\n  public_key = \"{one} a@b\"\n}}\n"), vec![plain(2)]),
            ("one.json", format!("{{\"key\":\"{slashed}\"}}\n"), vec![plain(1)]),
            ("two.json", format!("[\"{one}\",\"{two} a\"]\n"), vec![plain(1), plain(1)]),
            ("lines.json", format!("{{\"hosts\": \"@revoked * {one}\\na.test {two}\\n\"}}"), vec![revoked(1), plain(1)]),
            ("order.json", format!("{{\"hosts\": \"a.test {one}\\n@revoked b.test {two}\\n\"}}"), vec![plain(1), revoked(1)]),
            ("cloud.yaml", format!("keys:\n  - \"{one}\"\n  - {two}\n"), vec![plain(2), plain(3)]),
            ("options.yaml", format!("keys:\n  - \"expiry-time=\\\"20200101Z\\\" {one}\"\n  - 'expiry-time=\"20200101Z\" {two}'\n"), vec![over(2), over(3)]),
            ("set.sh", format!("KEY='{one} a@b'\necho \"{two}\" >> f\n"), vec![plain(1), plain(2)]),
            ("bom.pub", format!("\u{feff}{one}\n"), vec![plain(1)]),
            // What a command says is no option of the key behind it.
            ("authorized_keys", format!("command=\"echo expiry-time=20200101Z {one} x\" {two}\n"), vec![over(1), plain(1)]),
            // The start of a key in quotes is an example. Alone in its line it
            // is said, as before.
            ("doc.md", "Write \"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA...\" or `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA…`.\n".into(), vec![]),
        ] {
            let found = scan(name, &text);
            assert_eq!(places(&found), places_of_keys, "{name}");
            assert!(!found.partly_read, "{name}");
        }
        let found = scan("doc.md", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA...\n");
        assert_eq!(found.assets.last().unwrap().properties["read"], "false");
    }

    #[test]
    fn a_line_without_a_key_in_a_file_of_keys_is_said() {
        let key = ed25519_line(5);
        let (start, end) = key.split_at(40);
        let numbers = format!("a.test 1024 35 {}", "1".repeat(309));
        for (line, unread) in [
            (String::new(), false),
            ("   ".to_string(), false),
            ("\t# ssh-ed25519 AAAA".to_string(), false),
            (numbers, false),
            ("a.test ssh-rsa AAAAB3".to_string(), true),
            ("a.test ssh-ed25519".to_string(), true),
            // The mail program broke the line.
            (format!("{start}\n{end}"), true),
        ] {
            let text = format!("{key}\n{line}\n");
            for file in ["authorized_keys", "known_hosts"] {
                let found = scan(file, &text);
                assert_eq!(found.partly_read, unread, "{line:?} in {file}");
                assert!(found.assets.iter().any(|a| a.name == "Ed25519 public key"));
            }
            assert!(!scan("notes.txt", &text).partly_read);
        }
    }

    #[test]
    fn a_very_long_line_is_searched_to_its_end() {
        let keys: Vec<String> = (1..=100).map(ed25519_line).collect();
        let text = format!(
            "{{\"pad\": \"{}\", \"keys\": \"{}\"}}",
            "x".repeat(100_000),
            keys.join("\\n")
        );
        let found = scan("one.json", &text);
        assert_eq!(places(&found).len(), 100);
        assert!(!found.partly_read);
    }

    #[test]
    fn ml_dsa_keys_are_read_in_every_file_of_ssh() {
        for (kind, size, name) in [
            ("ssh-mldsa-44", 1312, "ML-DSA-44 public key"),
            ("ssh-mldsa-65", 1952, "ML-DSA-65 public key"),
            ("ssh-mldsa-87", 2592, "ML-DSA-87 public key"),
            (
                "ssh-mldsa44-ed25519",
                1344,
                "ssh-mldsa44-ed25519 public key",
            ),
            ("ssh-mldsa87-p384", 2689, "ssh-mldsa87-p384 public key"),
        ] {
            let blob = [s(kind.as_bytes()), s(&vec![0x44; size])].concat();
            let line = format!("{kind} {}", STANDARD.encode(&blob));
            for (file, text) in [
                ("known_hosts", format!("host.test {line}\n")),
                ("authorized_keys", format!("{line} me@host\n")),
                ("id.pub", format!("{line}\n")),
            ] {
                let found = scan(file, &text);
                let key = found
                    .assets
                    .iter()
                    .find(|a| a.name == name)
                    .unwrap_or_else(|| panic!("{kind} in {file}"));
                assert_eq!(key.basis, Basis::Read, "{kind} in {file}");
                assert!(!key.properties.contains_key("read"), "{kind} in {file}");
                assert!(!found.partly_read);
            }
        }
        // A key of the wrong size is one that was not read, and it is said.
        let blob = [s(b"ssh-mldsa-65"), s(&[0x44; 1000])].concat();
        let found = scan(
            "known_hosts",
            &format!("host.test ssh-mldsa-65 {}\n", STANDARD.encode(blob)),
        );
        let key = found
            .assets
            .iter()
            .find(|a| matches!(a.kind, AssetKind::Material(_)))
            .unwrap();
        assert_eq!(key.properties["read"], "false");
        assert_ne!(key.basis, Basis::Read);
    }

    #[test]
    fn a_certificate_of_a_key_that_holds_two_keys_is_read_as_that_key() {
        // The fields of a certificate behind its key: serial, type, key id,
        // principals, valid after, valid before.
        let fields = |end: u64| {
            [
                7u64.to_be_bytes().to_vec(),
                1u32.to_be_bytes().to_vec(),
                s(b"user"),
                s(&s(b"root")),
                0u64.to_be_bytes().to_vec(),
                end.to_be_bytes().to_vec(),
            ]
            .concat()
        };
        for (kind, size) in [("ssh-mldsa44-ed25519", 1344), ("ssh-mldsa87-p384", 2689)] {
            let named = format!("{kind}-cert");
            let blob = [
                s(named.as_bytes()),
                s(&[0x55; 32]),
                s(&vec![0x44; size]),
                fields(2_000_000_000),
            ]
            .concat();
            let line = format!("{named} {} user\n", STANDARD.encode(&blob));
            for file in ["id_mldsa-cert.pub", "authorized_keys"] {
                let found = scan(file, &line);
                let key = found
                    .assets
                    .iter()
                    .find(|a| matches!(a.kind, AssetKind::Material(_)))
                    .unwrap();
                assert_eq!(key.name, format!("{kind} public key"), "{file}");
                assert_eq!(key.basis, Basis::Read);
                assert_eq!(key.properties["ssh.certificate"], "true");
                assert_eq!(
                    key.properties["ssh.certificate.validBeforeUnix"],
                    "2000000000"
                );
                assert!(!found.assets.iter().any(|a| a.name.starts_with("Unknown")));
            }
            // A certificate that ends inside its key was not read, and the
            // type that its name says stays.
            let cut = blob.get(..200).unwrap();
            let found = scan(
                "id-cert.pub",
                &format!("{named} {}\n", STANDARD.encode(cut)),
            );
            let key = found
                .assets
                .iter()
                .find(|a| matches!(a.kind, AssetKind::Material(_)))
                .unwrap();
            assert_eq!(key.properties["read"], "false");
            assert_ne!(key.basis, Basis::Read);
            assert!(key.name.contains(kind), "{}", key.name);
        }
    }

    /// A certificate of an Ed25519 key of filler bytes: whom it is for, its
    /// two times, and the key and the algorithm that signed it.
    fn certificate(
        fill: u8,
        kind: u32,
        after: u64,
        before: u64,
        signer: (&[u8], &[u8]),
    ) -> Vec<u8> {
        [
            s(b"ssh-ed25519-cert-v01@openssh.com"),
            s(&[0x55; 32]),
            s(&[fill; 32]),
            7u64.to_be_bytes().to_vec(),
            kind.to_be_bytes().to_vec(),
            s(b"filler"),
            s(&s(b"host.test")),
            after.to_be_bytes().to_vec(),
            before.to_be_bytes().to_vec(),
            s(b""),
            s(b""),
            s(b""),
            s(signer.0),
            s(&[s(signer.1), s(&[7; 64])].concat()),
        ]
        .concat()
    }

    fn certificate_line(blob: &[u8]) -> String {
        format!(
            "ssh-ed25519-cert-v01@openssh.com {}\n",
            STANDARD.encode(blob)
        )
    }

    /// The findings on the entry of the only certificate of some files, and
    /// that entry.
    fn judged_certificate(
        files: &[(&str, String)],
    ) -> (Asset, Vec<(&'static str, String)>, Inventory) {
        let mut inventory = Inventory::new(10);
        for (name, text) in files {
            inventory.absorb(scan(name, text));
        }
        inventory.finish();
        crate::assess::assess(&mut inventory);
        let mut entries = inventory
            .assets()
            .filter(|asset| asset.name.starts_with("SSH certificate"));
        let entry = entries.next().unwrap().clone();
        assert!(entries.next().is_none());
        drop(entries);
        let findings = inventory
            .findings
            .iter()
            .filter(|finding| finding.asset == entry.bom_ref)
            .map(|finding| (finding.rule, finding.message.clone()))
            .collect();
        (entry, findings, inventory)
    }

    /// The tests scan at 1800000000. "valid after <= current time < valid
    /// before" (PROTOCOL.certkeys).
    #[test]
    fn a_certificate_outside_its_time_says_so() {
        const NOW: u64 = 1_800_000_000;
        let ca = [s(b"ssh-ed25519"), s(&[6; 32])].concat();
        let expired = "lifecycle/expired-certificate";
        let early = "lifecycle/not-yet-valid";
        for (after, before, state, finding) in [
            (0, NOW + 1, "active", None),
            (NOW, NOW + 1, "active", None),
            (0, u64::MAX, "active", None),
            (0, u64::MAX - 1, "active", None),
            (
                0,
                NOW,
                "deactivated",
                Some((
                    expired,
                    "The SSH certificate expired on 2027-01-15T08:00:00Z.",
                )),
            ),
            (
                0,
                1_609_459_200,
                "deactivated",
                Some((
                    expired,
                    "The SSH certificate expired on 2021-01-01T00:00:00Z.",
                )),
            ),
            (
                NOW + 1,
                u64::MAX,
                "pre-activation",
                Some((
                    early,
                    "The SSH certificate is not valid before 2027-01-15T08:00:01Z.",
                )),
            ),
            (
                u64::MAX - 1,
                u64::MAX,
                "pre-activation",
                Some((
                    early,
                    "The SSH certificate is not valid before second 18446744073709551614 after \
                     1970.",
                )),
            ),
            (
                NOW + 1,
                1_609_459_200,
                "deactivated",
                Some((
                    early,
                    "The SSH certificate can never be valid: it ends on 2021-01-01T00:00:00Z, and \
                     does not begin before 2027-01-15T08:00:01Z.",
                )),
            ),
        ] {
            let blob = certificate(5, 2, after, before, (&ca, b"ssh-ed25519"));
            let (entry, findings, _) =
                judged_certificate(&[("k-cert.pub", certificate_line(&blob))]);
            let AssetKind::Material(material) = &entry.kind else {
                panic!("a certificate");
            };
            assert_eq!(material.state.unwrap().as_str(), state, "{after} {before}");
            let lifecycle: Vec<_> = findings
                .iter()
                .filter(|(rule, _)| rule.starts_with("lifecycle/"))
                .map(|(rule, message)| (*rule, message.as_str()))
                .collect();
            assert_eq!(lifecycle, Vec::from_iter(finding), "{after} {before}");
            assert_eq!(entry.properties["ssh.certificate.type"], "host");
            let end = &entry.properties["ssh.certificate.validBeforeUnix"];
            if before == u64::MAX {
                assert_eq!(end, "forever");
            } else {
                assert_eq!(*end, before.to_string());
            }
        }
    }

    /// The key can be in use without its certificate, or with a later one.
    #[test]
    fn the_key_of_an_expired_certificate_is_not_out_of_use() {
        let ca = [s(b"ssh-ed25519"), s(&[6; 32])].concat();
        let old = certificate_line(&certificate(5, 1, 0, 1_609_459_200, (&ca, b"ssh-ed25519")));
        let (_, _, inventory) = judged_certificate(&[
            ("k.pub", format!("{}\n", ed25519_line(5))),
            ("k-cert.pub", old.clone()),
            // The same certificate in two files is one entry.
            ("copy-cert.pub", old),
        ]);
        let keys: Vec<&Asset> = inventory
            .assets()
            .filter(|asset| matches!(&asset.kind, AssetKind::Material(key) if key.kind == MaterialType::PublicKey))
            .collect();
        // The key and the one that signed.
        assert_eq!(keys.len(), 2);
        for key in keys {
            let AssetKind::Material(material) = &key.kind else {
                continue;
            };
            assert_eq!(material.state, None);
            let rules = inventory.findings.iter().filter(|f| f.asset == key.bom_ref);
            assert_eq!(
                rules.map(|f| f.rule).collect::<Vec<_>>(),
                ["quantum/signature"]
            );
        }
    }

    #[test]
    fn the_signature_of_a_certificate_and_its_key_are_judged() {
        let ca = [
            s(b"ssh-rsa"),
            s(&[1, 0, 1]),
            s(&[&[0][..], &[0xc5; 128]].concat()),
        ]
        .concat();
        let rules = |algorithm: &[u8]| {
            let blob = certificate(5, 1, 0, u64::MAX, (&ca, algorithm));
            let (entry, findings, inventory) =
                judged_certificate(&[("k-cert.pub", certificate_line(&blob))]);
            assert_eq!(entry.properties["ssh.certificate.type"], "user");
            assert!(inventory
                .findings
                .iter()
                .any(|f| f.asset_name == "RSA-1024 public key" && f.rule.starts_with("weak/")));
            findings
                .into_iter()
                .map(|(rule, _)| rule)
                .collect::<Vec<_>>()
        };
        assert!(rules(b"ssh-rsa").contains(&"weak/sha1-signature"));
        assert_eq!(rules(b"rsa-sha2-512"), ["quantum/signature"]);
        assert!(rules(b"rsa-future").contains(&"review/not-identified"));
    }

    #[test]
    fn a_certificate_cut_behind_its_key_is_not_silent() {
        let ca = [s(b"ssh-ed25519"), s(&[6; 32])].concat();
        let whole = certificate(5, 1, 0, 1_609_459_200, (&ca, b"ssh-ed25519"));
        // Behind the key, behind the times, and inside the signature.
        for (length, expired) in [(108, false), (165, true), (whole.len() - 90, true)] {
            let line = certificate_line(whole.get(..length).unwrap());
            assert!(scan("k-cert.pub", &line).partly_read, "{length}");
            let (entry, findings, _) = judged_certificate(&[("k-cert.pub", line)]);
            assert_eq!(entry.properties["read"], "false");
            let has = |rule: &str| findings.iter().any(|(have, _)| *have == rule);
            assert!(has("review/not-identified"), "{length}");
            assert_eq!(has("lifecycle/expired-certificate"), expired, "{length}");
        }
        assert!(!scan("k-cert.pub", &certificate_line(&whole)).partly_read);
    }

    #[test]
    fn a_key_far_down_in_a_text_and_a_damaged_block_are_not_silent() {
        let line = format!("ssh-ed25519 {}", STANDARD.encode(ed25519_blob()));
        let text = format!("{}{line}\n", "a line of a list\n".repeat(40_000));
        let found = scan("list.txt", &text);
        assert!(found
            .assets
            .iter()
            .any(|a| a.name == "Ed25519 public key" && a.occurrences[0].line == Some(40_001)));
        for body in ["!!!!\n", "AAAAC3NzaC1lZDI1NTE5AAAAIA==\n", ""] {
            let found = scan(
                "key.txt",
                &format!("---- BEGIN SSH2 PUBLIC KEY ----\n{body}---- END SSH2 PUBLIC KEY ----\n"),
            );
            assert!(
                found
                    .assets
                    .iter()
                    .any(|a| a.properties.get("read").is_some_and(|v| v == "false")),
                "{body:?}"
            );
        }
        let found = scan("key.txt", "---- BEGIN SSH2 PUBLIC KEY ----\nAAAA\n");
        assert!(found.partly_read);
    }

    #[test]
    fn two_dsa_keys_of_one_file_are_two_keys() {
        let first = public_blob(&dss_blob(0x5a, 128)).unwrap();
        let second = public_blob(&dss_blob(0x6b, 256)).unwrap();
        assert_eq!(first.facts.spec.name(), "DSA-1024");
        assert_eq!(second.facts.spec.name(), "DSA-2048");
        // Each is identified by its own public blob.
        assert!(first.facts.identity().is_some());
        assert_ne!(first.facts.identity(), second.facts.identity());
        // The same goes for a key type this tool does not know.
        let odd = |fill: u8| public_blob(&[s(b"ssh-future-key"), s(&[fill; 40])].concat()).unwrap();
        assert_ne!(odd(1).facts.identity(), odd(2).facts.identity());
        // In one file they are two assets.
        let mut found = Found::new();
        for (line, key) in [first, second].iter().enumerate() {
            let place = Occurrence::at("authorized_keys").line(u32::try_from(line).unwrap() + 1);
            keys::emit_public_key(&mut found, &key.facts, "OpenSSH", &place);
        }
        let mut inventory = crate::model::Inventory::new(10);
        inventory.absorb(found);
        let public_keys = inventory
            .assets()
            .filter(|asset| asset.bom_ref.starts_with("crypto/public-key/"))
            .count();
        assert_eq!(public_keys, 2);
    }

    #[test]
    fn public_blobs_give_algorithm_size_and_fingerprint() {
        let rsa = public_blob(&rsa_blob(384)).unwrap();
        assert_eq!(rsa.facts.spec.name(), "RSA-3072");
        assert!(rsa.fingerprint.starts_with("SHA256:"));
        assert!(!rsa.fingerprint.contains('='));
        let ed = public_blob(&ed25519_blob()).unwrap();
        assert_eq!(ed.facts.spec.name(), "Ed25519");
        let ec = public_blob(&ecdsa_blob()).unwrap();
        assert_eq!(ec.facts.spec.name(), "ECDSA-P-256");
        assert!(ec.facts.spki.is_some());
    }

    #[test]
    fn an_ssh_rsa_key_has_the_same_identity_as_its_pkcs1_copy() {
        let ssh = public_blob(&rsa_blob(256)).unwrap();
        // The same modulus and exponent as a PKCS #1 public key.
        let mut n = vec![0x00, 0xc5];
        n.extend(std::iter::repeat_n(0x5a, 255));
        let pkcs1 = crate::parse::derw::sequence(&[
            &crate::parse::derw::element(0x02, &n),
            &crate::parse::derw::element(0x02, &[0x01, 0x00, 0x01]),
        ]);
        let pem_copy = keys::read_pkcs1_public(&pkcs1, 8).unwrap();
        assert_eq!(ssh.facts.spki, pem_copy.spki);
    }

    #[test]
    fn a_line_whose_type_is_not_that_of_its_key_is_said() {
        let blob = STANDARD.encode(dss_blob(0x5a, 128));
        let read = |name: &str, text: &str| {
            let limits = crate::limits::Limits::default();
            let mut view = FileView::from_bytes(name, text.as_bytes().to_vec(), &limits);
            let cx = Ctx {
                limits: &limits,
                now_unix: 1_800_000_000,
            };
            let mut found = Found::new();
            super::read(&mut view, &cx, &mut found).unwrap();
            (found.assets.is_empty(), found.partly_read)
        };
        // OpenSSH refuses such a line (`sshkey_read`), and the report says that
        // the file was not read whole.
        let wrong = format!("ssh-ed25519 {blob} me\n");
        assert_eq!(read("id.pub", &wrong), (true, true));
        assert_eq!(read("id.pub", "ssh-ed25519 AAAAC3NzaC1l\n"), (true, true));
        assert_eq!(
            read("id.pub", &format!("ssh-dss {blob} me\n")),
            (false, false)
        );
        assert_eq!(read("id.pub", "a word AAAA\n"), (true, false));
    }

    #[test]
    fn a_key_type_this_tool_does_not_know_is_reported_as_unknown() {
        let blob = [s(b"ssh-future@example.com"), s(&[1, 2, 3])].concat();
        let key = public_blob(&blob).unwrap();
        assert_eq!(key.facts.spec.family, Family::Unknown);
        assert!(key.facts.spec.name().contains("ssh-future@example.com"));
    }

    #[test]
    fn a_known_type_with_broken_fields_is_not_read() {
        let blob = [s(b"ssh-ed25519"), s(&[0x33; 5])].concat();
        assert!(public_blob(&blob).is_none());
        assert!(public_blob(&[0, 0, 0, 200, 1]).is_none());
        assert!(public_blob(&[]).is_none());
    }

    #[test]
    fn late_tab_separated_keys_survive_a_decoy_in_the_options() {
        let ed = STANDARD.encode(ed25519_blob());
        let line = format!("command=\"echo AAAAAAAAAAAAAAAAAAAAAA x\" ssh-ed25519\t{ed} backup");
        assert!(public_key_line(&line).is_some());
        let limits = crate::limits::Limits::default();
        let data = format!("{}\n{line}\n", "#pad\n".repeat(15000));
        let mut view = FileView::from_bytes("authorized_keys", data.into_bytes(), &limits);
        let mut found = Found::new();
        read(
            &mut view,
            &Ctx {
                limits: &limits,
                now_unix: 0,
            },
            &mut found,
        )
        .unwrap();
        assert!(!found.assets.is_empty());
    }

    #[test]
    fn lines_of_authorized_keys_and_known_hosts() {
        let rsa = STANDARD.encode(rsa_blob(256));
        let ed = STANDARD.encode(ed25519_blob());
        let plain = format!("ssh-rsa {rsa} user@host");
        assert_eq!(public_key_line(&plain).unwrap().0, "ssh-rsa");
        let with_options = format!("command=\"/bin/true\",no-pty ssh-ed25519 {ed} backup");
        assert_eq!(public_key_line(&with_options).unwrap().0, "ssh-ed25519");
        let known = format!("|1|c2FsdA==|aGFzaA== ssh-ed25519 {ed}");
        assert_eq!(public_key_line(&known).unwrap().0, "ssh-ed25519");
        // The type in the line must match the type in the blob.
        let lying = format!("ssh-rsa {ed}");
        assert!(public_key_line(&lying).is_none());
        assert!(public_key_line("no key here").is_none());
    }

    fn openssh_private(cipher: &str, kdf: &str, kdf_options: &[u8], public: &[u8]) -> Vec<u8> {
        let mut data = b"openssh-key-v1\0".to_vec();
        data.extend(s(cipher.as_bytes()));
        data.extend(s(kdf.as_bytes()));
        data.extend(s(kdf_options));
        data.extend(1u32.to_be_bytes());
        data.extend(s(public));
        data.extend(s(&[0x42; 64]));
        data
    }

    fn block(data: Vec<u8>) -> PemBlock {
        PemBlock {
            label: "OPENSSH PRIVATE KEY".to_string(),
            line: 1,
            headers: Vec::new(),
            data: zeroize::Zeroizing::new(data),
            decoded: true,
            closed: true,
            not_read: None,
            stands_in: None,
        }
    }

    fn private_asset(found: &Found) -> &Asset {
        found
            .assets
            .iter()
            .find(
                |a| matches!(&a.kind, AssetKind::Material(m) if m.kind == MaterialType::PrivateKey),
            )
            .unwrap()
    }

    #[test]
    fn an_unencrypted_openssh_private_key_is_marked_unprotected() {
        let data = openssh_private("none", "none", &[], &ed25519_blob());
        let mut found = Found::new();
        openssh_private_key(&block(data), &Occurrence::at("id_ed25519"), &mut found);
        let asset = private_asset(&found);
        assert_eq!(asset.name, "Ed25519 private key");
        assert_eq!(asset.properties.get("protection").unwrap(), "none");
        // The private key and its public key are linked.
        assert!(asset.bom_ref.starts_with("crypto/private-key/"));
        let public = asset.bom_ref.replace("private-key", "public-key");
        assert!(found.assets.iter().any(|a| a.bom_ref == public));
    }

    #[test]
    fn an_encrypted_openssh_private_key_states_cipher_kdf_and_rounds() {
        let options = [s(&[9u8; 16]), 24u32.to_be_bytes().to_vec()].concat();
        let data = openssh_private("aes256-ctr", "bcrypt", &options, &rsa_blob(256));
        let mut found = Found::new();
        openssh_private_key(&block(data), &Occurrence::at("id_rsa"), &mut found);
        let asset = private_asset(&found);
        assert_eq!(asset.name, "RSA-2048 private key");
        assert_eq!(asset.properties.get("protection").unwrap(), "password");
        assert_eq!(
            asset.properties.get("protection.kdf.iterations").unwrap(),
            "24"
        );
        let names: Vec<&str> = found.assets.iter().map(|a| a.name.as_str()).collect();
        assert!(names.contains(&"AES-256-CTR"));
        assert!(names.contains(&"bcrypt-pbkdf"));
        // No byte of the private section (0x42 filler) reaches the result.
        assert!(!format!("{found:?}").contains("66, 66, 66, 66"));
    }

    #[test]
    fn few_rounds_of_an_openssh_key_are_said_beside_the_default() {
        let key = |options: Vec<u8>| {
            let data = openssh_private("aes256-ctr", "bcrypt", &options, &ed25519_blob());
            let mut found = Found::new();
            openssh_private_key(&block(data), &Occurrence::at("id"), &mut found);
            private_asset(&found).properties.clone()
        };
        let salt = s(&[9u8; 16]);
        for (rounds, few) in [
            (0u32, true),
            (1, true),
            (15, true),
            (16, false),
            (24, false),
        ] {
            let said = key([salt.clone(), rounds.to_be_bytes().to_vec()].concat());
            assert_eq!(said["protection.kdf.iterations"], rounds.to_string());
            assert_eq!(
                said.get("protection.kdf.note").map(String::as_str),
                few.then_some(
                    "fewer rounds than ssh-keygen uses by default (16, in later versions more)"
                )
            );
            assert!(!said.contains_key("protection.kdf.notRecognised"));
        }
        // The options end within the count.
        let cut = key([salt, vec![0, 0]].concat());
        assert!(!cut.contains_key("protection.kdf.iterations"));
        assert_eq!(
            cut["protection.kdf.notRecognised"],
            "the rounds of bcrypt-pbkdf"
        );
    }

    #[test]
    fn the_costs_of_copies_of_one_ssh_key_do_not_hang_on_the_order_of_the_files() {
        let openssh = |rounds: u32| {
            let options = [s(&[9u8; 16]), rounds.to_be_bytes().to_vec()].concat();
            let data = openssh_private("aes256-ctr", "bcrypt", &options, &ed25519_blob());
            let mut found = Found::new();
            openssh_private_key(&block(data), &Occurrence::at("id"), &mut found);
            found
        };
        let public = STANDARD.encode(ed25519_blob());
        let putty = |version: u8, derivation: &str| {
            let mut found = Found::new();
            let text = format!(
                "PuTTY-User-Key-File-{version}: ssh-ed25519\nEncryption: aes256-cbc\nComment: c\nPublic-Lines: 1\n{public}\n{derivation}Private-Lines: 1\nAAAA\nPrivate-MAC: 00\n"
            );
            putty_key(
                &text,
                &format!("{version}{}.ppk", derivation.len()),
                &mut found,
            );
            found
        };
        let argon2 = |memory: u32, passes: u32| {
            putty(
                3,
                &format!(
                    "Key-Derivation: Argon2id\nArgon2-Memory: {memory}\nArgon2-Passes: {passes}\nArgon2-Parallelism: 1\nArgon2-Salt: 00\n"
                ),
            )
        };
        let said = |copies: &[&dyn Fn() -> Found]| {
            let mut inventory = crate::model::Inventory::new(10);
            for copy in copies {
                inventory.absorb(copy());
            }
            let mut keys = inventory
                .assets()
                .filter(|a| a.bom_ref.starts_with("crypto/private-key/"));
            let key = keys.next().unwrap().properties.clone();
            assert!(keys.next().is_none());
            key
        };
        // The cheaper Argon2 stands behind the copy with another function too.
        let (dear, light, other) = (|| argon2(262_144, 13), || argon2(8, 1), || openssh(16));
        let orders: [[&dyn Fn() -> Found; 3]; 4] = [
            [&dear, &other, &light],
            [&other, &dear, &light],
            [&light, &other, &dear],
            [&dear, &light, &other],
        ];
        for copies in orders {
            let key = said(&copies);
            assert_eq!(key["protection.kdf.memoryKiB"], "8");
            assert_eq!(key["protection.kdf.passes"], "1");
            assert_eq!(
                key["protection.kdf.iterationsByFunction"],
                "bcrypt-pbkdf: 16"
            );
            assert!(!key.contains_key("protection.kdf.note"));
        }
        // What is special about each copy is said, and once.
        let (old, few) = (|| putty(2, ""), || openssh(1));
        let orders: [[&dyn Fn() -> Found; 3]; 2] = [[&old, &few, &few], [&few, &old, &old]];
        for copies in orders {
            assert_eq!(
                said(&copies)["protection.kdf.note"],
                "PuTTY format 2: SHA-1 of the passphrase, no salt, no stretching; fewer rounds \
                 than ssh-keygen uses by default (16, in later versions more)"
            );
        }
    }

    #[test]
    fn a_broken_openssh_private_key_is_recorded_as_not_read() {
        let mut found = Found::new();
        openssh_private_key(
            &block(b"not a key".to_vec()),
            &Occurrence::at("id_x"),
            &mut found,
        );
        let asset = private_asset(&found);
        assert_eq!(asset.properties.get("read").unwrap(), "false");
        assert_eq!(asset.name, "private key (OpenSSH key, type undetermined)");
    }

    /// A signature as `ssh-keygen -Y sign` writes it.
    fn signature_of(version: u8, key: &[u8], hash: &str, algorithm: &str) -> String {
        let made = [s(algorithm.as_bytes()), s(&[0x55; 64])].concat();
        let data = [
            &b"SSHSIG"[..],
            &[0, 0, 0, version],
            &s(key),
            &s(b"file"),
            &s(b""),
            &s(hash.as_bytes()),
            &s(&made),
        ]
        .concat();
        let text = STANDARD.encode(data);
        let lines: Vec<&str> = text
            .as_bytes()
            .chunks(70)
            .map(|line| std::str::from_utf8(line).unwrap())
            .collect();
        format!(
            "-----BEGIN SSH SIGNATURE-----\n{}\n-----END SSH SIGNATURE-----\n",
            lines.join("\n")
        )
    }

    #[test]
    fn a_signature_gives_its_key_its_algorithm_and_its_hash() {
        use crate::readers::signify::tests::judged;
        let own = signature_of(1, &ed25519_blob(), "sha512", "ssh-ed25519");
        assert_eq!(
            judged("a.sig", own.as_bytes()),
            (
                vec![
                    "Ed25519 public key: quantum/signature".to_string(),
                    "Ed25519: ".to_string(),
                    "SHA-512: ".to_string(),
                    "SSH signature (Ed25519): quantum/signature".to_string(),
                ],
                false
            )
        );
        // A key of 1024 bits, and a hash that OpenSSH does not take.
        let weak = signature_of(1, &rsa_blob(128), "md5", "ssh-rsa");
        let (said, _) = judged("a.sig", weak.as_bytes());
        for want in [
            "MD5: weak/broken-hash",
            "RSA-1024 public key: quantum/public-key, weak/key-size",
            "SSH signature (RSA-PKCS1-1.5-SHA-1): quantum/signature, weak/sha1-signature",
        ] {
            assert!(said.iter().any(|entry| entry == want), "{want}: {said:?}");
        }
        // Names that nobody knows are said.
        let strange = signature_of(1, &ed25519_blob(), "sha9", "ssh-made-up");
        let (said, _) = judged("a.sig", strange.as_bytes());
        for want in [
            "Unknown (hash of an SSH signature sha9): review/not-identified",
            "SSH signature (Unknown (SSH signature algorithm ssh-made-up)): review/not-identified",
        ] {
            assert!(said.iter().any(|entry| entry == want), "{want}: {said:?}");
        }
        // Two signatures in one text, as in a list of commits.
        let two = format!("{own}\n{own}");
        let count = |entry: &&String| entry.starts_with("SSH signature");
        assert_eq!(
            judged("a.txt", two.as_bytes())
                .0
                .iter()
                .filter(count)
                .count(),
            2
        );
    }

    /// The key of a signature can stand in a certificate, whose times count.
    #[test]
    fn the_certificate_in_a_signature_is_listed_with_its_state() {
        use crate::readers::signify::tests::judged;
        let ca = [s(b"ssh-ed25519"), s(&[6; 32])].concat();
        let entry = |before: u64| {
            let blob = certificate(4, 1, 0, before, (&ca, b"ssh-ed25519"));
            let text = signature_of(1, &blob, "sha512", "ssh-ed25519");
            let (said, partly) = judged("a.sig", text.as_bytes());
            assert!(!partly);
            assert!(
                said.iter()
                    .any(|entry| entry.starts_with("SSH signature (Ed25519)")),
                "{said:?}"
            );
            let mut own = said
                .into_iter()
                .filter(|entry| entry.starts_with("SSH certificate"));
            let entry = own.next().unwrap();
            assert!(own.next().is_none());
            entry
        };
        assert!(!entry(u64::MAX).contains("lifecycle/"));
        assert!(entry(1_609_459_200).contains("lifecycle/expired-certificate"));
    }

    #[test]
    fn a_signature_that_was_cut_off_or_has_another_version_is_not_read() {
        use crate::readers::signify::tests::judged;
        let want = "Unknown (PEM block SSH SIGNATURE not read): review/not-identified";
        let good = signature_of(1, &ed25519_blob(), "sha512", "ssh-ed25519");
        for text in [
            signature_of(2, &ed25519_blob(), "sha512", "ssh-ed25519"),
            good[..150].to_string(),
            good[..101].to_string() + "-----END SSH SIGNATURE-----\n",
        ] {
            let (said, _) = judged("a.sig", text.as_bytes());
            assert_eq!(said, [want], "{text}");
        }
    }

    #[test]
    fn unknown_ssh_protection_is_reported_without_guessing_argon2() {
        let mut putty = Found::new();
        putty_key(
            "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: other\nKey-Derivation: different\n",
            "t.ppk",
            &mut putty,
        );
        let mut ssh = Found::new();
        let data = openssh_private("other", "different", &[], &ed25519_blob());
        openssh_private_key(&block(data), &Occurrence::at("id"), &mut ssh);
        for found in [putty, ssh] {
            assert!(!found.assets.iter().any(|a| a.name.contains("Argon2")));
            for role in ["cipher", "derivation"] {
                assert!(found.assets.iter().any(|a| a.name.contains(role)));
            }
        }
    }

    #[test]
    fn putty_version_3_uses_argon2_and_version_2_does_not() {
        let public = STANDARD.encode(ed25519_blob());
        let v3 = format!(
            "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: aes256-cbc\nComment: c\nPublic-Lines: 1\n{public}\nKey-Derivation: Argon2id\nArgon2-Memory: 8192\nArgon2-Passes: 13\nArgon2-Parallelism: 1\nArgon2-Salt: 00\nPrivate-Lines: 1\nAAAA\nPrivate-MAC: 00\n"
        );
        let mut found = Found::new();
        putty_key(&v3, "k.ppk", &mut found);
        let asset = private_asset(&found);
        assert_eq!(asset.name, "Ed25519 private key");
        for (name, cost) in [
            ("passes", "13"),
            ("memoryKiB", "8192"),
            ("parallelism", "1"),
        ] {
            assert_eq!(asset.properties[&format!("protection.kdf.{name}")], cost);
        }
        assert!(!asset.properties.contains_key("protection.kdf.iterations"));
        assert!(found.assets.iter().any(|a| a.name == "Argon2id"));
        assert!(found.assets.iter().any(|a| a.name == "AES-256-CBC"));

        let v2 = format!(
            "PuTTY-User-Key-File-2: ssh-ed25519\nEncryption: aes256-cbc\nComment: c\nPublic-Lines: 1\n{public}\nPrivate-Lines: 1\nAAAA\nPrivate-MAC: 00\n"
        );
        let mut found = Found::new();
        putty_key(&v2, "k.ppk", &mut found);
        assert!(found
            .assets
            .iter()
            .any(|a| a.name == "EVP_BytesToKey-SHA-1"));
        let asset = private_asset(&found);
        assert_eq!(
            asset.properties.get("protection.kdf.iterations").unwrap(),
            "1"
        );

        let clear = format!(
            "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nComment: c\nPublic-Lines: 1\n{public}\nPrivate-Lines: 1\nAAAA\nPrivate-MAC: 00\n"
        );
        let mut found = Found::new();
        putty_key(&clear, "k.ppk", &mut found);
        assert_eq!(
            private_asset(&found).properties.get("protection").unwrap(),
            "none"
        );
    }

    #[test]
    fn rfc4716_public_keys_are_read() {
        let body = STANDARD.encode(ed25519_blob());
        let text = format!(
            "---- BEGIN SSH2 PUBLIC KEY ----\nComment: \"a key\"\n{body}\n---- END SSH2 PUBLIC KEY ----\n"
        );
        let mut found = Found::new();
        rfc4716_keys(&text, "key.pub", 0, &mut found);
        assert!(found.assets.iter().any(|a| a.name == "Ed25519 public key"));
    }

    #[test]
    fn a_putty_key_whose_public_part_is_not_read_says_so_and_keeps_its_type() {
        use crate::assess::assess;
        use crate::model::Inventory;
        let ppk = |kind: &str, public: &str, rest: &str| {
            format!(
                "PuTTY-User-Key-File-3: {kind}\nEncryption: none\nComment: c\nPublic-Lines: 1\n{public}\n{rest}Private-Lines: 1\nAAAA\nPrivate-MAC: 00\n"
            )
        };
        let read = |text: &str| {
            let mut found = Found::new();
            putty_key(text, "k.ppk", &mut found);
            found
        };
        for (kind, name) in [
            ("ssh-rsa", "RSA private key"),
            ("ssh-ed25519", "Ed25519 private key"),
            ("ecdsa-sha2-nistp256", "ECDSA-P-256 private key"),
        ] {
            // Text that is no base64, and base64 that holds no key.
            for public in ["!!!!", "AAAAB3NzaC1yc2E="] {
                let found = read(&ppk(kind, public, ""));
                let key = private_asset(&found);
                assert_eq!(key.name, name);
                assert_eq!(key.basis, Basis::FamilyOnly);
                assert_eq!(key.properties["read"], "false");
                assert!(key.properties["read.reason"].contains("PuTTY"));
                // Not read, and still a key that a quantum computer breaks.
                let mut inventory = Inventory::new(10);
                inventory.absorb(found);
                inventory.finish();
                assess(&mut inventory);
                let rules: Vec<&str> = inventory.findings.iter().map(|f| f.rule).collect();
                for rule in [
                    "review/not-identified",
                    "protection/unencrypted-private-key",
                ] {
                    assert!(rules.contains(&rule), "{kind}: {rules:?}");
                }
                assert!(
                    rules.iter().any(|r| r.starts_with("quantum/")),
                    "{kind}: {rules:?}"
                );
            }
        }
        // A type this tool does not know is named.
        let found = read(&ppk("ssh-new", "!!!!", ""));
        assert_eq!(
            private_asset(&found).name,
            "private key (PuTTY key type ssh-new)"
        );
        // A key that is read says nothing of the kind.
        let found = read(&ppk("ssh-ed25519", &STANDARD.encode(ed25519_blob()), ""));
        assert!(!private_asset(&found).properties.contains_key("read"));
    }

    #[test]
    fn a_putty_file_without_its_key_derivation_says_that_none_is_named() {
        let mut found = Found::new();
        putty_key(
            "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: aes256-cbc\n",
            "k.ppk",
            &mut found,
        );
        assert!(found.assets.iter().any(|a| a
            .name
            .contains("key derivation that the file does not name")));
    }

    #[test]
    fn an_openssh_private_key_whose_public_part_is_not_read_says_so() {
        // The type stands there, and the fields behind it do not.
        let cut = s(b"ssh-ed25519");
        let data = openssh_private("none", "none", &[], &cut);
        let mut found = Found::new();
        openssh_private_key(&block(data), &Occurrence::at("id"), &mut found);
        let key = private_asset(&found);
        assert_eq!(key.name, "Ed25519 private key");
        assert_eq!(key.properties["read"], "false");
        assert_eq!(key.properties["protection"], "none");
        // Nothing is left of it.
        let data = openssh_private("none", "none", &[], b"\x01");
        let mut found = Found::new();
        openssh_private_key(&block(data), &Occurrence::at("id"), &mut found);
        let key = private_asset(&found);
        assert_eq!(key.name, "private key (OpenSSH key, type undetermined)");
        assert_eq!(key.properties["read"], "false");
    }
}
