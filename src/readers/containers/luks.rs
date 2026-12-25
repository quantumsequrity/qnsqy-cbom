//! Volumes of LUKS in both versions of the format, and the notation of
//! dm-crypt, in which they name their algorithms.
//!
//! A header can name several algorithms of one kind, and each of them counts.
//! Every slot for a key has a derivation of its own and a cipher that locks
//! the key, and every slot opens the volume. While a volume is changed
//! (`cryptsetup reencrypt`), its parts have different ciphers, or none. The
//! key in a slot may be longer than that of the cipher: the key that protects
//! the data against changes, and the one for a drive that encrypts by itself,
//! lie in the same slot.
//!
//! Sources: the LUKS1 and the LUKS2 on-disk format specification; the manual
//! of cryptsetup and its source (`utils_crypt.c`, `libdevmapper.c`,
//! `luks2_json_metadata.c`, `luks2_segment.c`); `dm-crypt.rst` of Linux.

use std::collections::BTreeMap;

use serde_json::{Map, Value};

use super::Container;
use crate::fsio::FileView;
use crate::knowledge::names;
use crate::model::{AlgorithmSpec, Basis, Family, Function, HashAlg, Pieces};
use crate::parse::be_u32;
use crate::readers::code::native;

pub(super) const MAGIC: &[u8] = b"LUKS\xBA\xBE";

/// The most key slots, and the most parts of a volume, that are looked at.
/// cryptsetup makes 32 at most.
const MOST: usize = 64;

/// An algorithm that a header names.
type Named = (AlgorithmSpec, Basis);

/// Text from a field of a fixed size that is padded with zero bytes.
fn padded_text(field: &[u8]) -> String {
    let end = field.iter().position(|b| *b == 0).unwrap_or(field.len());
    shown(&String::from_utf8_lossy(field.get(..end).unwrap_or(field)))
}

/// Add what is not in the list yet.
fn once<T: PartialEq>(list: &mut Vec<T>, one: T) {
    if !list.contains(&one) {
        list.push(one);
    }
}

// --------------------------------------------------------------- dm-crypt

/// The cipher of a specification by its name in the kernel: `xts(aes)` for
/// `aes-xts-plain64`.
fn in_the_kernel(spec: &str) -> String {
    let spec = spec.to_ascii_lowercase();
    if let Some(name) = spec.strip_prefix("capi:") {
        // `capi:xts(aes)-plain64` has the name as it is. Where the first
        // block comes from, with its options, is cut from the end.
        let name = name.rsplit_once(':').map_or(name, |(name, _)| name);
        let name = name.rsplit_once('-').map_or(name, |(name, _)| name);
        return name.to_string();
    }
    let mut parts = spec.split('-');
    let cipher = parts.next().unwrap_or_default();
    // `aes:64-cbc-lmk`: 64 keys, which take turns.
    let cipher = match cipher.split(':').next().unwrap_or_default() {
        "null" => "cipher_null",
        cipher => cipher,
    };
    match parts.next() {
        // The form of the first versions, which stands for CBC.
        None | Some("plain") => format!("cbc({cipher})"),
        // No mode, only where the first block comes from: the cipher goes
        // without one (`chacha20-random`, `chacha20-plain64`).
        Some("random" | "plain64" | "plain64be") => cipher.to_string(),
        Some(mode) => format!("{mode}({cipher})"),
    }
}

/// How much of a key is the one of the cipher itself.
fn own_key(name: &str, bits: u32) -> Option<u32> {
    match name.split('(').next() {
        // Two keys of the same size.
        Some("xts") => Some(bits / 2),
        // Behind it stand three bytes for the nonce (RFC 4309, section 7.1).
        Some("ccm" | "rfc4309") if matches!(bits, 152 | 216 | 280) => Some(bits - 24),
        _ => Some(bits),
    }
}

/// One algorithm by its name in the kernel.
fn one_of_kernel(name: &str) -> Option<AlgorithmSpec> {
    match native::of_kernel(name, 0)?.as_slice() {
        [only] => names::parse(only).filter(|spec| spec.family != Family::Unknown),
        _ => None,
    }
}

/// A cipher by its name in the kernel, with the size of its key. `said`: the
/// specification as the file has it.
fn cipher(name: &str, said: &str, key_bits: Option<u32>) -> Named {
    if let Some(spec) = one_of_kernel(name) {
        let bits = key_bits.filter(|_| names::has_key_sizes(spec.family));
        let bits = bits.and_then(|bits| own_key(name, bits));
        return (spec.maybe_bits(bits), Basis::Read);
    }
    // What is known of the cipher stays with it when its mode is not known.
    // How much of the key is its own is not known then.
    let mut unknown = AlgorithmSpec::unknown(format!("volume cipher {}", shown(said)));
    let inside = name
        .rsplit_once('(')
        .and_then(|(_, rest)| rest.split([')', ',']).next());
    if let Some(known) = inside.and_then(one_of_kernel) {
        unknown.pieces = Some(Box::new(Pieces {
            named: vec![known],
            ..Pieces::default()
        }));
    }
    (unknown, Basis::Assumed)
}

/// What protects the data against changes with a key of its own, such as
/// `hmac(sha256)`, and the size of that key in bits.
fn tag(kind: &str, stated: Option<u32>) -> (Named, Option<u32>) {
    let Some(mut spec) = one_of_kernel(kind) else {
        let unknown = AlgorithmSpec::unknown(format!("integrity {}", shown(kind)));
        return ((unknown, Basis::Assumed), stated);
    };
    let bits = stated.or_else(|| match kind.split('(').next() {
        // "The default integrity key size is set to the same as the hash
        // output length" (man cryptsetup-luksFormat).
        Some("hmac") => spec.digest.map(HashAlg::output_bits),
        Some("cmac") => Some(128),
        _ => None,
    });
    if spec.family == Family::Cmac {
        spec = spec.maybe_bits(bits);
    }
    ((spec, Basis::Read), bits)
}

/// How a part of a volume is protected.
#[derive(Default)]
struct Encryption {
    /// `None` when nothing is encrypted
    cipher: Option<Named>,
    /// What protects it against changes, beside the cipher
    tag: Option<Named>,
}

/// Read a specification of dm-crypt. `key_bits`: the size of the whole key.
/// `integrity`: what the header names beside the cipher, with the size of its
/// key when that is stated.
fn encryption(
    spec: &str,
    key_bits: Option<u32>,
    integrity: Option<(&str, Option<u32>)>,
) -> Encryption {
    let name = in_the_kernel(spec);
    if name.contains("cipher_null") {
        return Encryption::default();
    }
    // The name in the kernel can hold both: `authenc(hmac(sha256),xts(aes))`.
    let both = name
        .strip_prefix("authenc(")
        .and_then(|inside| inside.strip_suffix(')')?.split_once("),"));
    let (name, tag) = match (both, integrity) {
        (Some((by, cipher)), _) => (cipher.to_string(), Some(tag(&format!("{by})"), None))),
        // The cipher does it by itself, with its one key.
        (None, Some(("poly1305", _))) => (format!("rfc7539({name},poly1305)"), None),
        (None, None | Some(("none" | "aead", _))) => (name, None),
        (None, Some((by, stated))) => (name, Some(tag(by, stated))),
    };
    let bits = match &tag {
        None => key_bits,
        Some((_, of_tag)) => key_bits
            .zip(*of_tag)
            .and_then(|(all, of_tag)| all.checked_sub(of_tag)),
    };
    Encryption {
        cipher: Some(cipher(&name, spec, bits)),
        tag: tag.map(|(named, _)| named),
    }
}

/// The cipher of a specification of dm-crypt such as `aes-xts-plain64`, with
/// the size of the key in bits. `None` when it encrypts nothing.
pub(in crate::readers) fn dmcrypt_cipher(spec: &str, key_bits: Option<u32>) -> Option<Named> {
    encryption(spec, key_bits, None).cipher
}

// ------------------------------------------------------------------- LUKS

/// A name that a header gives, as it is shown.
fn shown(text: &str) -> String {
    crate::parse::shown(text, 64)
}

/// Why the cipher of a drive with OPAL is not known
pub(in crate::readers) const BY_THE_DRIVE: &str = "the drive encrypts the data itself (OPAL), and \
     the header does not name the cipher";
/// Said of a volume with the cipher `cipher_null`.
const NULL: &str = "the cipher cipher_null encrypts nothing";

/// PBKDF2 with the hash that the header names. A name that is not known is
/// added to `unknown`.
fn pbkdf2(hash: &str, unknown: &mut Vec<String>) -> Named {
    let digest = names::digest(hash);
    if digest.is_none() {
        once(unknown, shown(hash));
    }
    let spec = AlgorithmSpec::new(Family::Pbkdf2).maybe_digest(digest);
    (spec, Basis::Read)
}

impl Container {
    /// Say which names of hashes are not known.
    fn hashes_not_known(&mut self, names: &[String]) {
        if !names.is_empty() {
            let names = names.join(", ");
            let what = format!("the hash \"{names}\" of PBKDF2");
            self.fact("protection.kdf.notRecognised", what);
            self.fact("luks.hash", names);
        }
    }
}

/// Read the header of a volume.
pub(super) fn read(view: &mut FileView, head: &[u8], file: &str) -> Container {
    let version = head
        .get(6..8)
        .and_then(|version| Some(u16::from_be_bytes(version.try_into().ok()?)));
    let unread = |why: String| {
        let mut volume = Container::new(format!("LUKS volume: {file}"), "LUKS volume");
        volume.protection = "not read".to_string();
        volume.unread = Some(why);
        volume
    };
    match version {
        Some(1) => luks1(head, file).unwrap_or_else(|| unread("the header is cut off".to_string())),
        Some(2) => luks2(view, head, file),
        Some(other) => unread(format!("version {other} of the header is not known")),
        None => unread("the header is cut off".to_string()),
    }
}

/// `None` when the header is cut off.
fn luks1(head: &[u8], file: &str) -> Option<Container> {
    let cipher_name = padded_text(head.get(8..40)?);
    let cipher_mode = padded_text(head.get(40..72)?);
    let hash = padded_text(head.get(72..104)?);
    let key_bytes = be_u32(head.get(108..)?)?;
    let digest_iterations = be_u32(head.get(164..)?)?;
    let mut volume = Container::new(format!("LUKS volume: {file}"), "LUKS1 volume");
    let spec = format!("{cipher_name}-{cipher_mode}");
    volume.cipher = dmcrypt_cipher(&spec, key_bytes.checked_mul(8));
    if volume.cipher.is_none() {
        volume.not_encrypted(true, NULL);
    }
    volume.fact("luks.cipher", spec);
    let mut unknown = Vec::new();
    volume.kdf = Some(pbkdf2(&hash, &mut unknown));
    volume.hashes_not_known(&unknown);
    // Eight key slots of 48 bytes from offset 208: a marker, the iteration
    // count, then salt and offsets.
    let mut active = 0u32;
    let mut lowest: Option<u64> = None;
    for slot in 0..8usize {
        let at = 208 + slot * 48;
        let entry = head.get(at..at + 48)?;
        if be_u32(entry)? == 0x00AC_71F3 {
            active += 1;
            let iterations = u64::from(be_u32(entry.get(4..)?)?);
            lowest = Some(lowest.map_or(iterations, |have| have.min(iterations)));
        }
    }
    volume.iterations = lowest;
    volume.fact("luks.keySlots.active", active.to_string());
    volume.fact(
        "luks.masterKeyDigest.iterations",
        digest_iterations.to_string(),
    );
    Some(volume)
}

/// What the header of LUKS2 says of the volume, in JSON.
fn description(view: &mut FileView, head: &[u8]) -> Result<Map<String, Value>, &'static str> {
    let size = head
        .get(8..16)
        .and_then(|size| Some(u64::from_be_bytes(size.try_into().ok()?)))
        .ok_or("the header is cut off")?;
    if !(8192..=4 * 1024 * 1024).contains(&size) {
        return Err("the size of the header is out of range");
    }
    let not_read = "the header's description of the volume could not be read";
    let length = usize::try_from(size - 4096).map_err(|_| not_read)?;
    let area = view.read_at(4096, length).map_err(|_| not_read)?;
    let end = area.iter().position(|b| *b == 0).unwrap_or(area.len());
    match serde_json::from_slice(area.get(..end).unwrap_or(&area)) {
        Ok(Value::Object(meta)) => Ok(meta),
        _ => Err(not_read),
    }
}

/// The number of bits for a size in bytes at this place.
fn bits_at(value: &Value, place: &str) -> Option<u32> {
    let bytes = value.pointer(place)?.as_u64()?;
    u32::try_from(bytes.checked_mul(8)?).ok()
}

fn text_at<'a>(value: &'a Value, place: &str) -> Option<&'a str> {
    value.pointer(place)?.as_str()
}

/// The texts of a list.
fn list_at<'a>(value: &'a Value, place: &str) -> Vec<&'a str> {
    let list = value.pointer(place).and_then(Value::as_array);
    list.into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect()
}

/// What the slots for the keys say.
#[derive(Default)]
struct Slots {
    /// How many hold a key
    count: usize,
    /// The size in bits of the key in each
    keys: BTreeMap<String, u32>,
    /// The names of the derivations
    kinds: Vec<String>,
    /// The derivations, each with its fewest rounds, if it counts them
    derivations: Vec<(Option<u64>, Named)>,
    /// The names of hashes that are not known
    hashes: Vec<String>,
    /// What Argon2 costs in the slot where it costs least: passes, memory in
    /// KiB, lanes
    argon2: Option<[Option<u64>; 3]>,
    /// The ciphers that lock the keys, as they are named and as they are read
    locks: Vec<(String, Named)>,
    /// Whether a key stands in the clear
    open: bool,
    /// The change of the volume that was begun and is not finished
    change: Option<String>,
    /// What could not be read
    unread: Option<&'static str>,
}

impl Slots {
    fn new(meta: &Map<String, Value>) -> Self {
        let mut slots = Self::default();
        let Some(all) = meta.get("keyslots").and_then(Value::as_object) else {
            slots.unread = Some("the header has no list of key slots");
            return slots;
        };
        if all.len() > MOST {
            slots.unread = Some("the header has more key slots than are read");
        }
        for (name, slot) in all.iter().take(MOST) {
            // It keeps what is needed to go on after a stop, and no key.
            if text_at(slot, "/type") == Some("reencrypt") {
                let mode = text_at(slot, "/mode").unwrap_or("reencrypt");
                slots.change = Some(shown(mode));
                continue;
            }
            slots.count += 1;
            if let Some(bits) = bits_at(slot, "/key_size") {
                slots.keys.insert(name.clone(), bits);
            }
            slots.derivation(slot);
            if let Some(spec) = text_at(slot, "/area/encryption") {
                match dmcrypt_cipher(spec, bits_at(slot, "/area/key_size")) {
                    Some(lock) => once(&mut slots.locks, (shown(spec), lock)),
                    None => slots.open = true,
                }
            }
        }
        // The one that is the weakest comes first: a finding on the number of
        // rounds names it.
        slots
            .derivations
            .sort_by_key(|(rounds, _)| rounds.unwrap_or(u64::MAX));
        slots
    }

    /// How the password of a slot becomes a key.
    fn derivation(&mut self, slot: &Value) {
        let Some(kind) = text_at(slot, "/kdf/type") else {
            self.unread = Some("a key slot names no key derivation");
            return;
        };
        once(&mut self.kinds, shown(kind));
        let number = |place: &str| slot.pointer(place).and_then(Value::as_u64);
        let argon2 = |set: &str| (AlgorithmSpec::new(Family::Argon2).set(set), Basis::Read);
        let (rounds, named) = match kind {
            "pbkdf2" => {
                let hash = text_at(slot, "/kdf/hash").unwrap_or_default();
                let named = pbkdf2(hash, &mut self.hashes);
                (number("/kdf/iterations"), named)
            }
            "argon2i" => (None, argon2("Argon2i")),
            "argon2id" => (None, argon2("Argon2id")),
            other => {
                let what = format!("key derivation {}", shown(other));
                (None, (AlgorithmSpec::unknown(what), Basis::Assumed))
            }
        };
        let mut stated = rounds.is_some() || named.0.family == Family::Unknown;
        if named.0.family == Family::Argon2 {
            let costs = [
                number("/kdf/time"),
                number("/kdf/memory"),
                number("/kdf/cpus"),
            ];
            let work = |[passes, memory, _]: [Option<u64>; 3]| {
                let passes = passes.unwrap_or_default();
                passes.saturating_mul(memory.unwrap_or_default())
            };
            stated = matches!(costs, [Some(_), Some(_), _]);
            if stated && self.argon2.is_none_or(|have| work(costs) < work(have)) {
                self.argon2 = Some(costs);
            }
        }
        if !stated {
            self.unread = Some("a key slot does not state the cost of its key derivation");
        }
        match self.derivations.iter_mut().find(|(_, have)| *have == named) {
            Some((have, _)) => {
                *have = match (*have, rounds) {
                    (Some(have), Some(rounds)) => Some(have.min(rounds)),
                    (have, rounds) => have.or(rounds),
                }
            }
            None => self.derivations.push((rounds, named)),
        }
    }

    /// The size of the key for a part of the volume: that of the slots whose
    /// digest stands for this part. Where no digest does, that of all slots
    /// when they agree.
    fn key_of(&self, part: &str, meta: &Map<String, Value>) -> Option<u32> {
        let digests = meta.get("digests").and_then(Value::as_object);
        let of_part = digests
            .into_iter()
            .flat_map(Map::values)
            .filter(|digest| list_at(digest, "/segments").contains(&part))
            .flat_map(|digest| list_at(digest, "/keyslots"))
            .find_map(|slot| self.keys.get(slot).copied());
        of_part.or_else(|| {
            let mut sizes = self.keys.values();
            let first = *sizes.next()?;
            sizes.all(|size| *size == first).then_some(first)
        })
    }
}

/// What the parts of the data say.
#[derive(Default)]
struct Parts {
    /// The specifications of the ciphers, as they are named
    specs: Vec<String>,
    ciphers: Vec<Named>,
    /// What protects against changes, as it is named
    integrity: Vec<String>,
    tags: Vec<Named>,
    /// Whether a part is not encrypted, because a change is not finished
    plain: bool,
    /// Whether a part has the cipher that does nothing
    null: bool,
    /// Whether the drive encrypts by itself
    drive: bool,
    /// What could not be read
    unread: Option<&'static str>,
}

impl Parts {
    fn new(meta: &Map<String, Value>, slots: &Slots) -> Self {
        let mut parts = Self::default();
        // How a part was before a change, or will be behind it, is kept in
        // the same list with the mark `backup-...`. It is no part of its own.
        let is_backup = |part: &Value| {
            let marks = list_at(part, "/flags");
            marks.iter().any(|mark| mark.starts_with("backup-"))
        };
        let segments = meta.get("segments").and_then(Value::as_object);
        let mut all: Vec<(&String, &Value)> = segments
            .into_iter()
            .flatten()
            .filter(|(_, part)| !is_backup(part))
            .collect();
        all.sort_by_key(|(name, _)| name.parse::<u32>().unwrap_or(u32::MAX));
        if all.is_empty() {
            parts.unread = Some("the header names no encryption for the data");
        } else if all.len() > MOST {
            parts.unread = Some("the volume has more parts than are read");
        }
        for (name, part) in all.into_iter().take(MOST) {
            parts.add(name, part, meta, slots);
        }
        parts
    }

    fn add(&mut self, name: &str, part: &Value, meta: &Map<String, Value>, slots: &Slots) {
        let kind = text_at(part, "/type").unwrap_or("crypt");
        // OPAL: "HW-based encryption configured on SED OPAL locking range".
        let of_drive = matches!(kind, "hw-opal" | "hw-opal-crypt");
        self.drive |= of_drive;
        match (kind, text_at(part, "/encryption")) {
            ("linear", _) => self.plain = true,
            ("hw-opal", _) => {}
            (_, None) => self.unread = Some("the header names no encryption for the data"),
            (_, Some(spec)) => {
                // The slot has the key for the drive in front of the other.
                let for_drive = of_drive.then_some("/opal_key_size");
                let for_drive = for_drive.and_then(|place| bits_at(part, place));
                let key = slots
                    .key_of(name, meta)
                    .and_then(|all| all.checked_sub(for_drive.unwrap_or_default()));
                let by = text_at(part, "/integrity/type");
                let found = encryption(
                    spec,
                    key,
                    by.map(|kind| (kind, bits_at(part, "/integrity/key_size"))),
                );
                once(&mut self.specs, shown(spec));
                match found.cipher {
                    Some(cipher) => once(&mut self.ciphers, cipher),
                    None => self.null = true,
                }
                if let Some(tag) = found.tag {
                    once(&mut self.tags, tag);
                }
                if let Some(kind) = by.filter(|kind| *kind != "none") {
                    once(&mut self.integrity, shown(kind));
                }
            }
        }
    }
}

fn luks2(view: &mut FileView, head: &[u8], file: &str) -> Container {
    let mut volume = Container::new(format!("LUKS volume: {file}"), "LUKS2 volume");
    let meta = match description(view, head) {
        Ok(meta) => meta,
        Err(why) => {
            volume.unread = Some(why.to_string());
            return volume;
        }
    };
    let slots = Slots::new(&meta);
    let parts = Parts::new(&meta, &slots);

    // The data.
    let known = !parts.ciphers.is_empty() || parts.drive || parts.unread.is_some();
    if parts.plain {
        let why = "a change by cryptsetup reencrypt was begun and is not finished";
        volume.not_encrypted(!known, why);
    } else if parts.null {
        volume.not_encrypted(!known, NULL);
    }
    if !parts.specs.is_empty() {
        volume.fact("luks.cipher", parts.specs.join(", "));
    }
    if !parts.integrity.is_empty() {
        volume.fact("luks.integrity", parts.integrity.join(", "));
    }
    let mut unread = parts.unread.or(slots.unread);
    if parts.drive {
        volume.fact("luks.hardwareEncryption", "OPAL");
        if parts.ciphers.is_empty() {
            unread = Some(BY_THE_DRIVE);
        }
    }
    volume.unread = unread.map(str::to_string);
    let mandatory = meta.get("config").map(|config| {
        let place = "/requirements/mandatory";
        list_at(config, place).contains(&"offline-reencrypt")
    });
    let offline = (mandatory == Some(true)).then(|| "offline".to_string());
    if let Some(change) = slots.change.or(offline) {
        volume.fact("luks.reencryption", change);
    }

    // What locks the keys, where it is another cipher than that of the data.
    let locks: Vec<(String, Named)> = slots
        .locks
        .into_iter()
        .filter(|(_, lock)| !parts.ciphers.contains(lock))
        .collect();
    if !locks.is_empty() {
        let names: Vec<&str> = locks.iter().map(|(name, _)| name.as_str()).collect();
        volume.fact("luks.keySlots.cipher", names.join(", "));
    }
    if slots.open {
        volume.protection = "none".to_string();
    }

    // How a password becomes the key of a slot.
    for (rounds, (function, _)) in &slots.derivations {
        volume.rounds.add(function, *rounds);
    }
    volume.hashes_not_known(&slots.hashes);
    volume.fact("luks.keySlots.active", slots.count.to_string());
    if !slots.kinds.is_empty() {
        volume.fact("luks.keySlots.kdf", slots.kinds.join(", "));
    }
    if let Some(costs) = slots.argon2 {
        let names = [
            "protection.kdf.passes",
            "protection.kdf.memoryKiB",
            "protection.kdf.parallelism",
        ];
        for (name, cost) in names.into_iter().zip(costs) {
            if let Some(cost) = cost {
                volume.fact(name, cost.to_string());
            }
        }
    }

    let mut ciphers = parts.ciphers.into_iter();
    let mut derivations = slots.derivations.into_iter().map(|(_, named)| named);
    let mut tags = parts.tags.into_iter();
    volume.cipher = ciphers.next();
    volume.kdf = derivations.next();
    volume.mac = tags.next();
    let more = |role, function: Function, (spec, basis): Named| (role, function, spec, basis);
    volume.further = ciphers
        .map(|named| more(super::CONTENT, Function::Encrypt, named))
        .chain(derivations.map(|named| more(super::DERIVATION, Function::Keyderive, named)))
        .chain(tags.map(|named| more(super::INTEGRITY, Function::Tag, named)))
        .chain(
            locks
                .into_iter()
                .map(|(_, named)| more("keyWrapAlgorithm", Function::Encrypt, named)),
        )
        .collect();
    volume
}

#[cfg(test)]
mod tests {
    use super::super::tests::{luks1_header, scan};
    use super::*;
    use crate::model::{Asset, Found, Inventory, Occurrence};
    use crate::readers::keys;

    const XTS: &str = "aes-xts-plain64";
    const ARGON2: &str = r#"{"type":"argon2id","time":4,"memory":1048576,"cpus":4}"#;

    /// What is said of a volume.
    struct Answer {
        /// The algorithms, in the order of the alphabet
        algorithms: Vec<String>,
        volume: Asset,
        /// The rule and the text of each finding on the volume
        findings: Vec<(&'static str, String)>,
    }

    impl Answer {
        fn says(&self, name: &str) -> &str {
            self.volume.properties.get(name).map_or("", String::as_str)
        }

        fn rules(&self) -> Vec<&'static str> {
            self.findings.iter().map(|(rule, _)| *rule).collect()
        }

        fn has(&self, rule: &str) -> bool {
            self.rules().contains(&rule)
        }
    }

    fn answer(header: &[u8]) -> Answer {
        let found = scan("disk.img", header);
        let specs = found.assets.iter().filter_map(Asset::spec);
        let mut algorithms: Vec<String> = specs.map(AlgorithmSpec::name).collect();
        algorithms.sort();
        let volume = found.assets.iter().find(|a| a.name.starts_with("LUKS"));
        let volume = volume.unwrap().clone();
        let mut inventory = Inventory::new(100);
        inventory.absorb(found);
        inventory.finish();
        crate::assess::assess(&mut inventory);
        let findings = inventory.findings.iter();
        Answer {
            algorithms,
            findings: findings
                .filter(|finding| finding.asset_name == volume.name)
                .map(|finding| (finding.rule, finding.message.clone()))
                .collect(),
            volume,
        }
    }

    /// The header of a volume of LUKS2 with this description.
    fn header(json: &str) -> Vec<u8> {
        let size = (4097 + json.len()).max(16384).next_multiple_of(4096);
        let mut file = vec![0u8; size];
        file[..6].copy_from_slice(MAGIC);
        file[6..8].copy_from_slice(&2u16.to_be_bytes());
        file[8..16].copy_from_slice(&u64::try_from(size).unwrap().to_be_bytes());
        file[4096..4096 + json.len()].copy_from_slice(json.as_bytes());
        file
    }

    /// A key slot: the size of its key in bytes, its derivation, and the
    /// cipher that locks the key.
    fn slot(number: u32, key: u32, kdf: &str, lock: &str) -> String {
        format!(
            r#""{number}":{{"type":"luks2","key_size":{key},"af":{{"type":"luks1","stripes":4000,
            "hash":"sha256"}},"area":{{"type":"raw","offset":"32768","size":"258048",
            "encryption":"{lock}","key_size":64}},"kdf":{kdf}}}"#
        )
    }

    fn pbkdf2_of(hash: &str, rounds: u64) -> String {
        format!(r#"{{"type":"pbkdf2","hash":"{hash}","iterations":{rounds},"salt":"RklMTA=="}}"#)
    }

    /// A part of the data. `more`: further members, with a comma in front.
    fn part(number: u32, spec: &str, more: &str) -> String {
        format!(
            r#""{number}":{{"type":"crypt","offset":"16777216","size":"dynamic","iv_tweak":"0",
            "encryption":"{spec}","sector_size":512{more}}}"#
        )
    }

    /// A digest, which says for which parts of the data the keys are.
    fn digest(number: u32, slots: &str, parts: &str) -> String {
        format!(
            r#""{number}":{{"type":"pbkdf2","keyslots":[{slots}],"segments":[{parts}],
            "hash":"sha256","iterations":120000,"salt":"RklMTA==","digest":"RklMTA=="}}"#
        )
    }

    fn luks2(slots: &[String], parts: &[String], digests: &[String]) -> Vec<u8> {
        header(&format!(
            r#"{{"keyslots":{{{}}},"tokens":{{}},"segments":{{{}}},"digests":{{{}}},
            "config":{{"json_size":"12288","keyslots_size":"16744448"}}}}"#,
            slots.join(","),
            parts.join(","),
            digests.join(",")
        ))
    }

    /// A volume with one key slot and one part.
    fn simple(key: u32, spec: &str, more: &str) -> Vec<u8> {
        luks2(
            &[slot(0, key, ARGON2, XTS)],
            &[part(0, spec, more)],
            &[digest(0, "\"0\"", "\"0\"")],
        )
    }

    #[test]
    fn a_cipher_is_read_in_every_form_of_dm_crypt() {
        for (spec, bits, name) in [
            ("aes-xts-plain64", 512, "AES-256-XTS"),
            ("aes-xts-plain64", 256, "AES-128-XTS"),
            ("AES-XTS-Plain64", 512, "AES-256-XTS"),
            ("aes-xts-essiv:sha256", 512, "AES-256-XTS"),
            ("aes-cbc-essiv:sha256", 256, "AES-256-CBC"),
            ("aes-cbc-plain", 128, "AES-128-CBC"),
            // The short forms of the first versions.
            ("aes-plain", 128, "AES-128-CBC"),
            ("aes", 256, "AES-256-CBC"),
            ("aes-ecb", 256, "AES-256-ECB"),
            ("aes-ctr-plain64", 192, "AES-192-CTR"),
            ("aes-hctr2-plain64", 256, "AES-256-HCTR2"),
            ("aes-gcm-random", 256, "AES-256-GCM"),
            ("serpent-xts-plain64", 512, "Serpent-256-XTS"),
            ("twofish-cbc-essiv:sha256", 256, "Twofish-256-CBC"),
            ("camellia-xts-plain64", 512, "CAMELLIA-256-XTS"),
            ("aria-xts-plain64", 512, "ARIA-256-XTS"),
            ("sm4-xts-plain64", 256, "SM4-XTS"),
            ("cast5-cbc-essiv:sha256", 128, "CAST5-128-CBC"),
            ("cast6-xts-plain64", 512, "CAST6-256-XTS"),
            ("blowfish-cbc-essiv:sha256", 128, "Blowfish-128-CBC"),
            ("des-cbc-plain", 64, "DES-CBC"),
            ("des3_ede-cbc-plain", 192, "3DES-168-CBC"),
            ("capi:xts(aes)-plain64", 512, "AES-256-XTS"),
            ("capi:cbc(aes)-essiv:sha256", 256, "AES-256-CBC"),
        ] {
            let (cipher, basis) = dmcrypt_cipher(spec, Some(bits)).unwrap();
            // A key of Triple DES loses its parity bits where it is written.
            let mut out = Found::new();
            keys::emit_algorithm(&mut out, &cipher, basis, &Occurrence::at("x"), &[], None);
            assert_eq!(out.assets[0].name, name, "{spec}");
            assert_eq!(basis, Basis::Read, "{spec}");
        }
        for spec in ["cipher_null-ecb", "cipher_null", "null", "null-ecb"] {
            assert!(dmcrypt_cipher(spec, Some(256)).is_none(), "{spec}");
        }
    }

    #[test]
    fn a_mode_that_is_not_known_is_said_and_the_cipher_stays() {
        for spec in [
            "aes-wide-plain64",
            "aes-lrw-benbi",
            "aes-",
            "",
            "kuznyechik-xts-plain64",
            "xchacha12,aes-adiantum-plain64",
            "aegis128-random",
        ] {
            let (found, basis) = dmcrypt_cipher(spec, Some(512)).unwrap();
            assert_eq!(found.name(), format!("Unknown (volume cipher {spec})"));
            assert_eq!(basis, Basis::Assumed);
        }
        let old = luks1_header(b"des3_ede", b"wide-plain", b"sha256", 24, &[90_000]);
        let rules = answer(&old).rules();
        assert_eq!(rules, ["weak/triple-des", "review/not-identified"]);
    }

    #[test]
    fn every_hash_of_a_password_is_named() {
        for (hash, name) in [
            ("sha1", "PBKDF2-SHA-1"),
            ("sha224", "PBKDF2-SHA-224"),
            ("sha256", "PBKDF2-SHA-256"),
            ("SHA256", "PBKDF2-SHA-256"),
            ("sha384", "PBKDF2-SHA-384"),
            ("sha512", "PBKDF2-SHA-512"),
            ("sha3-256", "PBKDF2-SHA3-256"),
            ("blake2b-512", "PBKDF2-BLAKE2b-512"),
            ("blake2s-256", "PBKDF2-BLAKE2s-256"),
            ("sm3", "PBKDF2-SM3"),
            ("md5", "PBKDF2-MD5"),
            ("ripemd160", "PBKDF2-RIPEMD-160"),
            ("whirlpool", "PBKDF2-Whirlpool"),
        ] {
            let slots = [slot(0, 64, &pbkdf2_of(hash, 900_000), XTS)];
            let whole = [digest(0, "\"0\"", "\"0\"")];
            for volume in [
                luks1_header(b"aes", b"xts-plain64", hash.as_bytes(), 64, &[900_000]),
                luks2(&slots, &[part(0, XTS, "")], &whole),
            ] {
                let volume = answer(&volume);
                assert_eq!(volume.algorithms, ["AES-256-XTS", name], "{hash}");
                assert!(!volume.has("review/not-identified"), "{hash}");
                assert!(!volume.has("protection/low-iteration-count"), "{hash}");
                assert_eq!(volume.has("weak/broken-hash"), hash == "md5", "{hash}");
            }
        }
    }

    #[test]
    fn a_hash_that_is_not_known_is_said_and_few_rounds_still_count() {
        let slots = [slot(0, 64, &pbkdf2_of("xyz160", 100), XTS)];
        let whole = [digest(0, "\"0\"", "\"0\"")];
        for volume in [
            luks1_header(b"aes", b"xts-plain64", b"xyz160", 64, &[100]),
            luks2(&slots, &[part(0, XTS, "")], &whole),
        ] {
            let volume = answer(&volume);
            assert_eq!(volume.algorithms, ["AES-256-XTS", "PBKDF2"]);
            assert_eq!(volume.says("luks.hash"), "xyz160");
            let texts: Vec<&str> = volume.findings.iter().map(|(_, m)| m.as_str()).collect();
            assert_eq!(
                texts,
                [
                    "The password-based protection uses PBKDF2 with 100 iterations, below the \
                     recommended minimum of 1000.",
                    "Not identified: the hash \"xyz160\" of PBKDF2, which this tool does not know."
                ]
            );
        }
    }

    /// Every slot opens the volume, so the order of two changes nothing.
    #[test]
    fn every_key_slot_counts_in_any_order() {
        let many = pbkdf2_of("sha512", 2_000_000);
        let few = pbkdf2_of("sha1", 500);
        for (first, second) in [(&many, &few), (&few, &many)] {
            let volume = answer(&luks2(
                &[slot(0, 64, first, XTS), slot(1, 64, second, XTS)],
                &[part(0, XTS, "")],
                &[digest(0, "\"0\",\"1\"", "\"0\"")],
            ));
            let both = ["AES-256-XTS", "PBKDF2-SHA-1", "PBKDF2-SHA-512"];
            assert_eq!(volume.algorithms, both);
            assert_eq!(volume.says("luks.keySlots.active"), "2");
            assert_eq!(volume.says("luks.keySlots.kdf"), "pbkdf2");
            assert_eq!(volume.says("protection.kdf.iterations"), "500");
            let few = "The password-based protection uses PBKDF2-SHA-1 with 500 iterations, \
                       below the recommended minimum of 1000.";
            assert!(volume.findings.iter().any(|(_, text)| text == few));
            assert!(volume.has("lifecycle/hash-function-ends"));
        }
        // The same hash in both, once with few rounds.
        let more = pbkdf2_of("sha256", 1_000_000);
        let less = pbkdf2_of("sha256", 999);
        for (first, second) in [(&more, &less), (&less, &more)] {
            let volume = answer(&luks2(
                &[slot(0, 64, first, XTS), slot(1, 64, second, XTS)],
                &[part(0, XTS, "")],
                &[],
            ));
            assert_eq!(volume.algorithms, ["AES-256-XTS", "PBKDF2-SHA-256"]);
            assert_eq!(volume.says("protection.kdf.iterations"), "999");
            assert_eq!(volume.rules(), ["protection/low-iteration-count"]);
        }
    }

    #[test]
    fn argon2_is_named_beside_pbkdf2_and_with_its_lowest_cost() {
        let weak = r#"{"type":"argon2id","time":1,"memory":32,"cpus":1}"#;
        let counted = pbkdf2_of("sha256", 900_000);
        for kdfs in [[ARGON2, weak, &counted], [&counted, weak, ARGON2]] {
            let slots: Vec<String> = (0..).zip(kdfs).map(|(n, k)| slot(n, 64, k, XTS)).collect();
            let volume = answer(&luks2(&slots, &[part(0, XTS, "")], &[]));
            let all = ["AES-256-XTS", "Argon2id", "PBKDF2-SHA-256"];
            assert_eq!(volume.algorithms, all);
            assert_eq!(volume.says("protection.kdf.passes"), "1");
            assert_eq!(volume.says("protection.kdf.memoryKiB"), "32");
            assert_eq!(volume.says("protection.kdf.parallelism"), "1");
            assert_eq!(volume.says("protection.kdf.iterations"), "900000");
            assert_eq!(volume.rules(), [""; 0]);
        }
        let other = r#"{"type":"scrypt","n":2}"#;
        let volume = luks2(&[slot(0, 64, other, XTS)], &[part(0, XTS, "")], &[]);
        assert_eq!(answer(&volume).rules(), ["review/not-identified"]);
    }

    /// The forms and the sizes of the keys are those of the test
    /// `luks2-integrity-test` of cryptsetup.
    #[test]
    fn the_key_against_changes_is_not_the_one_of_the_cipher() {
        let none: Option<&str> = None;
        for (spec, by, bits, own, cipher, tag) in [
            (
                "aes-cbc-essiv:sha256",
                "hmac(sha256)",
                384,
                None,
                "AES-128-CBC",
                Some("HMAC-SHA-256"),
            ),
            (
                "aes-xts-plain64",
                "hmac(sha256)",
                512,
                None,
                "AES-128-XTS",
                Some("HMAC-SHA-256"),
            ),
            (
                "aes-xts-random",
                "hmac(sha256)",
                768,
                None,
                "AES-256-XTS",
                Some("HMAC-SHA-256"),
            ),
            (
                "aes-xts-essiv:sha256",
                "hmac(sha512)",
                1024,
                None,
                "AES-256-XTS",
                Some("HMAC-SHA-512"),
            ),
            (
                "aes-xts-plain64",
                "hmac(sha1)",
                672,
                None,
                "AES-256-XTS",
                Some("HMAC-SHA-1"),
            ),
            (
                "aes-xts-plain64",
                "hmac(sha512)",
                1304,
                Some(792),
                "AES-256-XTS",
                Some("HMAC-SHA-512"),
            ),
            (
                "aes-xts-plain64",
                "cmac(aes)",
                384,
                None,
                "AES-128-XTS",
                Some("CMAC-AES-128"),
            ),
            ("aes-gcm-random", "aead", 128, None, "AES-128-GCM", none),
            ("aes-gcm-plain64", "aead", 256, None, "AES-256-GCM", none),
            ("aes-ccm-random", "aead", 152, None, "AES-128-CCM", none),
            ("aes-ccm-random", "aead", 280, None, "AES-256-CCM", none),
            (
                "chacha20-plain64",
                "poly1305",
                256,
                None,
                "ChaCha20-Poly1305",
                none,
            ),
            (
                "chacha20-random",
                "poly1305",
                256,
                None,
                "ChaCha20-Poly1305",
                none,
            ),
            ("aes-xts-plain64", "none", 512, None, "AES-256-XTS", none),
        ] {
            let found = encryption(spec, Some(bits), Some((by, own)));
            let what = format!("{spec} with {by}");
            assert_eq!(found.cipher.unwrap().0.name(), cipher, "{what}");
            let found = found.tag.map(|(spec, _)| spec.name());
            assert_eq!(found.as_deref(), tag, "{what}");
        }
        let both = "capi:authenc(hmac(sha256),xts(aes))-random";
        let found = encryption(both, Some(768), None);
        assert_eq!(found.cipher.unwrap().0.name(), "AES-256-XTS");
        assert_eq!(found.tag.unwrap().0.name(), "HMAC-SHA-256");
    }

    #[test]
    fn a_volume_names_what_protects_it_against_changes() {
        let plain = r#","integrity":{"type":"hmac(sha1)","journal_encryption":"none"}"#;
        let volume = answer(&simple(84, XTS, plain));
        let all = ["AES-256-XTS", "Argon2id", "HMAC-SHA-1"];
        assert_eq!(volume.algorithms, all);
        assert_eq!(volume.says("luks.integrity"), "hmac(sha1)");
        assert_eq!(volume.rules(), ["lifecycle/hash-function-ends"]);
        // The key for it has a size of its own.
        let sized = r#","integrity":{"type":"hmac(sha256)","key_size":33}"#;
        let volume = answer(&simple(97, XTS, sized));
        let all = ["AES-256-XTS", "Argon2id", "HMAC-SHA-256"];
        assert_eq!(volume.algorithms, all);
        assert_eq!(volume.rules(), [""; 0]);
        // A name that is not known is said, and what is known stays.
        let odd = r#","integrity":{"type":"xyz(sha256)","key_size":32}"#;
        let volume = answer(&simple(96, XTS, odd));
        assert!(volume.algorithms.contains(&"AES-256-XTS".to_string()));
        assert_eq!(volume.rules(), ["review/not-identified"]);
        // And without it, as most volumes are.
        let volume = answer(&simple(64, XTS, ""));
        assert_eq!(volume.algorithms, ["AES-256-XTS", "Argon2id"]);
        assert_eq!(volume.says("luks.integrity"), "");
        assert_eq!(volume.says("read"), "");
        assert_eq!(volume.rules(), [""; 0]);
    }

    /// The slot that `cryptsetup reencrypt` adds holds no key: its size is 1.
    fn change(number: u32, mode: &str) -> String {
        format!(
            r#""{number}":{{"type":"reencrypt","key_size":1,"mode":"{mode}",
            "direction":"forward","area":{{"type":"checksum","offset":"1","size":"2"}}}}"#
        )
    }

    /// While the key of a volume is changed, a part has the old cipher and
    /// the old key, and the rest has the new ones.
    #[test]
    fn both_ciphers_of_a_change_are_named() {
        let old = "des3_ede-cbc-plain";
        let backup = |name: &str| format!(r#","flags":["{name}"]"#);
        let volume = answer(&luks2(
            &[
                slot(0, 24, &pbkdf2_of("sha256", 900_000), XTS),
                slot(1, 64, ARGON2, XTS),
                change(2, "reencrypt"),
            ],
            &[
                part(0, XTS, ""),
                part(1, old, ""),
                part(2, old, &backup("backup-previous")),
                part(3, "twofish-xts-plain64", &backup("backup-final")),
            ],
            &[
                digest(0, "\"0\"", "\"1\",\"2\""),
                digest(1, "\"1\"", "\"0\",\"3\""),
            ],
        ));
        assert_eq!(
            volume.algorithms,
            ["3DES-168-CBC", "AES-256-XTS", "Argon2id", "PBKDF2-SHA-256"]
        );
        assert_eq!(volume.says("luks.reencryption"), "reencrypt");
        assert_eq!(volume.says("luks.keySlots.active"), "2");
        assert_eq!(volume.says("luks.cipher"), format!("{XTS}, {old}"));
        assert_eq!(volume.says("protection"), "password");
        assert_eq!(volume.rules(), ["weak/triple-des"]);
        // The older way, with the volume closed, is one word in the header.
        let word = r#"{"keyslots":{},"segments":{"0":{"encryption":"aes-xts-plain64"}},
            "config":{"requirements":{"mandatory":["offline-reencrypt"]}}}"#;
        assert_eq!(answer(&header(word)).says("luks.reencryption"), "offline");
    }

    #[test]
    fn a_part_that_is_not_encrypted_is_a_finding() {
        let clear = r#""1":{"type":"linear","offset":"0","size":"dynamic"}"#.to_string();
        let slots = [slot(0, 64, ARGON2, XTS), change(1, "encrypt")];
        let begun = answer(&luks2(&slots, &[part(0, XTS, ""), clear.clone()], &[]));
        assert_eq!(begun.algorithms, ["AES-256-XTS", "Argon2id"]);
        assert_eq!(begun.says("luks.reencryption"), "encrypt");
        assert_eq!(begun.says("protection"), "password");
        let why = "a change by cryptsetup reencrypt was begun and is not finished";
        assert_eq!(
            begun.findings,
            [(
                "weak/no-encryption",
                format!("Part of the volume is not encrypted: {why}.")
            )]
        );
        // Nothing is encrypted yet. That is said once.
        let none = answer(&luks2(&slots, &[clear], &[]));
        assert_eq!(none.says("protection"), "none");
        assert_eq!(
            none.findings,
            [(
                "weak/no-encryption",
                format!("The volume is not encrypted: {why}.")
            )]
        );
    }

    #[test]
    fn a_cipher_that_does_nothing_is_a_finding() {
        let one = luks1_header(b"cipher_null", b"ecb", b"sha256", 32, &[900_000]);
        for volume in [one, simple(32, "cipher_null-ecb", "")] {
            let volume = answer(&volume);
            assert_eq!(volume.says("protection"), "none");
            assert_eq!(volume.says("luks.cipher"), "cipher_null-ecb");
            let text = "The volume is not encrypted: the cipher cipher_null encrypts nothing.";
            let all = [("weak/no-encryption", text.to_string())];
            assert_eq!(volume.findings, all);
        }
    }

    /// The cipher that locks the key in a slot can be another one than that
    /// of the data.
    #[test]
    fn the_cipher_of_a_key_slot_counts() {
        let volume = |lock: &str| {
            answer(&luks2(
                &[slot(0, 64, ARGON2, lock)],
                &[part(0, XTS, "")],
                &[],
            ))
        };
        let old = volume("des3_ede-cbc-plain");
        assert_eq!(old.says("luks.keySlots.cipher"), "des3_ede-cbc-plain");
        assert!(old.has("weak/triple-des"));
        // The same as that of the data, with the same size: said once.
        let same = volume(XTS);
        assert_eq!(same.says("luks.keySlots.cipher"), "");
        assert_eq!(same.rules(), [""; 0]);
        // Locked with nothing: the password of the slot protects nothing.
        let open = volume("cipher_null-ecb");
        assert_eq!(open.says("protection"), "none");
        assert_eq!(open.algorithms, ["AES-256-XTS", "Argon2id"]);
        assert_eq!(open.rules(), ["protection/unencrypted-volume-key"]);
    }

    /// OPAL: the drive encrypts by itself, with or without dm-crypt above.
    #[test]
    fn a_drive_that_encrypts_by_itself_is_said() {
        let of_drive = r#""opal_segment_number":1,"opal_key_size":32,"opal_segment_size":"9""#;
        let both = format!(r#""0":{{"type":"hw-opal-crypt","encryption":"{XTS}",{of_drive}}}"#);
        let volume = answer(&luks2(&[slot(0, 96, ARGON2, XTS)], &[both], &[]));
        assert_eq!(volume.algorithms, ["AES-256-XTS", "Argon2id"]);
        assert_eq!(volume.says("luks.hardwareEncryption"), "OPAL");
        assert_eq!(volume.says("read"), "");
        let only = format!(r#""0":{{"type":"hw-opal",{of_drive}}}"#);
        let volume = answer(&luks2(&[slot(0, 32, ARGON2, XTS)], &[only], &[]));
        assert_eq!(volume.says("luks.hardwareEncryption"), "OPAL");
        let why = "the drive encrypts the data itself (OPAL), and the header does not name the \
                   cipher";
        assert_eq!(volume.says("read.reason"), why);
        assert!(!volume.has("weak/no-encryption"));
    }

    #[test]
    fn what_a_header_does_not_say_is_not_claimed() {
        let old = luks1_header(b"aes", b"xts-plain64", b"sha256", 64, &[900_000]);
        for end in [6, 7, 8, 40, 111, 207, 300, 591] {
            let cut = answer(&old[..end]);
            assert_eq!(cut.says("read.reason"), "the header is cut off", "{end}");
            assert_eq!(cut.says("protection"), "not read", "{end}");
            assert_eq!(cut.algorithms, [""; 0], "{end}");
        }
        let mut third = old;
        third[7] = 3;
        let third = answer(&third);
        assert_eq!(
            third.says("read.reason"),
            "version 3 of the header is not known"
        );
        // The description of LUKS2 ends within the file, or it is not read.
        let whole = simple(64, XTS, "");
        let json = whole[4096..].iter().position(|b| *b == 0).unwrap();
        for end in (8..4096 + json).step_by(97) {
            let cut = answer(&whole[..end]);
            assert_eq!(cut.says("read"), "false", "{end}");
            assert_eq!(cut.algorithms, [""; 0], "{end}");
        }
        let dump = answer(&whole[..4096 + json]);
        assert_eq!(dump.algorithms, ["AES-256-XTS", "Argon2id"]);
        // Nothing that a list lacks is passed over.
        for (json, why) in [
            ("{}", "the header names no encryption for the data"),
            (
                r#"{"segments":{"0":{"encryption":"aes-xts-plain64"}}}"#,
                "the header has no list of key slots",
            ),
            (
                r#"{"keyslots":{"0":{}},"segments":{"0":{"encryption":"aes-xts-plain64"}}}"#,
                "a key slot names no key derivation",
            ),
        ] {
            assert_eq!(answer(&header(json)).says("read.reason"), why, "{json}");
        }
    }

    #[test]
    fn a_header_that_was_made_to_harm_costs_little() {
        let slots: Vec<String> = (0..5000)
            .map(|n| slot(n, 64, &pbkdf2_of(&format!("h{n}"), 5000), &format!("c{n}")))
            .collect();
        let parts: Vec<String> = (0..5000).map(|n| part(n, &format!("d{n}"), "")).collect();
        let volume = answer(&luks2(&slots, &parts, &[]));
        assert_eq!(volume.says("luks.keySlots.active"), "64");
        assert_eq!(
            volume.says("read.reason"),
            "the volume has more parts than are read"
        );
        assert!(volume.algorithms.len() <= 3 * MOST);
        // Any one byte that is wrong: an answer, and nothing of the filler
        // that stands where a salt would be.
        let whole = simple(64, XTS, r#","integrity":{"type":"hmac(sha256)"}"#);
        let json = whole[4096..].iter().position(|b| *b == 0).unwrap();
        for at in 4096..4096 + json {
            for byte in [b'0', b'"', b'{', 0xFF] {
                let mut odd = whole.clone();
                odd[at] = byte;
                let found = scan("disk.img", &odd);
                let mut texts = found.assets.iter().flat_map(|a| a.properties.values());
                assert!(!texts.any(|text| text.contains("RklMTA")));
            }
        }
    }
}
