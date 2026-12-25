//! Kerberos: key tables (`krb5.keytab`) and the encryption types that
//! `krb5.conf` and `kdc.conf` allow.
//!
//! A key table holds long-term keys in the clear, each with its encryption
//! type as a number from the IANA registry "Kerberos Encryption Type
//! Numbers". This reader counts the keys of each type and reports the type:
//! never a key, and no principal name.
//!
//! Kerberos keys are symmetric, so a quantum computer does not break them.
//! They are in the inventory for the types the registry marks as
//! deprecated (single DES, Triple DES, RC4), which are weak today.

use super::conftext::{self, Sep};
use super::{keys, Ctx};
use crate::error::Result;
use crate::fsio::FileView;
use crate::model::{
    AlgorithmSpec, Asset, AssetKind, Basis, Family, Found, Function, HashAlg, MaterialAsset,
    MaterialType, Mode, Occurrence, Protection, ProtocolAsset, ProtocolType, Related, Unread,
};
use crate::parse::looks_like_text;
use sha2::{Digest, Sha256};
use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap};

mod refused;

/// What this reader looks for.
pub const ABOUT: &str = "Kerberos key tables (the encryption type of each key, counted) and the \
     encryption types set in krb5.conf and kdc.conf";

/// Why the type of a key in a key table is not known
pub(super) const TYPE_NOT_KNOWN: &str =
    "the key table names an encryption type this tool does not know";
/// The largest key table read.
const MAX_KEYTAB: u64 = 16 * 1024 * 1024;

/// The encryption types this tool reads: number, registered name, whether
/// the registry marks it deprecated.
pub(crate) static ENCTYPES: &[(u16, &str, bool)] = &[
    (1, "des-cbc-crc", true),
    (2, "des-cbc-md4", true),
    (3, "des-cbc-md5", true),
    (5, "des3-cbc-md5", true),
    (7, "des3-cbc-sha1", true),
    (16, "des3-cbc-sha1-kd", true),
    (17, "aes128-cts-hmac-sha1-96", false),
    (18, "aes256-cts-hmac-sha1-96", false),
    (19, "aes128-cts-hmac-sha256-128", false),
    (20, "aes256-cts-hmac-sha384-192", false),
    (23, "rc4-hmac", true),
    (24, "rc4-hmac-exp", true),
    (25, "camellia128-cts-cmac", false),
    (26, "camellia256-cts-cmac", false),
];

/// The types that `allow_weak_crypto = false` takes out of every list
/// (kdc.conf(5) of MIT Kerberos, "Encryption types").
const WEAK: [u16; 7] = [1, 2, 3, 4, 6, 8, 24];

/// What guards an encryption type against changes: RFC 3961 (single DES has a
/// plain hash), RFC 3962, RFC 8009, RFC 4757 and RFC 6803.
fn mac(number: u16) -> Option<AlgorithmSpec> {
    let hmac = |digest| AlgorithmSpec::new(Family::Hmac).with_digest(digest);
    Some(match number {
        16..=18 => hmac(HashAlg::Sha1),
        19 => hmac(HashAlg::Sha256),
        20 => hmac(HashAlg::Sha384),
        23 | 24 => hmac(HashAlg::Md5),
        25 | 26 => AlgorithmSpec::new(Family::Cmac),
        _ => return None,
    })
}

/// The cipher of an encryption type.
pub(super) fn cipher(number: u16) -> Option<AlgorithmSpec> {
    Some(match number {
        1..=3 => AlgorithmSpec::new(Family::Des).mode(Mode::Cbc),
        5..=7 | 16 => AlgorithmSpec::new(Family::TripleDes)
            .bits(168)
            .mode(Mode::Cbc),
        // CBC with ciphertext stealing: RFC 3962, section 5, RFC 8009,
        // section 1, and RFC 6803.
        17 | 19 => AlgorithmSpec::new(Family::Aes).bits(128).mode(Mode::Cts),
        18 | 20 => AlgorithmSpec::new(Family::Aes).bits(256).mode(Mode::Cts),
        23 => AlgorithmSpec::new(Family::Rc4).bits(128),
        // RFC 4757, section 5: "the key size is actually 56 bits". RFC 6649,
        // section 1: the "56-bit export strength" type.
        24 => AlgorithmSpec::new(Family::Rc4).bits(56),
        25 => AlgorithmSpec::new(Family::Camellia)
            .bits(128)
            .mode(Mode::Cts),
        26 => AlgorithmSpec::new(Family::Camellia)
            .bits(256)
            .mode(Mode::Cts),
        _ => return None,
    })
}

pub(super) fn registered(number: u16) -> Option<(&'static str, bool)> {
    ENCTYPES.iter().find(|e| e.0 == number).map(|e| (e.1, e.2))
}

/// The number of the encryption type that a log names.
pub(super) fn number_of(name: &str) -> Option<u16> {
    let registered = ENCTYPES.iter().find(|e| e.1.eq_ignore_ascii_case(name));
    registered.map(|e| e.0).or_else(|| match *by_name(name) {
        [one] => Some(one),
        _ => None,
    })
}

/// The encryption types a name in a configuration file stands for: a
/// registered name, one of the short forms, or a family (`aes`, `des3`).
fn by_name(name: &str) -> Vec<u16> {
    match name.to_ascii_lowercase().as_str() {
        "aes256-cts-hmac-sha1-96" | "aes256-cts" | "aes256-sha1" => vec![18],
        "aes128-cts-hmac-sha1-96" | "aes128-cts" | "aes128-sha1" => vec![17],
        "aes256-cts-hmac-sha384-192" | "aes256-sha2" => vec![20],
        "aes128-cts-hmac-sha256-128" | "aes128-sha2" => vec![19],
        "aes" => vec![18, 17, 20, 19],
        "des3-cbc-sha1" | "des3-hmac-sha1" | "des3-cbc-sha1-kd" | "des3" => vec![16],
        "des3-cbc-raw" => vec![6],
        "des-cbc-crc" => vec![1],
        "des-cbc-md4" => vec![2],
        "des-cbc-md5" => vec![3],
        "des" => vec![1, 2, 3],
        "arcfour-hmac" | "rc4-hmac" | "arcfour-hmac-md5" | "rc4" => vec![23],
        "arcfour-hmac-exp" | "rc4-hmac-exp" | "arcfour-hmac-md5-exp" => vec![24],
        "camellia256-cts-cmac" | "camellia256-cts" => vec![26],
        "camellia128-cts-cmac" | "camellia128-cts" => vec![25],
        "camellia" => vec![26, 25],
        _ => Vec::new(),
    }
}

struct Cursor<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.at.checked_add(n)?;
        let slice = self.data.get(self.at..end)?;
        self.at = end;
        Some(slice)
    }

    fn u16(&mut self) -> Option<u16> {
        let b = self.take(2)?;
        Some(u16::from_be_bytes([*b.first()?, *b.get(1)?]))
    }

    fn i32(&mut self) -> Option<i32> {
        let b = self.take(4)?;
        Some(i32::from_be_bytes([
            *b.first()?,
            *b.get(1)?,
            *b.get(2)?,
            *b.get(3)?,
        ]))
    }
}

#[derive(Default)]
struct Keys {
    count: u64,
    key_bits: u64,
    seen: Sha256,
}

/// A key table in the format of MIT Kerberos, version 2 (bytes 5, 2): a
/// list of entries, each a principal, a time, a key version and a key.
fn keytab(data: &[u8], rel: &str, name: &str, out: &mut Found) -> bool {
    let mut cursor = Cursor { data, at: 2 };
    let mut by_type: BTreeMap<u16, Keys> = BTreeMap::new();
    let mut realms: BTreeSet<&[u8]> = BTreeSet::new();
    let mut entries = 0u64;
    while let Some(size) = cursor.i32() {
        if size == 0 {
            break;
        }
        let length = usize::try_from(size.unsigned_abs()).unwrap_or(usize::MAX);
        let Some(body) = cursor.take(length) else {
            out.partly_read = true;
            break;
        };
        // A negative size marks a hole left by a removed entry.
        if size < 0 {
            continue;
        }
        let mut entry = Cursor { data: body, at: 0 };
        let parsed = (|| {
            let components = entry.u16()?;
            let realm_len = usize::from(entry.u16()?);
            let realm = entry.take(realm_len)?;
            for _ in 0..components {
                let len = usize::from(entry.u16()?);
                entry.take(len)?;
            }
            entry.take(4)?; // name type
            entry.take(4)?; // time
            entry.take(1)?; // key version, 8 bits
            let enctype = entry.u16()?;
            let key_len = usize::from(entry.u16()?);
            let key = entry.take(key_len)?;
            Some((realm, enctype, key))
        })();
        let Some((realm, enctype, key)) = parsed else {
            out.partly_read = true;
            continue;
        };
        entries += 1;
        realms.insert(realm);
        let slot = by_type.entry(enctype).or_default();
        slot.count += 1;
        slot.key_bits = u64::try_from(key.len()).unwrap_or(0).saturating_mul(8);
        slot.seen.update(key);
    }
    if entries == 0 {
        return false;
    }
    for (enctype, found) in by_type {
        let occurrence = Occurrence::at(rel).symbol(format!("encryption type {enctype}"));
        let (label, deprecated) = registered(enctype).unwrap_or(("not in the registry", false));
        let mut material = MaterialAsset::new(MaterialType::SecretKey);
        material.format = Some("Kerberos key table".to_string());
        material.size_bits = Some(found.key_bits);
        material.secured_by = Some(Protection {
            mechanism: "None".to_string(),
            algorithm: None,
        });
        let mut references = Vec::new();
        let spec = cipher(enctype);
        if let Some(spec) = &spec {
            let reference = keys::emit_algorithm(
                out,
                spec,
                Basis::Read,
                &occurrence,
                &[Function::Encrypt],
                None,
            );
            material.algorithm = Some(reference.clone());
            material.related.push(Related::new("algorithm", &reference));
            references.push(reference);
        }
        // The keys of a principal come from its password, so the
        // identifier is that of the place and not a digest of the keys.
        let (bom_ref, mark) =
            keys::secret_ref(out, "secret-key", &occurrence, &found.seen.finalize());
        let mut asset = Asset::new(
            bom_ref.clone(),
            format!("Kerberos keys ({label}): {name}"),
            AssetKind::Material(Box::new(material)),
            Basis::Read,
            occurrence,
        )
        .holding_secret(mark)
        .with("kind", "secret-key")
        .with("protection", "none")
        .with("kerberos.enctype", enctype.to_string())
        .with("kerberos.keys", found.count.to_string())
        .with("kerberos.realms", realms.len().to_string());
        if deprecated {
            asset = asset.with("kerberos.registry", "deprecated");
        }
        if spec.is_none() {
            asset = asset
                .with("read", "false")
                .with("read.reason", TYPE_NOT_KNOWN);
        }
        out.add(asset);
        for reference in references {
            out.uses(&bom_ref, &reference);
        }
    }
    true
}

/// The most encryption types of one file that go into the report, each with
/// its line.
const MAX_CHOICES: usize = 10_000;
/// How deep braces are followed.
const MAX_DEPTH: usize = 32;

/// What a setting does, by krb5.conf(5) and kdc.conf(5) of MIT Kerberos and
/// krb5.conf(5) of Heimdal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Does {
    /// It allows the weak types, or takes them out of the lists for tickets.
    AllowWeak,
    /// It allows this type for the session keys that a server hands out, from
    /// release 1.21 of MIT Kerberos on.
    AllowForSessions(u16),
    /// It lists types for tickets.
    ListForTickets,
    /// The same by a name that only Heimdal knows
    ListOfHeimdal,
    /// It lists types for the keys that a server makes. The switch for weak
    /// types takes nothing out of these: `alt_prof.c` of MIT Kerberos.
    ListForKeys,
}

fn does(key: &str) -> Option<Does> {
    Some(match key {
        "allow_weak_crypto" => Does::AllowWeak,
        "allow_des3" => Does::AllowForSessions(16),
        "allow_rc4" => Does::AllowForSessions(23),
        "default_tkt_enctypes" | "default_tgs_enctypes" | "permitted_enctypes" => {
            Does::ListForTickets
        }
        "default_etypes" | "default_as_etypes" | "default_tgs_etypes" | "default_etypes_des" => {
            Does::ListOfHeimdal
        }
        "supported_enctypes" | "master_key_type" => Does::ListForKeys,
        _ => return None,
    })
}

/// A file without one of these words has none of the settings.
const WORDS: [&str; 6] = [
    "enctypes",
    "_etypes",
    "allow_weak_crypto",
    "allow_des3",
    "allow_rc4",
    "master_key_type",
];

/// The name of a type as a file of settings writes it. MIT Kerberos has the
/// number 6 for its raw type. The registry of IANA does not know it, and it is
/// not the type with SHA-1, which has the number 7.
fn config_name(number: u16) -> Option<&'static str> {
    match number {
        6 => Some("des3-cbc-raw"),
        _ => registered(number).map(|r| r.0),
    }
}

/// A switch: the words for yes and for no (`prof_get.c` of MIT Kerberos).
fn switch(value: &str) -> Option<bool> {
    let word = value.trim().trim_matches('"');
    let is = |words: [&str; 6]| words.iter().any(|w| word.eq_ignore_ascii_case(w));
    let on = is(["y", "yes", "true", "t", "1", "on"]);
    (on || is(["n", "no", "false", "nil", "0", "off"])).then_some(on)
}

/// The section and the braces around a line (krb5.conf(5), "Structure").
///
/// A star behind the name or behind the closing brace marks such a part as
/// final. From release 1.22 on MIT Kerberos passes over a later part of the
/// file that has the same name. Before that the mark counted for later files.
#[derive(Default)]
struct Scope {
    /// A number for each name within the part that has this number
    numbers: HashMap<(usize, String), usize>,
    /// The parts that are marked as final, each with the line that does it
    finals: HashMap<usize, u32>,
    /// The parts around this place, from the outside in, each with the line
    /// by which it is passed over
    open: Vec<(usize, Option<u32>)>,
}

impl Scope {
    /// The number of the part around this place, and the line by which it is
    /// passed over. 0 stands for no part.
    fn here(&self) -> (usize, Option<u32>) {
        self.open.last().copied().unwrap_or_default()
    }

    fn enter(&mut self, name: &str, line: u32, is_final: bool) {
        let (around, passed_over) = self.here();
        let next = self.numbers.len() + 1;
        let number = self.numbers.entry((around, name.to_string()));
        let number = *number.or_insert(next);
        let passed_over = passed_over.or_else(|| self.finals.get(&number).copied());
        self.open.push((number, passed_over));
        if is_final {
            self.finals.entry(number).or_insert(line);
        }
    }

    /// A closing brace. A section has none.
    fn leave(&mut self, line: u32, is_final: bool) {
        if self.open.len() > 1 {
            let closed = self.open.pop().filter(|_| is_final);
            if let Some((number, _)) = closed {
                self.finals.entry(number).or_insert(line);
            }
        }
    }
}

/// The line without the star that marks its relation or its subsection as
/// final: `NAME* = value`.
fn without_star(line: &conftext::Line) -> Option<conftext::Line> {
    let (name, value) = line.raw.split_once('=')?;
    let name = name.trim_end();
    let own = name.trim_end_matches('*');
    if own.len() == name.len() || own.is_empty() || own.contains(char::is_whitespace) {
        return None;
    }
    conftext::split(line.number, line.indent, &format!("{own} = {value}"))
}

/// The types that a line names behind a `#`. To Kerberos that sign begins a
/// comment only where it is the first one of the line, so these are types of
/// the list like the others. Words that name none are passed over by Kerberos,
/// and here they are those of a remark.
fn behind_a_sign<'a>(whole: &'a str, line: &conftext::Line) -> Vec<&'a str> {
    let rest = whole.trim().strip_prefix(line.raw.as_str());
    let rest = rest
        .map(str::trim_start)
        .filter(|rest| rest.starts_with('#'));
    let mut words = conftext::words(rest.unwrap_or_default());
    words.retain(|word| {
        let word = word.trim_start_matches(['+', '-']);
        !by_name(word.split(':').next().unwrap_or(word)).is_empty()
    });
    words
}

/// What the settings of a file say.
#[derive(Default)]
struct Settings {
    first_line: u32,
    /// Each type with the line that names it, and whether it is one that
    /// `allow_weak_crypto = false` takes out of its list
    types: BTreeMap<(u32, u16), bool>,
    /// The settings as they are written, and what is to be said of them
    written: BTreeMap<String, String>,
    unknown: Vec<String>,
    weak_allowed: bool,
    weak_denied: bool,
    /// The types that a switch allows for session keys, each with its line and
    /// the name of the switch
    for_sessions: Vec<(u32, u16, String)>,
    /// Those that the list of permitted types leaves out
    not_permitted: BTreeSet<u16>,
    cut: bool,
}

impl Settings {
    fn note(&mut self, name: &str, value: String) {
        let held = self.written.entry(format!("kerberos.setting.{name}"));
        held.and_modify(|held| *held = conftext::shown(&format!("{held} | {value}"), 400))
            .or_insert(value);
    }

    fn switch(&mut self, line: u32, key: &str, value: &str, does: Does) {
        match (switch(value), does) {
            (Some(true), Does::AllowForSessions(number)) => {
                self.for_sessions.push((line, number, key.to_string()));
            }
            (Some(false), Does::AllowForSessions(_)) => {}
            (Some(on), _) => {
                self.weak_allowed |= on;
                self.weak_denied |= !on;
            }
            (None, _) => {
                let name = format!("{key}.notRecognised");
                self.note(&name, "neither yes nor no".to_string());
            }
        }
    }

    /// A list of types, read word by word as `krb5int_parse_enctype_list()` of
    /// MIT Kerberos does it.
    fn list(&mut self, line: u32, key: &str, value: &str, does: Does) {
        let mut own: BTreeMap<u16, bool> = BTreeMap::new();
        // Whether the types of the default set are in it, and which of them a
        // minus takes out again.
        let mut default = false;
        let mut taken_out: BTreeSet<u16> = BTreeSet::new();
        for word in conftext::words(value).into_iter().filter(|w| *w != "#") {
            if self.types.len() + own.len() + self.unknown.len() >= MAX_CHOICES {
                self.cut = true;
                break;
            }
            // `supported_enctypes` adds a salt type after a colon.
            let word = word.split(':').next().unwrap_or(word);
            let minus = word.strip_prefix('-');
            let word = minus.or(word.strip_prefix('+')).unwrap_or(word);
            let numbers = by_name(word);
            if word.eq_ignore_ascii_case("DEFAULT") {
                default = minus.is_none();
                taken_out.clear();
            } else if minus.is_some() {
                if numbers.is_empty() {
                    self.unknown.push(format!("-{word}"));
                }
                own.retain(|number, _| !numbers.contains(number));
                taken_out.extend(numbers);
            } else if numbers.is_empty() {
                self.unknown.push(word.to_string());
            } else {
                // The registry has no number of its own for this one.
                let is_raw = word.eq_ignore_ascii_case("des3-cbc-raw");
                own.extend(numbers.into_iter().map(|number| {
                    let is_weak = is_raw || WEAK.contains(&number);
                    (number, is_weak && does != Does::ListForKeys)
                }));
            }
        }
        if key == "permitted_enctypes" {
            let missing = ENCTYPES
                .iter()
                .map(|(number, ..)| *number)
                .filter(|number| {
                    !own.contains_key(number) && (!default || taken_out.contains(number))
                });
            self.not_permitted.extend(missing);
        }
        let own = own.into_iter();
        self.types
            .extend(own.map(|(number, is_weak)| ((line, number), is_weak)));
    }

    /// The types that a switch allows for session keys, where the list of
    /// permitted ones has them too (`select_session_keytype()` in `kdc_util.c`
    /// of MIT Kerberos).
    fn session_keys(&mut self) {
        for (line, number, key) in std::mem::take(&mut self.for_sessions) {
            if self.not_permitted.contains(&number) {
                self.note(
                    &format!("{key}.notInEffect"),
                    format!("line {line}: permitted_enctypes leaves this type out"),
                );
            } else {
                self.types.insert((line, number), false);
            }
        }
    }
}

/// Read the settings for the encryption types.
///
/// A relation can stand more than once in its section: "This function only
/// gets the first value from the file" (`prof_get.c` of MIT Kerberos), so the
/// others are not in effect.
///
/// `told` says that the text is about settings: there a value counts only when
/// it names a type that is known.
fn configuration(text: &str, rel: &str, name: &str, told: bool, cx: &Ctx<'_>, out: &mut Found) {
    let (lines, cut) = conftext::lines(text, cx.limits);
    out.partly_read |= cut;
    let mut whole = (1u32..).zip(text.lines());
    let mut settings = Settings::default();
    // What stands around a line, and the line of the first value of each
    // relation in it.
    let mut scope = Scope::default();
    let mut first: HashMap<(usize, String), u32> = HashMap::new();
    // A name with nothing behind its `=`: the brace may stand on the next line.
    let mut named: Option<(String, bool)> = None;
    for as_written in &lines {
        let starless = without_star(as_written);
        let is_final = starless.is_some();
        let line = starless.as_ref().unwrap_or(as_written);
        let raw = line.raw.as_str();
        let before = named.take();
        if matches!(
            raw.split_ascii_whitespace().next(),
            Some("include" | "includedir")
        ) {
            // A scan never follows the path of another file.
            out.partly_read = true;
            continue;
        }
        if let Some(rest) = raw.strip_prefix('[') {
            let (name, behind) = rest.split_once(']').unwrap_or((rest, ""));
            scope.open.clear();
            scope.enter(name, line.number, behind.starts_with('*'));
            continue;
        }
        if let Some(behind) = raw.strip_prefix('}') {
            scope.leave(line.number, behind.starts_with('*'));
            continue;
        }
        // "name = {": a brace without the sign is no part of this format.
        let own = raw.split_once('=');
        let own = own.map(|(own, value)| (own.trim_end(), value.trim()));
        let own = own.filter(|(own, _)| !own.is_empty() && !own.contains(char::is_whitespace));
        let opened = match own {
            _ if raw == "{" => before,
            Some((own, "")) => {
                named = Some((own.to_string(), is_final));
                None
            }
            Some((own, value)) if value.ends_with('{') => Some((own.to_string(), is_final)),
            _ => None,
        };
        if let Some((name, is_final)) = opened {
            if scope.open.len() >= MAX_DEPTH {
                out.partly_read = true;
                break;
            }
            scope.enter(&name, line.number, is_final);
            continue;
        }
        if line.sep != Sep::Assign {
            continue;
        }
        let key = line.key_lower();
        let Some(does) = does(&key) else {
            continue;
        };
        if settings.first_line == 0 {
            settings.first_line = line.number;
        }
        let mut value = line.value.clone();
        let is_list = !matches!(does, Does::AllowWeak | Does::AllowForSessions(_));
        if is_list && !told {
            let whole = whole.find(|(number, _)| *number == line.number);
            let more = whole.map(|(_, whole)| behind_a_sign(whole, as_written));
            if let Some(more) = more.filter(|more| !more.is_empty()) {
                value = format!("{value} # {}", more.join(" "));
            }
        }
        let shown = conftext::shown(&value, 400);
        let (part, passed_over) = scope.here();
        match first.entry((part, key.clone())) {
            // Heimdal puts the lists of all lines together
            // (`heim_config_vget_strings()`).
            Entry::Occupied(_) if does == Does::ListOfHeimdal => {}
            Entry::Occupied(held) => {
                settings.note(
                    &format!("{key}.notInEffect"),
                    format!(
                        "line {}: {shown}: line {} comes first",
                        line.number,
                        held.get()
                    ),
                );
                continue;
            }
            Entry::Vacant(place) => {
                place.insert(line.number);
            }
        }
        if let Some(by) = passed_over {
            settings.note(
                &format!("{key}.final"),
                format!(
                    "line {}: MIT Kerberos 1.22 and later pass over it, because line {by} marks \
                     this part of the file as final",
                    line.number
                ),
            );
        }
        settings.note(&key, shown);
        if is_list {
            settings.list(line.number, &key, &value, does);
        } else {
            settings.switch(line.number, &key, &value, does);
        }
    }
    settings.session_keys();
    out.partly_read |= settings.cut;
    let refused = if told {
        Vec::new()
    } else {
        refused::lines(text, name)
    };
    let Settings {
        first_line,
        mut types,
        written,
        unknown,
        weak_allowed,
        weak_denied,
        ..
    } = settings;
    if written.is_empty() || (told && types.is_empty() && !weak_allowed) {
        // No setting was taken. A line that names one and is refused is why.
        if let Some(refused) = refused.iter().find(|refused| refused.names) {
            out.not_understood = Some(Unread::Names {
                line: u64::from(refused.line),
                what: "an algorithm",
            });
        }
        return;
    }
    // Without the line the default holds, which was `true` before 2010: only a
    // file that says so takes the weak types out.
    let mut left_out = BTreeSet::new();
    if weak_denied && !weak_allowed {
        types.retain(|(_, number), is_weak| {
            if *is_weak {
                left_out.insert(*number);
            }
            !*is_weak
        });
    }
    let occurrence = Occurrence::at(rel)
        .line(first_line.max(1))
        .symbol("Kerberos".to_string());
    let mut protocol = ProtocolAsset::new(ProtocolType::Other, Some("5"));
    let mut references = Vec::new();
    for (line, number) in types.keys() {
        if let Some(spec) = cipher(*number) {
            let place = occurrence.clone().line(*line);
            let reference =
                keys::emit_algorithm(out, &spec, Basis::Read, &place, &[Function::Encrypt], None);
            let related = Related::new("encryption", &reference);
            if !protocol.related.contains(&related) {
                protocol.related.push(related);
                references.push(reference);
            }
        }
        if let Some(spec) = mac(*number) {
            let place = occurrence.clone().line(*line);
            let reference = keys::emit_algorithm(out, &spec, Basis::Read, &place, &[], None);
            let related = Related::new("mac", &reference);
            if !protocol.related.contains(&related) {
                protocol.related.push(related);
                references.push(reference);
            }
        }
    }
    let bom_ref = format!(
        "crypto/protocol/kerberos/{}",
        keys::public_id(format!("kerberos settings\0{rel}").as_bytes())
    );
    let numbers: BTreeSet<u16> = types.keys().map(|(_, number)| *number).collect();
    let names: Vec<&str> = numbers.iter().filter_map(|n| config_name(*n)).collect();
    let mut asset = Asset::new(
        bom_ref.clone(),
        format!("Kerberos settings: {name}"),
        AssetKind::Protocol(Box::new(protocol)),
        Basis::Read,
        occurrence,
    )
    .with("kind", "protocol-settings")
    .with("protocol.name", "Kerberos");
    if !names.is_empty() {
        asset = asset.with("kerberos.enctypes", names.join(", "));
    }
    for (key, value) in written {
        asset = asset.with(&key, value);
    }
    if !unknown.is_empty() {
        asset = asset.with(
            "kerberos.enctypes.notRecognised",
            conftext::shown(&unknown.join(", "), 400),
        );
    }
    if !refused.is_empty() {
        out.partly_read = true;
        // More than these are not shown, so more need not be put together.
        let said: Vec<String> = refused
            .iter()
            .take(100)
            .map(|refused| {
                let refused::Refused { line, why, by, .. } = refused;
                format!("line {line}: {why}: refused by {by}")
            })
            .collect();
        asset = asset.with(
            "kerberos.linesRefused",
            conftext::shown(&said.join(" | "), 1000),
        );
    }
    if weak_allowed {
        asset = asset.with("kerberos.weakCryptoAllowed", "true");
    }
    if !left_out.is_empty() {
        let names: Vec<&str> = left_out.iter().filter_map(|n| config_name(*n)).collect();
        asset = asset.with(
            "kerberos.enctypes.notInEffect",
            format!("{}: allow_weak_crypto is false", names.join(", ")),
        );
    }
    out.add(asset);
    for reference in references {
        out.uses(&bom_ref, &reference);
    }
}

/// Whether a file is one with settings of Kerberos, by its name, its folder or
/// its sections.
fn is_configuration(rel: &str, name: &str, text: &str) -> bool {
    let name = name.to_ascii_lowercase();
    matches!(name.as_str(), "krb5.conf" | "krb5.ini" | "kdc.conf")
        || rel.contains("krb5.conf.d/")
        || text.lines().any(|line| {
            ["[libdefaults]", "[kdcdefaults]"]
                .iter()
                .any(|section| line.trim_start().starts_with(section))
        })
}

/// Whether the settings come from a module, and whether other files are
/// included. "The krb5.conf file can specify that configuration should be
/// obtained from a loadable module, rather than the file itself", by a line in
/// front of any section (krb5.conf(5) of MIT Kerberos): a line that begins
/// with the word, and what stands behind it is not read (`prof_parse.c`).
fn brought_in(text: &str) -> (bool, bool) {
    let mut include = false;
    let mut in_a_section = false;
    for line in text.lines() {
        in_a_section |= line.starts_with('[');
        let behind = line.strip_prefix("module");
        if !in_a_section && behind.is_some_and(|rest| rest.starts_with([' ', '\t'])) {
            return (true, false);
        }
        let mut words = line.split_ascii_whitespace();
        include |= matches!(words.next(), Some("include" | "includedir")) && words.next().is_some();
    }
    (false, include)
}

/// Read one file.
pub fn read(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    let rel = view.rel().to_string();
    let name = view.written_name().to_string();
    let head = view.head();
    if head.starts_with(&[5, 2]) && view.size() > 8 {
        if let Some(data) = view.full(MAX_KEYTAB)? {
            keytab(data, &rel, &name, out);
        } else {
            out.partly_read = true;
        }
        return Ok(());
    }
    if !looks_like_text(head) {
        return Ok(());
    }
    let told = super::told_in_a_text(view);
    let Some(data) = view.full(cx.limits.max_file_bytes)? else {
        return Ok(());
    };
    let text = crate::parse::text(data);
    let has_words = WORDS.iter().any(|word| text.contains(word));
    let (module, include) = brought_in(&text);
    if !told && (module || include) && (has_words || is_configuration(&rel, &name, &text)) {
        // A scan never follows the path of another file.
        out.partly_read = true;
        if module {
            out.off_lines.push((1, u32::MAX));
            return Ok(());
        }
    }
    if has_words {
        configuration(&text, &rel, &name, told, cx, out);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::Limits;

    fn scan(name: &str, bytes: &[u8]) -> Found {
        let limits = Limits::default();
        let mut view = FileView::from_bytes(name, bytes.to_vec(), &limits);
        let cx = Ctx {
            limits: &limits,
            now_unix: 1_700_000_000,
        };
        let mut out = Found::new();
        read(&mut view, &cx, &mut out).unwrap();
        out
    }

    fn rules(found: Found) -> Vec<&'static str> {
        let mut inv = crate::model::Inventory::new(100);
        inv.absorb(found);
        inv.finish();
        crate::assess::assess(&mut inv);
        inv.findings.iter().map(|f| f.rule).collect()
    }

    /// One key table entry for `service/host@REALM`, with a key of filler
    /// bytes.
    fn entry(enctype: u16, key_len: usize, fill: u8) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&2u16.to_be_bytes());
        for part in [&b"EXAMPLE.TEST"[..], b"service", b"host.example.test"] {
            body.extend_from_slice(&u16::try_from(part.len()).unwrap().to_be_bytes());
            body.extend_from_slice(part);
        }
        body.extend_from_slice(&1u32.to_be_bytes());
        body.extend_from_slice(&1_700_000_000u32.to_be_bytes());
        body.push(3);
        body.extend_from_slice(&enctype.to_be_bytes());
        body.extend_from_slice(&u16::try_from(key_len).unwrap().to_be_bytes());
        body.extend(std::iter::repeat_n(fill, key_len));
        let mut out = i32::try_from(body.len()).unwrap().to_be_bytes().to_vec();
        out.extend_from_slice(&body);
        out
    }

    fn table(entries: &[Vec<u8>]) -> Vec<u8> {
        let mut out = vec![5u8, 2];
        for e in entries {
            out.extend_from_slice(e);
        }
        out
    }

    #[test]
    fn weak_types_count_only_where_the_file_does_not_switch_them_off() {
        let types =
            "[libdefaults]\n default_tkt_enctypes = aes256-cts-hmac-sha1-96 des-cbc-crc rc4-hmac\n";
        let names = |text: &str| -> Vec<String> {
            let found = scan("krb5.conf", text.as_bytes());
            found
                .assets
                .iter()
                .map(|asset| asset.name.clone())
                .collect()
        };
        let has = |names: &[String], word: &str| names.iter().any(|name| name.starts_with(word));
        // Before 2010 the default was to allow them: without a word they stay.
        let open = names(types);
        assert!(has(&open, "DES") && has(&open, "RC4") && has(&open, "AES-256"));
        assert!(open.contains(&"HMAC-SHA-1".to_string()));
        for no in ["false", "no", "0"] {
            let text = format!("{types} allow_weak_crypto = {no}\n");
            let closed = names(&text);
            assert!(!has(&closed, "DES"), "{closed:?}");
            assert!(has(&closed, "AES-256") && has(&closed, "RC4"));
            let found = scan("krb5.conf", text.as_bytes());
            let left_out: Vec<&String> = found
                .assets
                .iter()
                .filter_map(|asset| asset.properties.get("kerberos.enctypes.notInEffect"))
                .collect();
            assert_eq!(left_out.len(), 1);
            assert!(left_out[0].contains("des-cbc-crc") && !left_out[0].contains("rc4"));
        }
        assert!(has(
            &names(&format!("{types} allow_weak_crypto = true\n")),
            "DES"
        ));
        for (number, _, _) in ENCTYPES {
            let known = mac(*number).is_some();
            assert_eq!(known, matches!(number, 16..=20 | 23..=26), "{number}");
        }
    }

    #[test]
    fn the_table_of_a_manual_has_no_deep_braces() {
        let rows = "T}\tT{\nT{\n".repeat(50);
        let text = format!("default_tgs_enctypes and\n{rows}permitted_enctypes = aes256-cts\n");
        let found = scan("krb5.conf.5", text.as_bytes());
        assert!(!found.partly_read && !found.assets.is_empty());
        let deep = "a = {\n".repeat(50);
        let text = format!("[libdefaults]\n{deep}permitted_enctypes = aes256-cts\n");
        assert!(scan("krb5.conf", text.as_bytes()).partly_read);
    }

    #[test]
    fn the_table_matches_the_registry() {
        let registry = include_str!("../../data/iana/kerberos-parameters-1.csv");
        for (number, name, deprecated) in ENCTYPES {
            let row = registry
                .lines()
                .find(|l| l.starts_with(&format!("{number},")))
                .unwrap_or_else(|| panic!("no row {number}"));
            let registered_name = row.split(',').nth(1).unwrap();
            assert_eq!(
                registered_name.trim_end_matches(" (deprecated)"),
                *name,
                "{number}"
            );
            assert_eq!(
                registered_name.ends_with("(deprecated)"),
                *deprecated,
                "{number}"
            );
            assert!(cipher(*number).is_some(), "{number}");
        }
    }

    #[test]
    fn a_key_table_is_counted_by_encryption_type() {
        let bytes = table(&[
            entry(18, 32, 0x41),
            entry(18, 32, 0x42),
            entry(23, 16, 0x43),
        ]);
        let found = scan("krb5.keytab", &bytes);
        let aes = found
            .assets
            .iter()
            .find(|a| a.name == "Kerberos keys (aes256-cts-hmac-sha1-96): krb5.keytab")
            .unwrap();
        assert_eq!(aes.properties["kerberos.keys"], "2");
        assert_eq!(aes.properties["kerberos.realms"], "1");
        assert_eq!(aes.properties["protection"], "none");
        let rc4 = found
            .assets
            .iter()
            .find(|a| a.name == "Kerberos keys (rc4-hmac): krb5.keytab")
            .unwrap();
        assert_eq!(rc4.properties["kerberos.registry"], "deprecated");
        // No principal and no key bytes.
        let dump = format!("{:?}", found.assets);
        assert!(!dump.contains("EXAMPLE.TEST") && !dump.contains("service"));
        assert!(!dump.contains("AAAAAAAA") && !dump.contains("41414141"));
        let r = rules(found);
        assert!(r.contains(&"weak/rc4"), "{r:?}");
        assert!(r.contains(&"protection/unencrypted-secret-key"));
    }

    #[test]
    fn holes_and_cut_tables() {
        let mut bytes = vec![5u8, 2];
        // A hole of 6 bytes, then one entry.
        bytes.extend_from_slice(&(-6i32).to_be_bytes());
        bytes.extend_from_slice(&[0u8; 6]);
        bytes.extend_from_slice(&entry(17, 16, 0x44));
        let found = scan("a.keytab", &bytes);
        assert_eq!(
            found
                .assets
                .iter()
                .filter(|a| a.name.starts_with("Kerberos keys"))
                .count(),
            1
        );
        // The last entry is cut short.
        let mut cut = table(&[entry(18, 32, 0x45)]);
        cut.extend_from_slice(&200i32.to_be_bytes());
        cut.extend_from_slice(&[1, 2, 3]);
        let found = scan("b.keytab", &cut);
        assert!(found.partly_read);
        assert_eq!(
            found
                .assets
                .iter()
                .filter(|a| a.name.starts_with("Kerberos keys"))
                .count(),
            1
        );
        assert!(scan("c.bin", &[5, 2, 0, 0, 0, 0, 0, 0, 0, 0]).is_empty());
    }

    #[test]
    fn the_first_value_counts_and_each_type_has_its_line() {
        let text = "[libdefaults]\n default_tkt_enctypes = aes256-cts\n default_tkt_enctypes = des-cbc-crc\n\
                    \x20permitted_enctypes = aes256-cts rc4-hmac\n allow_weak_crypto = false\n\
                    \x20allow_weak_crypto = true\n[realms]\n A = {\n  supported_enctypes = aes128-cts:normal\n\
                    \x20 supported_enctypes = des3:normal\n }\n B = {\n  supported_enctypes = camellia256-cts:normal\n }\n";
        let found = scan("krb5.conf", text.as_bytes());
        let lines = |name: &str| -> Vec<u32> {
            found
                .assets
                .iter()
                .filter(|a| a.name.eq_ignore_ascii_case(name))
                .filter_map(|a| a.occurrences[0].line)
                .collect()
        };
        assert_eq!(lines("AES-256-CTS"), [2, 4]);
        assert_eq!(lines("RC4-128"), [4]);
        assert_eq!(lines("AES-128-CTS"), [9]);
        assert_eq!(lines("Camellia-256-CTS"), [13]);
        assert!(
            !found.assets.iter().any(|a| a.name.contains("DES")),
            "{:?}",
            found.assets
        );
        let settings = &found.assets[found.assets.len() - 1].properties;
        assert!(!settings.contains_key("kerberos.weakCryptoAllowed"));
        assert_eq!(
            settings["kerberos.setting.default_tkt_enctypes.notInEffect"],
            "line 3: des-cbc-crc: line 2 comes first"
        );
        // The name of a realm stays in the file.
        assert!(!format!("{settings:?}").contains("A ="));
        assert!(!found.partly_read);
        let many = "[libdefaults]\n".to_string()
            + &"[a]\npermitted_enctypes = aes\n".repeat(3)
            + &(0..3_000)
                .map(|n| format!("[s{n}]\npermitted_enctypes = aes\n"))
                .collect::<String>();
        assert!(scan("krb5.conf", many.as_bytes()).partly_read);
    }

    /// The types with `cts` are CBC with ciphertext stealing, a mode with a
    /// name of its own and without an identifier.
    #[test]
    fn the_ciphers_of_the_encryption_types_have_their_mode() {
        let names: Vec<Option<String>> = [16, 17, 18, 19, 20, 25, 26]
            .into_iter()
            .map(|number| cipher(number).map(|spec| spec.name()))
            .collect();
        let want = [
            "3DES-168-CBC",
            "AES-128-CTS",
            "AES-256-CTS",
            "AES-128-CTS",
            "AES-256-CTS",
            "CAMELLIA-128-CTS",
            "CAMELLIA-256-CTS",
        ];
        assert_eq!(names, want.map(|name| Some(name.to_string())));
        // The name in the list of encryption types is read as the same cipher.
        // Its HMAC has an entry of its own here; where the name stands alone,
        // the hash of the HMAC stands with the cipher.
        for (number, name, _) in ENCTYPES.iter().filter(|(number, ..)| *number >= 17) {
            let mut want = cipher(*number).unwrap();
            if want.family == Family::Aes {
                want.digest = mac(*number).unwrap().digest;
            }
            assert_eq!(crate::knowledge::names::parse(name), Some(want), "{name}");
        }
        let found = scan(
            "krb5.conf",
            b"[libdefaults]\n# permitted_enctypes = aes128-cts\n permitted_enctypes = aes256-cts\n",
        );
        let names: Vec<&str> = found.assets.iter().map(|a| a.name.as_str()).collect();
        assert!(names.contains(&"AES-256-CTS"), "{names:?}");
        assert!(!names.iter().any(|name| name.contains("128")), "{names:?}");
        assert!(!names.iter().any(|name| name.contains("CBC")), "{names:?}");
    }

    #[test]
    fn configured_encryption_types() {
        let found = scan(
            "krb5.conf",
            b"[libdefaults]\n    default_realm = EXAMPLE.TEST\n    permitted_enctypes = aes256-cts-hmac-sha1-96 rc4-hmac des3\n    allow_weak_crypto = true\n",
        );
        let settings = found
            .assets
            .iter()
            .find(|a| a.name == "Kerberos settings: krb5.conf")
            .unwrap();
        assert_eq!(
            settings.properties["kerberos.enctypes"],
            "des3-cbc-sha1-kd, aes256-cts-hmac-sha1-96, rc4-hmac"
        );
        assert_eq!(settings.properties["kerberos.weakCryptoAllowed"], "true");
        assert_eq!(settings.occurrences[0].line, Some(3));
        let r = rules(found);
        assert!(r.contains(&"weak/rc4"), "{r:?}");
        assert!(r.contains(&"weak/triple-des"), "{r:?}");
        assert!(scan("krb5.conf", b"[libdefaults]\n default_realm = X\n").is_empty());
    }

    #[test]
    fn settings_from_another_file_or_a_module_are_said_to_be_not_read() {
        let section = "[libdefaults]\n default_realm = EXAMPLE.TEST\n";
        let weak = "[libdefaults]\n permitted_enctypes = rc4-hmac\n";
        let module = "module /usr/lib/foo.so:bar\n";
        for (name, text, partly, reported) in [
            (
                "krb5.conf",
                "includedir /etc/krb5.conf.d/\n".to_string(),
                true,
                false,
            ),
            (
                "krb5.conf",
                format!("includedir /etc/krb5.conf.d/\n{section}"),
                true,
                false,
            ),
            (
                "krb5.conf",
                format!("{section}\n  include\t/etc/a.conf\r\n"),
                true,
                false,
            ),
            (
                "site.conf",
                format!("include /etc/a.conf\n{section}"),
                true,
                false,
            ),
            (
                "krb5.conf",
                format!("includedir /etc/krb5.conf.d/\n{weak}"),
                true,
                true,
            ),
            // What stands behind the line of the module is not read.
            ("krb5.conf", format!("{module}{weak}"), true, false),
            ("krb5.conf", module.to_string(), true, false),
            // No such line for Kerberos.
            (
                "krb5.conf",
                format!("#includedir /etc/krb5.conf.d/\n{section}"),
                false,
                false,
            ),
            ("krb5.conf", format!("# {module}{weak}"), false, true),
            ("krb5.conf", format!(" {module}{weak}"), false, true),
            // Behind a section it is a line without an equals sign, for which
            // the library refuses the file (`parse_line()` in `prof_parse.c`).
            ("krb5.conf", format!("{weak}{module}"), true, true),
            (
                "krb5.conf",
                format!("[plugins]\n pwqual = {{\n  module = a:b.so\n }}\n{weak}"),
                false,
                true,
            ),
            (
                "my.conf",
                "includedir /etc/my.conf.d/\n".to_string(),
                false,
                false,
            ),
        ] {
            let found = scan(name, text.as_bytes());
            assert_eq!(found.partly_read, partly, "{name}: {text}");
            assert_eq!(!found.assets.is_empty(), reported, "{name}: {text}");
        }
    }

    const AES: &str = "aes256-cts-hmac-sha1-96";
    const DES: &str = "des-cbc-crc";
    const DES_AND_AES: &str = "des-cbc-crc, aes256-cts-hmac-sha1-96";

    /// What the entry for the settings of a file says of Kerberos, and an
    /// empty text for what it does not say.
    fn said(text: &str) -> impl Fn(&str) -> String {
        let found = scan("krb5.conf", text.as_bytes());
        assert!(!found.partly_read, "{text}");
        let mut entries = found.assets.iter();
        let entry = entries.find(|a| a.name == "Kerberos settings: krb5.conf");
        let own = entry.map(|entry| entry.properties.clone());
        move |name: &str| {
            let own = own
                .as_ref()
                .and_then(|own| own.get(&format!("kerberos.{name}")));
            own.cloned().unwrap_or_default()
        }
    }

    #[test]
    fn the_star_of_a_final_relation_is_no_part_of_its_name() {
        for own in [
            "permitted_enctypes* =",
            "permitted_enctypes*=",
            "\tpermitted_enctypes*\t=\t",
            "permitted_enctypes =",
        ] {
            let text = format!("[libdefaults]\n{own} aes256-cts\n permitted_enctypes = {DES}\n");
            let said = said(&text);
            assert_eq!(said("enctypes"), AES, "{own}");
            assert_eq!(said("setting.permitted_enctypes"), "aes256-cts", "{own}");
            assert_eq!(
                said("setting.permitted_enctypes.notInEffect"),
                "line 3: des-cbc-crc: line 2 comes first"
            );
            assert_eq!(said("setting.permitted_enctypes.final"), "");
        }
        let weak =
            "[libdefaults]\n permitted_enctypes* = des-cbc-crc rc4\n allow_weak_crypto* = true\n";
        let r = rules(scan("krb5.conf", weak.as_bytes()));
        assert!(r.contains(&"weak/des") && r.contains(&"weak/rc4"), "{r:?}");
        let off = said(&format!(
            "[libdefaults]\n allow_weak_crypto* = false\n permitted_enctypes = aes256-cts {DES}\n"
        ));
        assert_eq!(off("enctypes"), AES);
        assert_eq!(
            off("enctypes.notInEffect"),
            "des-cbc-crc: allow_weak_crypto is false"
        );
        let comment =
            "[libdefaults]\n# permitted_enctypes* = des-cbc-crc\n\t;permitted_enctypes* = rc4\n";
        assert!(scan("krb5.conf", comment.as_bytes()).is_empty());
    }

    #[test]
    fn every_realm_has_settings_of_its_own() {
        for (open, close) in [
            (" = {", "}"),
            ("* = {", "}"),
            ("*={", "}*"),
            (" =\n  {", "}"),
            ("*\t= \n{", "} *"),
        ] {
            let text = format!(
                "[realms]\n  ONE.TEST{open}\n    supported_enctypes = aes256-cts:normal\n  {close}\n  \
                 TWO.TEST{open}\n    supported_enctypes = des3-cbc-sha1:normal\n  {close}\n"
            );
            let own = said(&text);
            assert_eq!(
                own("enctypes"),
                format!("des3-cbc-sha1-kd, {AES}"),
                "{text}"
            );
            assert_eq!(own("setting.supported_enctypes.notInEffect"), "", "{text}");
            assert!(!own("setting.supported_enctypes").contains("TEST"));
            assert!(rules(scan("kdc.conf", text.as_bytes())).contains(&"weak/triple-des"));
            // The same realm once more is no other one.
            let twice = said(&text.replace("TWO", "ONE"));
            assert_eq!(twice("enctypes"), AES, "{text}");
            assert_ne!(twice("setting.supported_enctypes.notInEffect"), "");
        }
        // A name of a realm may hold more than letters and dots.
        let text = "[realms]\n A/B = {\n supported_enctypes = aes\n }\n A/C = {\n supported_enctypes = rc4\n }\n";
        assert!(said(text)("enctypes").ends_with("rc4-hmac"));
    }

    #[test]
    fn a_part_behind_a_final_one_of_its_name_says_which_releases_read_it() {
        let passed_over = |line: u32, by: u32| {
            format!(
                "line {line}: MIT Kerberos 1.22 and later pass over it, because line {by} marks \
                 this part of the file as final"
            )
        };
        let text = "[libdefaults]*\n permitted_enctypes = aes256-cts\n[libdefaults]\n default_tkt_enctypes = des-cbc-crc\n permitted_enctypes = rc4-hmac\n";
        let own = said(text);
        assert_eq!(own("enctypes"), DES_AND_AES);
        assert_eq!(own("setting.default_tkt_enctypes.final"), passed_over(4, 1));
        assert_eq!(own("setting.permitted_enctypes.final"), "");
        assert_eq!(
            own("setting.permitted_enctypes.notInEffect"),
            "line 5: rc4-hmac: line 2 comes first"
        );
        for (open, close, by) in [("A* = {", "}", 2), ("A = {", "}*", 4), ("A = {", "}", 0)] {
            let own = said(&format!(
                "[realms]\n {open}\n master_key_type = aes256-cts\n {close}\n A = {{\n \
                 supported_enctypes = des3\n }}\n B = {{\n supported_enctypes = rc4\n }}\n"
            ));
            let wanted = Some(by).filter(|by| *by > 0).map(|by| passed_over(6, by));
            assert_eq!(
                own("setting.supported_enctypes.final"),
                wanted.unwrap_or_default()
            );
            assert_eq!(own("setting.supported_enctypes"), "des3 | rc4");
        }
        // Another section, and a mark that comes last.
        for text in [
            "[libdefaults]*\n permitted_enctypes = aes256-cts\n[realms]\n A = {\n supported_enctypes = des3\n }\n",
            "[libdefaults]\n permitted_enctypes = aes256-cts\n[libdefaults]*\n default_tkt_enctypes = des3\n",
        ] {
            let own = said(text);
            assert_eq!(own("enctypes"), format!("des3-cbc-sha1-kd, {AES}"));
            assert_eq!(own("setting.supported_enctypes.final"), "");
            assert_eq!(own("setting.default_tkt_enctypes.final"), "");
        }
    }

    #[test]
    fn the_switch_for_weak_types_is_read_by_its_words() {
        let with = |value: &str| {
            said(&format!(
                "[libdefaults]\n permitted_enctypes = aes256-cts {DES}\n allow_weak_crypto = {value}\n"
            ))
        };
        for on in ["true", "TRUE", "y", "Yes", "t", "1", "on", "\"true\""] {
            let own = with(on);
            assert_eq!(own("enctypes"), DES_AND_AES, "{on}");
            assert_eq!(own("weakCryptoAllowed"), "true", "{on}");
        }
        for off in ["false", "False", "n", "no", "nil", "0", "OFF", "\"no\""] {
            let own = with(off);
            assert_eq!(own("enctypes"), AES, "{off}");
            assert_eq!(own("weakCryptoAllowed"), "", "{off}");
        }
        // Kerberos stops at any other word. Nothing is taken out for it.
        let own = with("nay");
        assert_eq!(own("enctypes"), DES_AND_AES);
        assert_eq!(
            own("setting.allow_weak_crypto.notRecognised"),
            "neither yes nor no"
        );
        // The types of the keys that a server makes stay as they are.
        let own = said(
            "[libdefaults]\n allow_weak_crypto = false\n permitted_enctypes = aes256-cts des-cbc-md5 des3-cbc-raw\n[realms]\n A = {\n  master_key_type = des-cbc-crc\n  supported_enctypes = aes256-cts:normal\n }\n",
        );
        assert_eq!(own("enctypes"), DES_AND_AES);
        assert_eq!(
            own("enctypes.notInEffect"),
            "des-cbc-md5, des3-cbc-raw: allow_weak_crypto is false"
        );
    }

    #[test]
    fn a_list_is_read_word_by_word() {
        for (list, wanted) in [
            ("aes256-cts rc4-hmac -rc4-hmac", AES),
            ("DES-CBC-CRC,AES256-CTS", DES_AND_AES),
            ("\"des-cbc-crc aes256-cts\"", DES_AND_AES),
            (
                "aes camellia +des-cbc-crc -camellia,\t-aes aes256-cts",
                DES_AND_AES,
            ),
            ("-aes256-cts aes256-cts", AES),
            ("DEFAULT -rc4", ""),
            // Behind the first sign of a line `#` begins no comment.
            ("aes256-cts # des-cbc-crc", DES_AND_AES),
            ("aes256-cts des-cbc-crc # -des-cbc-crc", AES),
            ("aes256-cts # nothing older than this", AES),
            ("aes256-cts #des-cbc-crc", AES),
        ] {
            let own = said(&format!("[libdefaults]\n permitted_enctypes = {list}\n"));
            assert_eq!(own("enctypes"), wanted, "{list}");
            assert_eq!(own("enctypes.notRecognised"), "", "{list}");
            let written = own("setting.permitted_enctypes");
            assert!(!written.contains("older"), "{written}");
        }
        let own = said("[libdefaults]\n permitted_enctypes = aes256-cts filler\n");
        assert_eq!(own("enctypes"), AES);
        assert_eq!(own("enctypes.notRecognised"), "filler");
    }

    #[test]
    fn the_switches_for_session_keys_allow_a_type() {
        let own = said("[libdefaults]\n allow_rc4 = true\n allow_des3 = false\n");
        assert_eq!(own("enctypes"), "rc4-hmac");
        let r = rules(scan("krb5.conf", b"[libdefaults]\n allow_rc4 = true\n"));
        assert!(r.contains(&"weak/rc4"), "{r:?}");
        for (list, wanted) in [
            ("DEFAULT", "rc4-hmac"),
            ("DEFAULT -rc4", ""),
            ("-rc4 DEFAULT", "rc4-hmac"),
            ("aes256-cts", AES),
            ("aes256-cts rc4", "aes256-cts-hmac-sha1-96, rc4-hmac"),
        ] {
            let own = said(&format!(
                "[libdefaults]\n allow_rc4 = true\n permitted_enctypes = {list}\n"
            ));
            assert_eq!(own("enctypes"), wanted, "{list}");
            let refused = own("setting.allow_rc4.notInEffect");
            assert_eq!(!refused.is_empty(), !wanted.contains("rc4"), "{list}");
        }
    }

    #[test]
    fn the_lists_of_heimdal_are_read_and_each_line_of_them_counts() {
        let own = said("[libdefaults]\n default_etypes = aes256-cts-hmac-sha1-96\n default_etypes = des-cbc-crc\n default_as_etypes = arcfour-hmac-md5\n");
        assert_eq!(
            own("enctypes"),
            "des-cbc-crc, aes256-cts-hmac-sha1-96, rc4-hmac"
        );
        assert_eq!(own("setting.default_etypes.notInEffect"), "");
        let own = said("[libdefaults]\n default_tgs_etypes = aes256-cts-hmac-sha1-96 des-cbc-crc\n allow_weak_crypto = no\n");
        assert_eq!(own("enctypes"), AES);
    }

    #[test]
    fn no_text_takes_long() {
        let begin = crate::worktime::used();
        let long = format!("{} = {{\n", "a".repeat(60_000));
        let many = "[libdefaults]\n permitted_enctypes = aes\n".repeat(90_000);
        let nested = long.repeat(31) + &many;
        for text in [
            many.clone(),
            nested,
            "a = {\n}\n".repeat(90_000),
            "[".repeat(200_000),
        ] {
            let _ = scan("krb5.conf", format!("{text}# enctypes\n").as_bytes());
        }
        let used = crate::worktime::used() - begin;
        assert!(used.as_secs() < 60, "{used:?}");
    }
}

#[cfg(test)]
#[test]
fn audit_device_24() {
    use crate::readers::{
        device_checks::{has, note, rule, version},
        network::scan,
    };
    let f = scan(
        "krb5.conf",
        "includedir /example\n[libdefaults]\npermitted_enctypes = aes256-cts des3 -des3\n",
    );
    assert!(f.partly_read && !has(&f, "3DES-168-CBC", 3) && has(&f, "AES-256-CTS", 3));
    let f = scan(
        "krb5.conf",
        "[libdefaults]\npermitted_enctypes = des3 -des3 +des3\ndefault_tgs_enctypes = aes -des3\n",
    );
    assert!(has(&f, "3DES-168-CBC", 2));
    assert!(note(
        &scan(
            "krb5.conf",
            "[libdefaults]\npermitted_enctypes = des3-cbc-raw\n"
        ),
        "kerberos.enctypes",
        "des3-cbc-raw"
    ));
    let f=scan("smb.conf","[global]\nserver smb3 encryption algorithms = AES-128-GCM, AES-128-CCM, -AES-128-CCM\nserver min protocol = \\\n NT1\ninclude = other.conf\n");
    // Samba takes a list that begins with a name as it is (`loadparm.c`).
    assert!(f.partly_read && has(&f, "AES-128-GCM", 2) && has(&f, "AES-128-CCM", 2));
    assert!(rule(f, "weak/protocol-version"));
    let f=scan("pa.conf","set network ike gateway FILLER protocol version ikev1\nset network ike gateway FILLER protocol version ikev2\n");
    assert!(version(&f, "2") && !version(&f, "1"));
    let f=scan("pa.conf","set network ike gateway FILLER protocol version ikev1\nset network ike gateway FILLER2 disabled yes\nset network ike gateway FILLER protocol version ikev2\n");
    assert!(version(&f, "2") && !version(&f, "1"));
    assert!(has(
        &scan(
            "pa.conf",
            "set deviceconfig system ssh ciphers mgmt aes128-cbc\n"
        ),
        "AES-128-CBC",
        1
    ));
    assert!(has(
        &scan(
            "ABC_D00_host",
            "snc/enable = 1\nsnc/data_protection/use = 3\n"
        ),
        "SAP SNC settings",
        1
    ));
    assert!(scan("ABC_D00_host", "# snc/enable = 1\n").assets.is_empty());
    assert!(note(
        &scan(
            "common-password",
            "password required pam_unix.so sha512 rounds=1000\n"
        ),
        "passwordHash.cost",
        "1000"
    ));
    assert!(!note(
        &scan(
            "common-password",
            "password required pam_unix.so sha512 rounds=100\n"
        ),
        "passwordHash.cost",
        "100"
    ));
}
