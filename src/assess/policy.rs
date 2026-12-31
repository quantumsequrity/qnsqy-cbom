//! Policies: the algorithms an organisation allows.
//!
//! The assessment of this tool answers general questions (weak today,
//! harvest now and decrypt later, transition dates). A policy answers a
//! narrower one: which of the algorithms in use are not on a given list.
//! A policy is a JSON file; one for CNSA 2.0 and one for the older CNSA 1.0
//! are built in, and they are also templates for a policy of one's own.
//!
//! A policy with an `allow` list judges every algorithm: one that no entry
//! of the list matches is a violation. Entries of `deny` are violations
//! even when an `allow` entry matches. The families named in
//! `constructions` (HMAC, HKDF, PBKDF2 and the like) are not judged
//! themselves, only the hash they are built on.

use crate::assess::classify;
use crate::error::{Error, Result};
use crate::knowledge::tls_names::{self, SuiteName};
use crate::link::files::{self, CERTIFICATE};
use crate::model::{
    AlgorithmSpec, Asset, AssetKind, Category, Curve, Family, Finding, HashAlg, Inventory,
    JudgedBy, MaterialType, Mode, Primitive, ProtocolAsset, ProtocolType, Severity,
};
use serde::Deserialize;
use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet};

/// The policy for CNSA 2.0 that is built into the program.
pub const CNSA_2_0: &str = include_str!("../../policies/cnsa-2.0.json");

/// The policy for CNSA 1.0, the older list, that is built into the program.
/// Its public-key algorithms do not withstand a large quantum computer: the
/// findings of the assessment on that stand beside those of the policy.
pub const CNSA_1_0: &str = include_str!("../../policies/cnsa-1.0.json");

/// What the findings of a policy advise that says nothing of its own.
const ADVICE: &str =
    "Replace it with an algorithm the policy allows, or record an exception where \
                      the policy permits one.";

/// What a finding advises that says only what was not read: nothing shows that
/// this is wrong, so nothing has to be replaced yet.
const LOOK_IT_UP: &str =
    "What was not read may be on the list. Look it up in the settings or in the documents of the \
     product, write it out where the settings can name it, and replace it when it is not on the \
     list.";

/// The names of the built-in policies.
pub const BUILT_IN: &[&str] = &["cnsa-2.0", "cnsa-1.0"];

/// One entry of an `allow` or `deny` list: a family, narrowed by what is
/// given.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(
    rename_all = "camelCase",
    deny_unknown_fields,
    expecting = "an object such as {\"algorithm\": \"aes\", \"minBits\": 256}"
)]
pub struct Matcher {
    /// The family, by its identifier (`rsa`, `aes`, `ml-kem`, `sha2`), or
    /// `*` for every family
    pub algorithm: String,
    /// The smallest key, modulus, curve or output size in bits. A size that
    /// was not read does not match.
    #[serde(default)]
    pub min_bits: Option<u32>,
    /// The largest size in bits
    #[serde(default)]
    pub max_bits: Option<u32>,
    /// The parameter sets (`ML-KEM-1024`)
    #[serde(default)]
    pub parameter_sets: Option<Vec<String>>,
    /// Starts of parameter set names (`XMSSMT`)
    #[serde(default)]
    pub parameter_set_prefixes: Option<Vec<String>>,
    /// The curves (`P-384`)
    #[serde(default)]
    pub curves: Option<Vec<String>>,
    /// The digests of a signature, MAC or key derivation (`SHA-384`)
    #[serde(default)]
    pub digests: Option<Vec<String>>,
    /// The modes of a block cipher (`GCM`). A cipher whose mode was not read
    /// does not match. The entry of a key names a cipher and no mode, for the
    /// mode belongs to the use of the key: an `allow` entry does not ask it
    /// for one.
    #[serde(default)]
    pub modes: Option<Vec<String>>,
    /// For HSS/LMS: the largest number of tree levels. A key whose number
    /// of levels was not read does not match: nothing shows that it has so
    /// few.
    #[serde(default)]
    pub max_levels: Option<u32>,
    /// Words for the report: what the entry stands for, or why it denies
    #[serde(default)]
    pub note: Option<String>,
}

/// What is said when the mode of a cipher was not read.
const MODE: &str = "mode was not read";

/// The property of an HSS/LMS key that holds its number of tree levels.
const LEVELS: &str = "hashsig.levels";

/// The size at the end of the name of a group (`modp3072`, `ffdhe4096`).
fn size_in_a_name(set: &str) -> Option<u32> {
    set.trim_start_matches(|c: char| !c.is_ascii_digit())
        .parse()
        .ok()
}

/// The property of an HSS/LMS key that holds the parameter set of its top
/// tree.
const LMS_SET: &str = "hashsig.lms";

fn listed(list: &[String], name: &str) -> bool {
    list.iter().any(|entry| entry.eq_ignore_ascii_case(name))
}

impl Matcher {
    /// What this entry asks for and what was not read of an algorithm of its
    /// family. A cipher suite names no curve and no size of a key, and many
    /// a name gives no mode and no parameter set: that is said, for nothing
    /// shows then that the algorithm is on the list, and nothing shows that
    /// it is not.
    fn unread(&self, spec: &AlgorithmSpec) -> Option<&'static str> {
        // What was read can be against the entry by itself.
        let bits = crate::knowledge::strength::key_size(spec);
        let small = self
            .min_bits
            .is_some_and(|min| bits.is_some_and(|b| b < min));
        if spec.curve.is_some() || small {
            return None;
        }
        if let (Some(sets), None) = (&self.parameter_sets, &spec.parameter_set) {
            if spec.family != Family::Dh {
                return Some("parameter set was not read");
            }
            // A size that no group of the list has says enough by itself.
            let sizes = sets.iter().filter_map(|set| size_in_a_name(set));
            let fits = |bits| sizes.min().is_none_or(|least| least <= bits);
            return spec
                .key_bits
                .is_none_or(fits)
                .then_some("group was not identified");
        }
        // A curve that this tool knows by its name alone is a parameter set.
        if self.curves.is_some() && spec.parameter_set.is_none() {
            return Some("curve was not read");
        }
        let sized = self.min_bits.is_some() || self.max_bits.is_some();
        if sized && spec.key_bits.is_none() {
            return Some("size was not read");
        }
        (self.modes.is_some() && spec.mode.is_none()).then_some(MODE)
    }

    /// Whether this entry of an `allow` list lets an algorithm pass. What
    /// names a cipher without using it (`modeless`: a key, or the cipher
    /// under a CMAC) has no mode that could be read, and is not asked for one.
    fn allows(&self, spec: &AlgorithmSpec, user: &Asset, modeless: bool) -> bool {
        if modeless && spec.mode.is_none() && self.modes.is_some() {
            let mut any_mode = self.clone();
            any_mode.modes = None;
            return any_mode.matches(spec, user);
        }
        self.matches(spec, user)
    }

    /// Whether the number of levels of an HSS/LMS key is all that this entry
    /// asks for and that was not read. The rest is as the entry wants it.
    fn waits_for_levels(&self, spec: &AlgorithmSpec, user: &Asset) -> bool {
        if self.max_levels.is_none() || user.properties.contains_key(LEVELS) {
            return false;
        }
        let mut any_number = self.clone();
        any_number.max_levels = None;
        any_number.matches(spec, user)
    }

    /// Whether the entry matches an algorithm, as an asset uses it.
    #[must_use]
    pub fn matches(&self, spec: &AlgorithmSpec, user: &Asset) -> bool {
        if self.algorithm != "*" && self.algorithm != spec.family.id() {
            return false;
        }
        let bits = crate::knowledge::strength::key_size(spec);
        if let Some(min) = self.min_bits {
            if bits.is_none_or(|b| b < min) {
                return false;
            }
        }
        if let Some(max) = self.max_bits {
            if bits.is_none_or(|b| b > max) {
                return false;
            }
        }
        if let Some(sets) = &self.parameter_sets {
            if !spec
                .parameter_set
                .as_deref()
                .is_some_and(|s| listed(sets, s))
            {
                return false;
            }
        }
        if let Some(prefixes) = &self.parameter_set_prefixes {
            let set = spec
                .parameter_set
                .as_deref()
                .unwrap_or("")
                .to_ascii_uppercase();
            if !prefixes
                .iter()
                .any(|p| set.starts_with(&p.to_ascii_uppercase()))
            {
                return false;
            }
        }
        if let Some(curves) = &self.curves {
            if !spec.curve.is_some_and(|c| listed(curves, c.name())) {
                return false;
            }
        }
        if let Some(digests) = &self.digests {
            if !spec.digest.is_some_and(|d| listed(digests, d.name())) {
                return false;
            }
        }
        if let Some(modes) = &self.modes {
            // Who writes CBC or CFB means their forms too.
            let named = |m: Mode| listed(modes, m.name());
            if !spec
                .mode
                .is_some_and(|m| named(m) || m.form_of().is_some_and(named))
            {
                return false;
            }
        }
        if let Some(max) = self.max_levels {
            let levels = user
                .properties
                .get(LEVELS)
                .and_then(|v| v.parse::<u32>().ok());
            if levels.is_none_or(|l| l > max) {
                return false;
            }
        }
        true
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PolicyFile {
    id: String,
    title: String,
    #[serde(default)]
    source: String,
    #[serde(default)]
    severity: Option<String>,
    #[serde(default)]
    note: Option<String>,
    #[serde(default)]
    advice: Option<String>,
    #[serde(default)]
    allow: Option<Vec<Matcher>>,
    #[serde(default)]
    deny: Vec<Matcher>,
    #[serde(default)]
    constructions: Vec<String>,
    #[serde(default)]
    allow_suites_without_key_exchange: bool,
}

/// Why something is against a policy.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Against {
    /// The reason in words
    why: String,
    /// Whether it says only that something was not read: that may be on the
    /// list
    not_read: bool,
}

impl Against {
    fn known(why: impl Into<String>) -> Self {
        Self {
            why: why.into(),
            not_read: false,
        }
    }

    fn not_read(why: impl Into<String>) -> Self {
        Self {
            why: why.into(),
            not_read: true,
        }
    }

    /// The same reason with other words around it.
    fn said(self, words: impl FnOnce(&str) -> String) -> Self {
        Self {
            why: words(&self.why),
            ..self
        }
    }
}

/// A policy, ready to judge algorithms.
#[derive(Debug, Clone)]
pub struct Policy {
    /// The identifier (`cnsa-2.0`)
    pub id: String,
    /// The rule its findings carry: `policy/` and the identifier
    pub rule: &'static str,
    /// The name for reports
    pub title: String,
    /// Where the list comes from
    pub source: &'static str,
    /// The severity of a violation
    pub severity: Severity,
    /// What the policy says about itself
    pub note: Option<String>,
    /// What its findings advise. Without it they say [`ADVICE`], which sends
    /// the reader to the list: wrong for a list that a later one replaces.
    pub advice: Option<String>,
    /// The algorithms allowed; `None` when the policy only denies
    pub allow: Option<Vec<Matcher>>,
    /// The algorithms denied
    pub deny: Vec<Matcher>,
    /// Families judged only by the hash they are built on
    pub constructions: Vec<Family>,
    /// Whether a list of allowed algorithms lets a cipher suite pass that has
    /// no key exchange, because its keys come from a pre-shared key or from
    /// Kerberos alone
    pub allow_suites_without_key_exchange: bool,
}

fn family_of(id: &str) -> Option<Family> {
    Family::ALL.iter().copied().find(|f| f.id() == id)
}

fn check_matchers(list: &[Matcher], what: &str) -> Result<()> {
    for entry in list {
        if entry.algorithm != "*" && family_of(&entry.algorithm).is_none() {
            return Err(Error::invalid(
                what,
                format!(
                    "\"{}\" is not an algorithm family this tool knows (see `qnsqy-cbom rules`)",
                    entry.algorithm
                ),
            ));
        }
        let curves = Curve::ALL.iter().map(|c| c.name());
        check_names(entry.curves.as_deref(), "curves", curves, what)?;
        let digests = HashAlg::ALL.iter().map(|d| d.name());
        check_names(entry.digests.as_deref(), "digests", digests, what)?;
        let modes = Mode::ALL.iter().map(|m| m.name());
        check_names(entry.modes.as_deref(), "modes", modes, what)?;
        if let (Some(min), Some(max)) = (entry.min_bits, entry.max_bits) {
            if min > max {
                return Err(Error::invalid(
                    what,
                    format!("\"minBits\" {min} is above \"maxBits\" {max}: no size is both"),
                ));
            }
        }
    }
    Ok(())
}

/// Refuse a list of names in an entry that can match nothing: an entry of
/// `deny` with a name that this tool spells otherwise (`P384`) would let
/// everything through without a word.
fn check_names(
    list: Option<&[String]>,
    member: &str,
    known: impl Iterator<Item = &'static str> + Clone,
    what: &str,
) -> Result<()> {
    let Some(list) = list else {
        return Ok(());
    };
    let wrong = match list
        .iter()
        .find(|name| !known.clone().any(|k| k.eq_ignore_ascii_case(name)))
    {
        Some(name) => format!("\"{name}\" in \"{member}\" is not a name this tool knows"),
        None if list.is_empty() => format!("\"{member}\" is an empty list"),
        None => return Ok(()),
    };
    let known: Vec<&str> = known.collect();
    Err(Error::invalid(
        what,
        format!("{wrong} (known: {})", known.join(", ")),
    ))
}

impl Policy {
    /// Read a policy from the text of its JSON file.
    ///
    /// # Errors
    ///
    /// When the text is not a policy: not JSON, a member this tool does not
    /// know, an identifier with other characters than lower-case letters,
    /// digits, `.` and `-`, or the name of a family, a curve, a hash or a
    /// mode that it does not know.
    pub fn parse(text: &str, what: &str) -> Result<Self> {
        let file: PolicyFile = serde_json::from_str(text)
            .map_err(|e| Error::invalid(what, format!("not a policy: {e}")))?;
        let id_ok = !file.id.is_empty()
            && file.id.len() <= 64
            && file
                .id
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-');
        if !id_ok {
            return Err(Error::invalid(
                what,
                "the \"id\" of a policy is 1 to 64 lower-case letters, digits, \".\" and \"-\"",
            ));
        }
        let severity = match file.severity.as_deref() {
            None => Severity::High,
            Some(word) => Severity::from_word(word).ok_or_else(|| {
                Error::invalid(
                    what,
                    "\"severity\" is one of critical, high, medium, low, info",
                )
            })?,
        };
        if file.allow.is_none() && file.deny.is_empty() {
            return Err(Error::invalid(
                what,
                "a policy needs an \"allow\" list or a \"deny\" list",
            ));
        }
        check_matchers(file.allow.as_deref().unwrap_or(&[]), what)?;
        check_matchers(&file.deny, what)?;
        let mut constructions = Vec::new();
        for name in &file.constructions {
            constructions.push(family_of(name).ok_or_else(|| {
                Error::invalid(
                    what,
                    format!("\"{name}\" in \"constructions\" is not an algorithm family"),
                )
            })?);
        }
        // A finding carries its rule and source for the life of the program.
        let rule: &'static str = Box::leak(format!("policy/{}", file.id).into_boxed_str());
        let source: &'static str = Box::leak(file.source.into_boxed_str());
        Ok(Self {
            id: file.id,
            rule,
            title: file.title,
            source,
            severity,
            note: file.note,
            advice: file.advice,
            allow: file.allow,
            deny: file.deny,
            constructions,
            allow_suites_without_key_exchange: file.allow_suites_without_key_exchange,
        })
    }

    /// The built-in policy with a name.
    ///
    /// # Errors
    ///
    /// Only when the built-in text is not a policy, which is a defect of
    /// this tool.
    pub fn built_in(name: &str) -> Option<Result<Self>> {
        match name {
            "cnsa-2.0" => Some((CNSA_2_0, "the built-in policy cnsa-2.0")),
            "cnsa-1.0" => Some((CNSA_1_0, "the built-in policy cnsa-1.0")),
            _ => None,
        }
        .map(|(text, what)| Self::parse(text, what).map_err(|e| Error::Internal(e.to_string())))
    }

    /// What the list of allowed algorithms asks for and what was not read of
    /// an algorithm whose family is on it.
    fn unread(&self, spec: &AlgorithmSpec) -> Option<&'static str> {
        let entries = self.allow.iter().flatten();
        entries
            .filter(|m| m.algorithm == spec.family.id())
            .find_map(|m| m.unread(spec))
    }

    /// Why an algorithm, as an asset uses it, is not allowed. `None` when
    /// it is allowed, or when the policy does not judge it.
    ///
    /// Under a list of allowed algorithms, what is not shown to be on the
    /// list is not allowed. That holds for an algorithm that was not
    /// identified, and for a construction whose hash or block cipher was
    /// not read: a policy that lets through what the scan could not read
    /// would report compliance it has not seen.
    #[must_use]
    pub fn violation(&self, spec: &AlgorithmSpec, user: &Asset) -> Option<String> {
        self.judge(spec, user, false).map(|against| against.why)
    }

    /// The same with the word whether something was only not read. `modeless`
    /// says that the algorithm is named where no mode belongs to it (see
    /// [`Matcher::allows`]).
    fn judge(&self, spec: &AlgorithmSpec, user: &Asset, modeless: bool) -> Option<Against> {
        if spec.family == Family::Unknown {
            // A policy that only denies cannot judge what was not
            // identified; the assessment reports it for review.
            return match &self.allow {
                Some(list) if !list.iter().any(|m| m.matches(spec, user)) => {
                    Some(Against::not_read(
                        "it was not identified, so it is not shown to be on the list of allowed \
                         algorithms",
                    ))
                }
                _ => None,
            };
        }
        if let Some(entry) = self.deny.iter().find(|m| m.matches(spec, user)) {
            return Some(Against::known(
                entry.note.as_deref().unwrap_or("denied by the policy"),
            ));
        }
        // The hash an algorithm is built on is judged as a hash.
        if let Some(digest) = spec.digest {
            let hash = digest.spec();
            if hash.family != spec.family {
                if let Some(against) = self.judge(&hash, user, false) {
                    return Some(against.said(|why| format!("it uses {}: {why}", hash.name())));
                }
            }
        }
        // Its standard has a number of the series that the note of a list
        // names, so the note does not say why it is not allowed.
        let allows = |list: &[Matcher]| list.iter().any(|m| m.matches(spec, user));
        let has_ff1 = spec.mode == Some(Mode::Ff1);
        if has_ff1 && self.allow.as_deref().is_some_and(|list| !allows(list)) {
            return Some(Against::known(
                "FF1 (NIST SP 800-38G) keeps the format of short data and is no mode for data in \
                 general, and it is not on the list of allowed algorithms",
            ));
        }
        if self.constructions.contains(&spec.family) {
            // A construction is judged by what it is built on. One with a
            // hash was judged above, as that hash.
            if self.allow.is_none() || spec.digest.is_some() {
                return None;
            }
            // A message authentication code built on a block cipher is
            // judged as that cipher with its key size. GMAC is specified
            // only for AES (SP 800-131A Rev. 2, section 10), so one that
            // names no cipher is on AES; a CMAC whose cipher was not read is
            // not shown to be on anything. AES-XCBC-MAC (RFC 3566), which
            // this tool keeps beside CMAC, is another construction.
            if matches!(spec.family, Family::Cmac | Family::Gmac) {
                match spec.parameter_set.as_deref() {
                    Some(set) if set.eq_ignore_ascii_case("AES") => {}
                    None if spec.family == Family::Gmac => {}
                    None => {
                        return Some(Against::not_read(
                            "the block cipher it is built on was not read, so it is not shown to \
                             be on the list of allowed algorithms",
                        ))
                    }
                    Some(set) if set.to_ascii_uppercase().contains("XCBC") => {
                        return Some(Against::known(
                            "XCBC (RFC 3566) is another construction than CMAC, and it is not on \
                             the list of allowed algorithms",
                        ))
                    }
                    Some(_) => {
                        return Some(Against::known(
                            "the block cipher it is built on is not on the list of allowed \
                             algorithms",
                        ))
                    }
                }
                let mut cipher = AlgorithmSpec::new(Family::Aes);
                cipher.key_bits = spec.key_bits;
                return self.judge(&cipher, user, true).map(|against| {
                    against.said(|why| {
                        format!(
                            "it is built on AES and its key size was not shown to be allowed: {why}"
                        )
                    })
                });
            }
            return Some(Against::not_read(
                "the hash it is built on was not read, so it is not shown to be on the list of \
                 allowed algorithms",
            ));
        }
        match &self.allow {
            Some(list) if !list.iter().any(|m| m.allows(spec, user, modeless)) => {
                // Say what the list has for this family, when it has
                // something, and what was not read of the algorithm.
                let same_family = || list.iter().filter(|m| m.algorithm == spec.family.id());
                let notes: Vec<&str> = same_family().filter_map(|m| m.note.as_deref()).collect();
                let allowed = if notes.is_empty() {
                    "it only within limits".to_string()
                } else {
                    notes.join(", or ")
                };
                let levels = || {
                    let waits = list.iter().any(|m| m.waits_for_levels(spec, user));
                    waits.then_some("number of levels was not read")
                };
                let unread = self.unread(spec).filter(|part| !modeless || *part != MODE);
                Some(match unread.or_else(levels) {
                    Some(part) => {
                        Against::not_read(format!("its {part}, and the list allows {allowed}"))
                    }
                    None if same_family().next().is_none() => {
                        Against::known("not on the list of allowed algorithms")
                    }
                    None => Against::known(format!("the list allows {allowed}")),
                })
            }
            // The cipher is on the list, and its HMAC was not judged.
            Some(_) if spec.mode == Some(Mode::CbcHmac) && spec.digest.is_none() => {
                Some(Against::not_read(
                    "the hash of its HMAC was not read, so it is not shown to be on the list of \
                     allowed algorithms",
                ))
            }
            _ => None,
        }
    }
}

/// Load the policies named on the command line: a built-in name, or the
/// path of a JSON file.
///
/// # Errors
///
/// When a file cannot be read or is not a policy, or two policies have the
/// same identifier.
pub fn load(names: &[String], read: impl Fn(&str) -> Result<String>) -> Result<Vec<Policy>> {
    let mut out: Vec<Policy> = Vec::new();
    for name in names {
        let policy = match Policy::built_in(name) {
            Some(result) => result?,
            None => Policy::parse(&read(name)?, name)?,
        };
        if out.iter().any(|p| p.id == policy.id) {
            return Err(Error::Usage(format!(
                "the policy {:?} is given twice",
                policy.id
            )));
        }
        out.push(policy);
    }
    Ok(out)
}

/// The algorithm of the key that a certificate carries.
fn key_of<'a>(inv: &'a Inventory, certificate: &Asset) -> Option<&'a AlgorithmSpec> {
    let AssetKind::Certificate(certificate) = &certificate.kind else {
        return None;
    };
    let AssetKind::Material(key) = &inv.get(certificate.subject_public_key.as_deref()?)?.kind
    else {
        return None;
    };
    inv.get(key.algorithm.as_deref()?)?.spec()
}

/// The groups that a CBOM lists at the cipher suites of a protocol entry
/// (`tlsGroups`, where a CBOM of another tool gives them), for the suites
/// whose name leaves the curve of ECDH open, or the group of Diffie-Hellman
/// (`family`). None when one of these suites has no list, or a list with a
/// name that is not known.
fn groups_of_suites(
    inv: &Inventory,
    protocol: &ProtocolAsset,
    family: Family,
) -> Vec<AlgorithmSpec> {
    let open = |reference: &String| {
        let spec = inv.get(reference).and_then(Asset::spec);
        spec.is_some_and(|s| s.family == family && s.curve.is_none() && s.parameter_set.is_none())
    };
    let mut names: BTreeSet<&str> = BTreeSet::new();
    for suite in &protocol.cipher_suites {
        if !suite.algorithms.iter().any(open) {
            continue;
        }
        if suite.groups.is_empty() {
            return Vec::new();
        }
        names.extend(suite.groups.iter().map(String::as_str));
    }
    let groups: Option<Vec<Vec<AlgorithmSpec>>> =
        names.into_iter().map(tls_names::group_list).collect();
    groups.unwrap_or_default().into_iter().flatten().collect()
}

/// [`groups_of_suites`] of one protocol entry, worked out once.
#[derive(Default)]
struct GroupsOfSuites {
    curves: OnceCell<Vec<AlgorithmSpec>>,
    finite: OnceCell<Vec<AlgorithmSpec>>,
}

/// What a protocol entry tells of an algorithm of its cipher suites whose
/// curve, group or size the name of the suite leaves open: the curves that
/// its settings list, or the groups that a CBOM lists at the suites
/// (`of_suites`), and the keys of the certificates that they name for a
/// server. The algorithm with each of them. None where the list was not read
/// in full, or a certificate of the server was not found or its key not read:
/// then it stays open.
///
/// The groups that the settings list are not taken for Diffie-Hellman: with
/// TLS 1.2 a server takes its group from a file of its own.
fn told_beside(
    inv: &Inventory,
    asset: &Asset,
    open: &AlgorithmSpec,
    of_suites: &GroupsOfSuites,
) -> Vec<AlgorithmSpec> {
    let AssetKind::Protocol(protocol) = &asset.kind else {
        return Vec::new();
    };
    match open.family {
        Family::Ecdh => {
            // What stands beside the list says that a part of it is missing.
            let of_the_list = |name: &String| name.starts_with("tls.groups.");
            if asset.properties.keys().any(of_the_list) {
                return Vec::new();
            }
            let mut groups = match asset.properties.get("tls.groups") {
                Some(list) => tls_names::group_list(list).unwrap_or_default(),
                None => of_suites
                    .curves
                    .get_or_init(|| groups_of_suites(inv, protocol, Family::Ecdh))
                    .clone(),
            };
            groups.retain(|group| matches!(group.family, Family::Ecdh | Family::Xdh));
            groups
        }
        Family::Dh => {
            let mut groups = of_suites
                .finite
                .get_or_init(|| groups_of_suites(inv, protocol, Family::Dh))
                .clone();
            groups.retain(|group| group.family == Family::Dh);
            groups
        }
        Family::Ecdsa | Family::Rsa if files::are_of_the_server(asset) => {
            let certificates = protocol.related.iter().filter(|r| r.role == CERTIFICATE);
            // One whose key was not read may be the one that is used.
            let keys: Option<Vec<&AlgorithmSpec>> = certificates
                .map(|r| key_of(inv, inv.get(&r.reference)?))
                .collect();
            keys.unwrap_or_default()
                .into_iter()
                .filter(|key| {
                    let on_a_curve = matches!(key.family, Family::Ec | Family::Ecdsa);
                    key.family == open.family || (open.family == Family::Ecdsa && on_a_curve)
                })
                .map(|key| {
                    let mut told = open.clone();
                    told.key_bits = key.key_bits;
                    told.curve = key.curve;
                    told.parameter_set.clone_from(&key.parameter_set);
                    told
                })
                .collect()
        }
        _ => Vec::new(),
    }
}

/// What the settings of TLS or SSH leave open, although an algorithm was read
/// of them: the key exchange, or the ciphers. The software fills in its own
/// default then, and nothing shows that this is on a list of allowed
/// algorithms. A suite of TLS 1.3 names no key exchange, so a list of such
/// suites alone tells nothing of it.
fn left_open(asset: &Asset, specs: &[(&AlgorithmSpec, bool)]) -> Vec<&'static str> {
    const NOT_READ: [&str; 2] = [
        "its key exchange was not read, so it is not shown to be on the list of allowed algorithms",
        "its ciphers were not read, so they are not shown to be on the list of allowed algorithms",
    ];
    const BY_DEFAULT: &str = "its key exchange is left to the default of the software, so it is \
                              not shown to be on the list of allowed algorithms";
    let AssetKind::Protocol(protocol) = &asset.kind else {
        return Vec::new();
    };
    let ssh = protocol.kind == ProtocolType::Ssh;
    let tls = matches!(
        protocol.kind,
        ProtocolType::Tls | ProtocolType::Dtls | ProtocolType::Quic
    );
    // What was not identified has its own line, and says no more.
    let unknown = specs.iter().any(|(s, _)| s.family == Family::Unknown);
    if specs.is_empty() || unknown || !(ssh || tls) {
        return Vec::new();
    }
    let any = |kinds: &[Primitive]| {
        let is_one = |spec: &AlgorithmSpec| kinds.contains(&spec.primitive());
        specs.iter().any(|(spec, _)| is_one(spec))
    };
    let mut out = Vec::new();
    // Before TLS 1.3 the name of a suite says how the keys are agreed on.
    let named: Vec<&str> = protocol
        .cipher_suites
        .iter()
        .filter_map(|suite| suite.name.as_deref())
        .collect();
    let by_group = ssh
        || protocol.kind == ProtocolType::Quic
        || match protocol.version.as_deref() {
            Some(version) => version.trim_start_matches(['T', 'L', 'S', 'v', ' ']) == "1.3",
            // The versions are open: a suite of an older one says how its own
            // keys are agreed on.
            None => named
                .iter()
                .all(|name| tls_names::suite(name).is_some_and(|(_, parts)| parts.tls13)),
        };
    let by_default = ["tls.keyExchange.default", "ssh.keyExchange.default"]
        .iter()
        .any(|name| asset.properties.contains_key(*name));
    // Where the versions are open TLS 1.3 can be one of them, whatever suites of
    // the older ones are named.
    if by_default && (by_group || protocol.version.is_none()) {
        out.push(BY_DEFAULT);
    } else if by_group && !any(&[Primitive::KeyAgree, Primitive::Kem, Primitive::Combiner]) {
        out.push(NOT_READ[0]);
    }
    let ciphers = [
        Primitive::Ae,
        Primitive::BlockCipher,
        Primitive::StreamCipher,
    ];
    if named.is_empty() && !any(&ciphers) {
        out.push(NOT_READ[1]);
    }
    out
}

/// The names of the cipher suites of an entry for which `wanted` holds, the
/// first ones by name.
fn suites_that(asset: &Asset, wanted: impl Fn(&tls_names::SuiteParts) -> bool) -> Option<String> {
    const MOST: usize = 3;
    let names: Vec<&str> = match &asset.kind {
        AssetKind::Protocol(protocol) => protocol
            .cipher_suites
            .iter()
            .filter_map(|suite| suite.name.as_deref())
            .collect(),
        AssetKind::Algorithm(_) => vec![asset.name.as_str()],
        _ => Vec::new(),
    };
    let is_one = |name: &&str| match tls_names::suite_name(name) {
        Some(SuiteName::Read(_, parts)) => wanted(&parts),
        _ => false,
    };
    let found: BTreeSet<&str> = names.into_iter().filter(is_one).collect();
    let mut listed: Vec<&str> = found.iter().take(MOST).copied().collect();
    let more = found.len().saturating_sub(MOST);
    let rest = format!("{more} more");
    if more > 0 {
        listed.push(&rest);
    }
    (!found.is_empty()).then(|| listed.join(", "))
}

/// The cipher suites of an entry that have no key exchange: their keys come
/// from a pre-shared key alone, or from Kerberos (RFC 4279, section 2; RFC
/// 2712). Every algorithm in the name of such a suite can be on a list, and
/// the way to its keys is still none that the list allows. A suite of TLS 1.3
/// is not one of them: its name never says how the keys are agreed on.
fn without_key_exchange(asset: &Asset) -> Option<String> {
    let none = |parts: &tls_names::SuiteParts| {
        !parts.tls13 && !parts.anonymous && parts.key_exchange.is_none()
    };
    suites_that(asset, none).map(|names| {
        format!(
            "without a key exchange, with keys that come from a pre-shared key or from Kerberos \
             alone, no cipher suite is shown to be on the list of allowed algorithms ({names})"
        )
    })
}

/// The cipher suites of an entry in which nobody shows who he is
/// (`TLS_DH_anon_WITH_...`): "vulnerable to man-in-the-middle attacks" (RFC
/// 5246, appendix A.5 and section F.1.1.1). No signature and no key of the
/// list stands behind such a connection.
fn without_authentication(asset: &Asset) -> Option<String> {
    suites_that(asset, |parts| parts.anonymous).map(|names| {
        format!(
            "without authentication, no cipher suite is shown to be on the list of allowed \
             algorithms ({names})"
        )
    })
}

/// The cipher suites of an entry that encrypt nothing (`..._WITH_NULL_...`;
/// `TLS_SHA384_SHA384` of RFC 9150). The rest of the name can be on a list,
/// and no cipher of the list protects the data. RFC 9151, section 6, has
/// suites with AES-256 alone.
fn without_encryption(asset: &Asset) -> Option<String> {
    suites_that(asset, |parts| parts.null_cipher).map(|names| {
        format!(
            "without encryption, no cipher suite is shown to be on the list of allowed \
             algorithms ({names})"
        )
    })
}

/// Judge the inventory by the policies and add a finding for every asset
/// that uses an algorithm a policy does not allow.
pub fn apply(inv: &mut Inventory, policies: &[Policy]) {
    if policies.is_empty() {
        return;
    }
    let mut out: Vec<Finding> = Vec::new();
    // What a list says of itself stands in every report, also when nothing is
    // against it: a list that is passed says less than it seems to.
    inv.scan.judged_by.extend(policies.iter().map(|p| JudgedBy {
        id: p.id.clone(),
        title: p.title.clone(),
        source: p.source.to_string(),
        note: p.note.clone(),
    }));
    {
        let inv: &Inventory = inv;
        // A public key that a certificate or a private key carries is judged
        // with that certificate or key, as in the assessment.
        let (carried, referenced) = super::judged_with_others(inv);
        // The AES key wrap that a JOSE value names after its key management
        // (`PBES2-HS384+A192KW`), kept beside the entry, is judged with it:
        // with the entry alone, and with every asset that points at it.
        let wraps: BTreeMap<&str, AlgorithmSpec> = inv
            .assets()
            .filter_map(|asset| Some((asset.bom_ref.as_str(), classify::jose_wrap(asset)?)))
            .collect();
        // A part of a hybrid is judged with the hybrid.
        let judged = |asset: &&Asset| !crate::hybrids::is_part(asset);
        for policy in policies {
            for asset in inv.assets().filter(judged) {
                // The issuer's signature on a certificate that is not
                // self-signed is made with the issuer's key, not with the key
                // the certificate carries: what is read of that key (its
                // number of levels) is no fact of the signature.
                let issuer_signature = match &asset.kind {
                    AssetKind::Certificate(cert)
                        if asset
                            .properties
                            .get("x509.selfSigned")
                            .is_none_or(|v| v != "true") =>
                    {
                        cert.signature_algorithm.as_deref()
                    }
                    _ => None,
                };
                // A cipher suite read in full that stands as an algorithm
                // entry is judged by its parts, as the protocol entry that
                // lists the same suite is (`super::cipher_suite_parts`).
                let suite = super::cipher_suite_parts(asset);
                // Each algorithm, and whether it is the issuer's signature.
                let specs: Vec<(&AlgorithmSpec, bool)> = match &asset.kind {
                    AssetKind::Algorithm(a) => {
                        if !referenced.is_alone_somewhere(asset) {
                            continue;
                        }
                        if let Some(parts) = &suite {
                            parts.iter().map(|part| (*part, false)).collect()
                        } else {
                            let mut own = vec![(&a.spec, false)];
                            own.extend(wraps.get(asset.bom_ref.as_str()).map(|wrap| (wrap, false)));
                            own
                        }
                    }
                    AssetKind::Material(m)
                        if m.kind == MaterialType::PublicKey
                            && !carried.is_alone_somewhere(asset) =>
                    {
                        continue;
                    }
                    _ => {
                        let mut seen: BTreeSet<&str> = BTreeSet::new();
                        let references = asset.references();
                        let mut specs: Vec<(&AlgorithmSpec, bool)> = Vec::new();
                        for reference in references.into_iter().filter(|r| seen.insert(*r)) {
                            let Some(other) = inv.get(reference) else {
                                continue;
                            };
                            match &other.kind {
                                AssetKind::Algorithm(a) => {
                                    let by_issuer = issuer_signature == Some(reference);
                                    specs.push((&a.spec, by_issuer));
                                    specs
                                        .extend(wraps.get(reference).map(|wrap| (wrap, by_issuer)));
                                }
                                // The public key that a certificate or a
                                // private key carries is not judged on its
                                // own (see `carried`): it is judged here,
                                // by the algorithm of that key.
                                AssetKind::Material(m) if m.kind == MaterialType::PublicKey => {
                                    let algorithm = m.algorithm.as_deref();
                                    specs.extend(
                                        algorithm
                                            .and_then(|algorithm| inv.get(algorithm))
                                            .and_then(Asset::spec)
                                            .map(|spec| (spec, false)),
                                    );
                                    specs.extend(
                                        algorithm
                                            .and_then(|algorithm| wraps.get(algorithm))
                                            .map(|wrap| (wrap, false)),
                                    );
                                }
                                _ => {}
                            }
                        }
                        specs
                    }
                };
                // The number of levels of an HSS/LMS key and its parameter
                // set are facts of the key. A certificate is judged with the
                // key it carries.
                let of_the_key = |name: &str| {
                    asset.properties.get(name).cloned().or_else(|| {
                        asset.references().into_iter().find_map(|r| {
                            inv.get(r)
                                .and_then(|other| other.properties.get(name).cloned())
                        })
                    })
                };
                let levels = of_the_key(LEVELS);
                let lms_set = of_the_key(LMS_SET).or_else(|| {
                    key_of(inv, asset)
                        .filter(|key| key.family == Family::Lms)
                        .and_then(|key| key.parameter_set.clone())
                });
                // The cipher that a key is for. What the key itself is locked
                // with is a use of a cipher, and has a mode.
                let cipher_of_key = match &asset.kind {
                    AssetKind::Material(m)
                        if matches!(m.kind, MaterialType::SecretKey | MaterialType::Key) =>
                    {
                        m.algorithm
                            .as_deref()
                            .and_then(|algorithm| inv.get(algorithm))
                            .and_then(Asset::spec)
                    }
                    _ => None,
                };
                let with_levels;
                let user: &Asset = match levels {
                    Some(levels) if !asset.properties.contains_key(LEVELS) => {
                        with_levels = asset.clone().with(LEVELS, levels);
                        &with_levels
                    }
                    _ => asset,
                };
                let mut reasons: Vec<Against> = Vec::new();
                let mut not_allowed: Vec<String> = Vec::new();
                let judged = specs.len();
                let open = left_open(asset, &specs);
                let of_suites = GroupsOfSuites::default();
                for (spec, by_issuer) in specs {
                    let user = if by_issuer { asset } else { user };
                    let modeless = cipher_of_key.is_some_and(|own| std::ptr::eq(own, spec));
                    // The name of the signature (its OID) gives no parameter
                    // set of LMS: the key does.
                    let with_set;
                    let spec = match &lms_set {
                        Some(set)
                            if !by_issuer
                                && spec.family == Family::Lms
                                && spec.parameter_set.is_none() =>
                        {
                            with_set = spec.clone().set(set.clone());
                            &with_set
                        }
                        _ => spec,
                    };
                    // What the name of a cipher suite leaves open is judged
                    // as the rest of the entry tells it.
                    let told = match policy.unread(spec) {
                        Some(_) => told_beside(inv, asset, spec, &of_suites),
                        None => Vec::new(),
                    };
                    let each = if told.is_empty() {
                        std::slice::from_ref(spec)
                    } else {
                        told.as_slice()
                    };
                    for spec in each {
                        // With the hash that a signature states by itself.
                        let over = super::signature_over(asset, spec);
                        let spec_used = over.as_ref().unwrap_or(spec);
                        if let Some(against) = policy.judge(spec_used, user, modeless) {
                            let line = against.said(|why| format!("{} ({why})", spec.name()));
                            if !reasons.contains(&line) {
                                reasons.push(line);
                                not_allowed.push(spec.name());
                            }
                        }
                    }
                }
                if policy.allow.is_some() {
                    // Under a list of allowed algorithms: an asset for which
                    // no algorithm was identified, a certificate whose key
                    // or issuer's signature was not read, an asset that was
                    // not read, and names in its settings that this tool
                    // does not know, are not shown to be allowed. One
                    // allowed algorithm does not speak for a part that was
                    // not read.
                    if let AssetKind::Certificate(cert) = &asset.kind {
                        let key = key_of(inv, asset);
                        let signature = cert
                            .signature_algorithm
                            .as_deref()
                            .and_then(|s| inv.get(s))
                            .and_then(Asset::spec);
                        if key.is_none() {
                            reasons.push(Against::not_read(
                                "the algorithm of its key was not read, so it is not shown to be on \
                                 the list of allowed algorithms",
                            ));
                        }
                        if signature.is_none() {
                            reasons.push(Against::not_read(
                                "the algorithm of its issuer's signature was not read, so it is not \
                                 shown to be on the list of allowed algorithms",
                            ));
                        }
                    } else if judged == 0
                        && (!matches!(asset.kind, AssetKind::Algorithm(_)) || suite.is_some())
                    {
                        reasons.push(Against::not_read(
                            "no algorithm was identified for it, so nothing shows that it uses only \
                             allowed algorithms",
                        ));
                    }
                    reasons.extend(open.into_iter().map(Against::not_read));
                    reasons.extend(without_encryption(asset).map(Against::known));
                    reasons.extend(without_authentication(asset).map(Against::known));
                    if !policy.allow_suites_without_key_exchange {
                        reasons.extend(without_key_exchange(asset).map(Against::known));
                    }
                    if asset.properties.get("read").is_some_and(|v| v == "false") {
                        reasons.push(Against::not_read(
                            "it was not read, so nothing shows that it uses only allowed algorithms",
                        ));
                    }
                    for (name, value) in &asset.properties {
                        if name.ends_with(".notRecognised") {
                            reasons.push(Against::not_read(format!(
                                "names that were not identified ({value})"
                            )));
                        }
                    }
                }
                if reasons.is_empty() {
                    continue;
                }
                reasons.sort();
                let words: Vec<&str> = reasons.iter().map(|r| r.why.as_str()).collect();
                let advice = policy.advice.as_deref();
                let advice = if reasons.iter().all(|r| r.not_read) {
                    advice.map_or(LOOK_IT_UP.to_string(), |own| format!("{LOOK_IT_UP} {own}"))
                } else {
                    advice.unwrap_or(ADVICE).to_string()
                };
                let mut found = Finding {
                    rule: policy.rule,
                    severity: policy.severity,
                    category: Category::Policy,
                    asset: asset.bom_ref.clone(),
                    asset_name: asset.name.clone(),
                    message: format!(
                        "Not allowed by the policy {}: {}.",
                        policy.title,
                        words.join("; ")
                    ),
                    advice,
                    source: policy.source,
                    cwe: None,
                    deadline: None,
                    reckoned_end: None,
                    location: asset.occurrences.first().cloned(),
                    only_at: None,
                };
                let beside = match asset.kind {
                    AssetKind::Algorithm(_) => &referenced,
                    _ => &carried,
                };
                found.only_where(asset, |place| beside.is_alone_at(asset, place));
                // What locks one copy of a private key only is said there.
                let locks = super::locks_of_copies(inv, asset);
                let of_a_copy = reasons.len() == not_allowed.len()
                    && not_allowed.iter().all(|name| locks.contains(name));
                if of_a_copy {
                    found.only_where(asset, |place| {
                        not_allowed.iter().any(|name| super::notes(place, name))
                    });
                }
                out.push(found);
            }
        }
    }
    inv.findings.extend(out);
    inv.findings.sort_by(|a, b| {
        a.category
            .cmp(&b.category)
            .then(b.severity.cmp(&a.severity))
            .then(a.asset_name.cmp(&b.asset_name))
            .then(a.rule.cmp(b.rule))
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::knowledge::{modp, ssh_names};
    use crate::model::{Basis, Curve, Found, HashAlg, Mode, Occurrence, RsaScheme};
    use crate::readers::keys::{self, KeyProtection};

    fn cnsa() -> Policy {
        Policy::built_in("cnsa-2.0").unwrap().unwrap()
    }

    fn older() -> Policy {
        Policy::built_in("cnsa-1.0").unwrap().unwrap()
    }

    fn user() -> Asset {
        Asset::algorithm(
            AlgorithmSpec::new(Family::Aes),
            Basis::Read,
            Occurrence::at("f"),
        )
    }

    #[test]
    fn the_built_in_policy_reads_and_names_its_source() {
        let p = cnsa();
        assert_eq!(p.id, "cnsa-2.0");
        assert_eq!(p.rule, "policy/cnsa-2.0");
        assert!(p.source.contains("version 2.2"));
        assert!(p.note.as_deref().unwrap().contains("not a certification"));
        for name in BUILT_IN {
            assert!(Policy::built_in(name).unwrap().is_ok(), "{name}");
        }
        assert!(Policy::built_in("no-such").is_none());
    }

    #[test]
    fn cnsa_allows_what_its_table_names() {
        let p = cnsa();
        let u = user();
        let ok = [
            AlgorithmSpec::new(Family::Aes).bits(256).mode(Mode::Gcm),
            AlgorithmSpec::new(Family::MlKem).set("ML-KEM-1024"),
            AlgorithmSpec::new(Family::MlDsa).set("ML-DSA-87"),
            HashAlg::Sha384.spec(),
            HashAlg::Sha512.spec(),
            AlgorithmSpec::new(Family::Xmss).set("XMSS-SHA2_10_256"),
            AlgorithmSpec::new(Family::Hmac).with_digest(HashAlg::Sha384),
            AlgorithmSpec::new(Family::Pbkdf2).with_digest(HashAlg::Sha512),
            AlgorithmSpec::new(Family::Cmac).set("AES").bits(256),
        ];
        for spec in &ok {
            assert_eq!(p.violation(spec, &u), None, "{}", spec.name());
        }
        // LMS with one level, when the number of levels was read.
        let lms = AlgorithmSpec::new(Family::Lms).set("LMS_SHA256_M24_H10");
        assert_eq!(
            p.violation(&lms, &u.clone().with("hashsig.levels", "1")),
            None
        );
    }

    #[test]
    fn aes_is_allowed_in_the_modes_of_sp_800_38_and_no_other() {
        const LIST: &str = "the list allows AES with 256-bit keys in a mode of the NIST SP 800-38 \
                            series";
        let u = user();
        for p in [cnsa(), older()] {
            let why = |spec: &AlgorithmSpec| p.violation(spec, &u);
            let aes = || AlgorithmSpec::new(Family::Aes).bits(256);
            // ECB stands in SP 800-38A: `weak/ecb` says what is wrong with it.
            for mode in [
                Mode::Ecb,
                Mode::Cbc,
                Mode::CbcHmac,
                Mode::Cfb,
                Mode::Ofb,
                Mode::Ctr,
                Mode::Ccm,
                Mode::Gcm,
                Mode::Xts,
                Mode::Kw,
                Mode::Kwp,
            ] {
                let mut long = aes().mode(mode);
                if mode == Mode::CbcHmac {
                    long = long.with_digest(HashAlg::Sha384);
                }
                assert_eq!(why(&long), None, "{mode:?}");
                let short = AlgorithmSpec::new(Family::Aes).bits(128).mode(mode);
                assert_eq!(why(&short).as_deref(), Some(LIST), "{mode:?}");
            }
            for mode in [Mode::Ocb, Mode::Eax, Mode::Siv, Mode::CbcMac] {
                assert_eq!(why(&aes().mode(mode)).as_deref(), Some(LIST), "{mode:?}");
            }
            assert_eq!(
                why(&aes().mode(Mode::Ff1)).as_deref(),
                Some(
                    "FF1 (NIST SP 800-38G) keeps the format of short data and is no mode for data \
                     in general, and it is not on the list of allowed algorithms"
                )
            );
            // What was not read is said: the size first, then the mode.
            assert_eq!(
                why(&aes()),
                Some(format!("its mode was not read, and {LIST}"))
            );
            let no_size = AlgorithmSpec::new(Family::Aes).mode(Mode::Gcm);
            assert_eq!(
                why(&no_size),
                Some(format!("its size was not read, and {LIST}"))
            );
            // A code built on AES has no mode that could be missing.
            for family in [Family::Cmac, Family::Gmac] {
                let code = AlgorithmSpec::new(family).set("AES");
                assert_eq!(why(&code.clone().bits(256)), None);
                assert!(why(&code.bits(128)).is_some());
            }
        }
    }

    #[test]
    fn the_hash_beside_cbc_is_judged_as_a_hash() {
        let u = user();
        for p in [cnsa(), older()] {
            for name in [
                "AES-256-CBC-HMAC-SHA1",
                "AES-256-CBC-HMAC-SHA256",
                "aes256-cts-hmac-sha1-96",
            ] {
                let spec = crate::knowledge::names::parse(name).unwrap();
                let why = p.violation(&spec, &u).unwrap_or_default();
                assert!(why.starts_with("it uses SHA-"), "{name}: {why}");
            }
            for name in ["aes256-cts-hmac-sha384-192", "AES-256-CBC"] {
                let spec = crate::knowledge::names::parse(name).unwrap();
                assert_eq!(p.violation(&spec, &u), None, "{name}");
            }
            // Without a hash nothing shows that its HMAC is on the list. The
            // size comes first: a hash would not help a key of 128 bits.
            for (name, part) in [
                ("AES-256-CBC-HMAC", "the hash of its HMAC was not read"),
                ("AES-128-CBC-HMAC", "the list allows AES with 256-bit keys"),
            ] {
                let spec = crate::knowledge::names::parse(name).unwrap();
                let why = p.violation(&spec, &u).unwrap_or_default();
                assert!(why.starts_with(part), "{name}: {why}");
            }
        }
        // `A256CBC-HS512` of JOSE is AES-256 with SHA-512 (RFC 7518, section
        // 5.2.5), which only the newer list has. The name that this tool writes
        // for it is judged the same way.
        for name in ["A256CBC-HS512", "AES-256-CBC-HMAC-SHA-512"] {
            let spec = crate::knowledge::names::parse(name).unwrap();
            assert_eq!(cnsa().violation(&spec, &u), None, "{name}");
            let why = older().violation(&spec, &u).unwrap_or_default();
            assert!(why.starts_with("it uses SHA-512: "), "{name}: {why}");
        }
        // A policy that only denies has nothing to say of it.
        let text = r#"{"id": "no-md5", "title": "No MD5", "deny": [{"algorithm": "md5"}]}"#;
        let deny = Policy::parse(text, "house.json").unwrap();
        let spec = crate::knowledge::names::parse("AES-256-CBC-HMAC").unwrap();
        assert_eq!(deny.violation(&spec, &u), None);
    }

    #[test]
    fn a_key_is_not_asked_for_a_mode_and_what_locks_it_is() {
        let refused = |kind: MaterialType, cipher: AlgorithmSpec, policy: Policy| {
            let mut found = Found::new();
            let place = Occurrence::at("a");
            let aes = keys::emit_algorithm(&mut found, &cipher, Basis::Read, &place, &[], None);
            let mut key = crate::model::MaterialAsset::new(kind);
            key.algorithm = Some(aes);
            found.add(Asset::new(
                "key/1".to_string(),
                "a key".to_string(),
                AssetKind::Material(Box::new(key)),
                Basis::Read,
                place,
            ));
            let mut inv = Inventory::new(100);
            inv.absorb(found);
            inv.finish();
            apply(&mut inv, &[policy]);
            inv.findings
                .into_iter()
                .map(|f| f.message)
                .collect::<Vec<_>>()
        };
        let aes = |bits| AlgorithmSpec::new(Family::Aes).bits(bits);
        for kind in [MaterialType::SecretKey, MaterialType::Key] {
            assert!(refused(kind, aes(256), cnsa()).is_empty());
            assert_eq!(refused(kind, aes(128), cnsa()).len(), 1);
            assert_eq!(refused(kind, aes(256).mode(Mode::Ocb), cnsa()).len(), 1);
        }
        // Encrypted data was made with some mode.
        let found = refused(MaterialType::Ciphertext, aes(256), cnsa());
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0].contains("AES-256 (its mode was not read, and the list allows"),
            "{found:?}"
        );
        // A list that denies a mode says nothing of a key without one.
        let text = r#"{"id": "no-ecb", "title": "No ECB",
            "deny": [{"algorithm": "aes", "modes": ["ECB"]}]}"#;
        let house = Policy::parse(text, "house.json").unwrap();
        assert!(refused(MaterialType::SecretKey, aes(256), house).is_empty());
    }

    #[test]
    fn lms_needs_a_parameter_set_of_sp_800_208() {
        let p = cnsa();
        let one = user().with("hashsig.levels", "1");
        let lms = || AlgorithmSpec::new(Family::Lms);
        // The twenty sets of the registry are those of SP 800-208.
        for hash in ["SHA256_M32", "SHA256_M24", "SHAKE_M32", "SHAKE_M24"] {
            for height in [5, 10, 15, 20, 25] {
                let name = format!("LMS_{hash}_H{height}");
                assert!(crate::knowledge::iana::lms_name(&name).is_some(), "{name}");
                assert_eq!(p.violation(&lms().set(name.clone()), &one), None, "{name}");
                assert!(p.violation(&lms().set(name.clone()), &user()).is_some());
            }
        }
        let why = p.violation(&lms(), &one).unwrap_or_default();
        assert!(
            why.starts_with("its parameter set was not read, and the list allows LMS with a"),
            "{why}"
        );
        assert!(p
            .violation(&lms().set("LMS_SHA512_M64_H10"), &one)
            .is_some());
        let set = lms().set("LMS_SHA256_M32_H10");
        let why = p.violation(&set, &user()).unwrap_or_default();
        assert!(
            why.starts_with("its number of levels was not read, and the list allows LMS"),
            "{why}"
        );
        let two = user().with("hashsig.levels", "2");
        let why = p.violation(&set, &two).unwrap_or_default();
        assert!(why.starts_with("the list allows LMS"), "{why}");

        // The key may give the set beside a bare name, as it gives the levels.
        let findings = |set: Option<&str>| {
            let mut found = Found::new();
            let mut entry = Asset::algorithm(lms(), Basis::Read, Occurrence::at("a"))
                .with("hashsig.levels", "1");
            if let Some(set) = set {
                entry = entry.with("hashsig.lms", set);
            }
            found.add(entry);
            let mut inv = Inventory::new(100);
            inv.absorb(found);
            inv.finish();
            apply(&mut inv, &[cnsa()]);
            inv.findings.len()
        };
        assert_eq!(findings(Some("LMS_SHA256_M24_H10")), 0);
        assert_eq!(findings(Some("LMS_SHA512_M64_H10")), 1);
        assert_eq!(findings(None), 1);
    }

    #[test]
    fn the_key_wrap_of_a_jose_value_is_judged_with_its_key_management() {
        // `PBES2-HS384+A192KW` is read as PBKDF2 with HMAC SHA-384, and its
        // wrap AES-192 is kept beside it: the wrap is judged too.
        let refused = |key_management: AlgorithmSpec, wrap: &str| {
            let mut found = Found::new();
            found.add(
                Asset::algorithm(key_management, Basis::Read, Occurrence::at("a"))
                    .with("jose.keyWrap", wrap),
            );
            let mut inv = Inventory::new(100);
            inv.absorb(found);
            inv.finish();
            apply(&mut inv, &[cnsa()]);
            inv.findings
                .iter()
                .filter(|f| f.rule == "policy/cnsa-2.0")
                .map(|f| f.message.clone())
                .collect::<Vec<_>>()
        };
        let pbkdf2 = |digest| AlgorithmSpec::new(Family::Pbkdf2).with_digest(digest);
        let found = refused(pbkdf2(HashAlg::Sha384), "A192KW");
        assert!(found.iter().any(|m| m.contains("AES-192")), "{found:?}");
        assert!(refused(pbkdf2(HashAlg::Sha512), "A256KW").is_empty());
        let found = refused(pbkdf2(HashAlg::Sha512), "A128KW");
        assert!(found.iter().any(|m| m.contains("AES-128")), "{found:?}");
    }

    #[test]
    fn what_points_at_a_jose_value_is_judged_by_its_key_wrap_too() {
        // A key, a certificate (by its issuer's signature, or by the key it
        // carries) and a protocol that point at `PBES2-HS384+A192KW` are
        // judged by its wrap AES-192 too, as the entry alone is. One entry
        // that all of them point at.
        let refused = |value: &str| {
            let entry = |reference: &str, kind: &str, fields: Option<(&str, serde_json::Value)>| {
                let mut component = serde_json::json!({ "type": "cryptographic-asset",
                    "bom-ref": reference, "name": reference,
                    "cryptoProperties": { "assetType": kind } });
                if let Some((key, value)) = fields {
                    component["cryptoProperties"][key] = value;
                }
                component
            };
            let mut algorithm = entry("a", "algorithm", None);
            algorithm["name"] = serde_json::json!(value);
            let key = |algorithm: &str| serde_json::json!({ "type": "public-key", "algorithmRef": algorithm });
            let components = vec![
                algorithm,
                entry(
                    "key",
                    "related-crypto-material",
                    Some(("relatedCryptoMaterialProperties", key("a"))),
                ),
                entry(
                    "signed",
                    "certificate",
                    Some((
                        "certificateProperties",
                        serde_json::json!({ "signatureAlgorithmRef": "a" }),
                    )),
                ),
                entry(
                    "carried",
                    "related-crypto-material",
                    Some(("relatedCryptoMaterialProperties", key("a"))),
                ),
                entry(
                    "carrier",
                    "certificate",
                    Some((
                        "certificateProperties",
                        serde_json::json!({ "subjectPublicKeyRef": "carried" }),
                    )),
                ),
                entry(
                    "tls",
                    "protocol",
                    Some((
                        "protocolProperties",
                        serde_json::json!({ "type": "tls",
                            "cipherSuites": [{ "name": "s", "algorithms": ["a"] }] }),
                    )),
                ),
            ];
            let json = serde_json::json!({ "bomFormat": "CycloneDX", "specVersion": "1.6",
                "version": 1, "components": components });
            let mut inv = crate::ingest::read(json, "theirs.cdx.json", 1_800_000_000, 100)
                .unwrap()
                .inventory;
            crate::assess::assess(&mut inv);
            apply(&mut inv, &[cnsa()]);
            inv.findings
                .iter()
                .filter(|f| f.rule == "policy/cnsa-2.0")
                .map(|f| (f.asset.clone(), f.message.clone()))
                .collect::<Vec<_>>()
        };
        let found = refused("PBES2-HS384+A192KW");
        for user in ["key", "signed", "carrier", "tls"] {
            assert!(
                found
                    .iter()
                    .any(|(asset, message)| asset == user && message.contains("AES-192")),
                "{user}: {found:?}"
            );
        }
        // PBKDF2 over SHA-512 with AES-256 is allowed: the key and the
        // protocol pass, as each part does under its plain name.
        let found = refused("PBES2-HS512+A256KW");
        for user in ["key", "tls"] {
            assert!(
                found.iter().all(|(asset, _)| asset != user),
                "{user}: {found:?}"
            );
        }
    }

    #[test]
    fn cnsa_does_not_allow_the_rest_and_says_why() {
        let p = cnsa();
        let u = user();
        let cases: Vec<(AlgorithmSpec, &str)> = vec![
            (
                AlgorithmSpec::new(Family::Aes).bits(128).mode(Mode::Gcm),
                "the list allows AES with 256-bit keys in a mode of the NIST SP 800-38 series",
            ),
            (
                AlgorithmSpec::new(Family::Aes).mode(Mode::Gcm),
                "its size was not read, and the list allows AES with 256-bit keys in a mode of the NIST SP 800-38 series",
            ),
            (
                AlgorithmSpec::new(Family::MlKem).set("ML-KEM-768"),
                "the list allows ML-KEM-1024",
            ),
            (
                AlgorithmSpec::new(Family::MlDsa).set("ML-DSA-65"),
                "the list allows ML-DSA-87",
            ),
            (HashAlg::Sha256.spec(), "the list allows SHA-384 or SHA-512"),
            (
                HashAlg::Sha512_256.spec(),
                "the list allows SHA-384 or SHA-512",
            ),
            (
                AlgorithmSpec::new(Family::Rsa).bits(4096),
                "not on the list of allowed algorithms",
            ),
            (
                AlgorithmSpec::new(Family::Ecdh).on(Curve::P384),
                "not on the list of allowed algorithms",
            ),
            (
                AlgorithmSpec::new(Family::ChaCha20).set("ChaCha20-Poly1305"),
                "not on the list of allowed algorithms",
            ),
            (
                AlgorithmSpec::new(Family::SlhDsa).set("SLH-DSA-SHA2-128s"),
                "SLH-DSA is not part of the suite",
            ),
            (
                AlgorithmSpec::new(Family::Xmss).set("XMSSMT-SHA2_20/2_256"),
                "the multi-tree XMSS^MT is not allowed",
            ),
            (
                HashAlg::Sha3_384.spec(),
                "SHA3-384 and SHA3-512 are allowed for internal hardware functionality only",
            ),
            (
                AlgorithmSpec::new(Family::Hmac).with_digest(HashAlg::Sha256),
                "it uses SHA-256: the list allows SHA-384 or SHA-512",
            ),
            (
                AlgorithmSpec::new(Family::Scrypt),
                "not on the list of allowed algorithms",
            ),
        ];
        for (spec, why) in &cases {
            assert_eq!(
                p.violation(spec, &u).as_deref(),
                Some(*why),
                "{}",
                spec.name()
            );
        }
    }

    #[test]
    fn the_older_list_says_that_it_is_the_older_one() {
        let p = older();
        assert_eq!(p.id, "cnsa-1.0");
        assert_eq!(p.rule, "policy/cnsa-1.0");
        assert_eq!(p.severity, Severity::High);
        assert!(p.title.contains("the older list"), "{}", p.title);
        for part in [
            "PP-26-4956",
            "page 7, Table II",
            "October 2016",
            "do not withstand a large quantum computer",
            "asks for the move to CNSA 2.0",
        ] {
            assert!(p.source.contains(part), "{part}: {}", p.source);
        }
        let note = p.note.as_deref().unwrap();
        for part in ["not a certification", "not ready for quantum computers"] {
            assert!(note.contains(part), "{part}: {note}");
        }
        // It sends nobody back from the later list to this one.
        let advice = p.advice.as_deref().unwrap();
        assert!(advice.starts_with("Keep what is on the list of CNSA 2.0"));
        assert_eq!(cnsa().advice, None);
    }

    #[test]
    fn the_older_list_allows_what_its_table_names() {
        let p = older();
        let u = user();
        let rsa = |bits| AlgorithmSpec::new(Family::Rsa).bits(bits);
        let ok = [
            AlgorithmSpec::new(Family::Aes).bits(256).mode(Mode::Gcm),
            AlgorithmSpec::new(Family::Ecdh).on(Curve::P384),
            AlgorithmSpec::new(Family::Ecdsa).on(Curve::P384),
            AlgorithmSpec::new(Family::Ecdsa)
                .on(Curve::P384)
                .with_digest(HashAlg::Sha384),
            // A key on the curve, of which nothing says what it is for.
            AlgorithmSpec::new(Family::Ec).on(Curve::P384),
            HashAlg::Sha384.spec(),
            // RFC 3526, by the numbers of IKE and by those of SSH.
            modp::group("modp3072").unwrap(),
            modp::group("modp8192").unwrap().ephemeral(),
            ssh_names::kex("diffie-hellman-group15-sha512").unwrap(),
            ssh_names::kex("diffie-hellman-group16-sha512").unwrap(),
            // RFC 9151, section 5.3.
            tls_names::group("ffdhe3072").unwrap(),
            tls_names::group("ffdhe4096").unwrap().ephemeral(),
            rsa(3072),
            rsa(4096)
                .scheme(RsaScheme::Pkcs1v15Signature)
                .with_digest(HashAlg::Sha384),
            rsa(3072)
                .scheme(RsaScheme::Pss)
                .with_digest(HashAlg::Sha384),
            AlgorithmSpec::new(Family::Hmac).with_digest(HashAlg::Sha384),
            AlgorithmSpec::new(Family::Hkdf).with_digest(HashAlg::Sha384),
            AlgorithmSpec::new(Family::Pbkdf2).with_digest(HashAlg::Sha384),
            AlgorithmSpec::new(Family::Cmac).set("AES").bits(256),
        ];
        for spec in &ok {
            assert_eq!(p.violation(spec, &u), None, "{}", spec.name());
        }
    }

    #[test]
    fn the_older_list_refuses_the_rest_and_says_why() {
        const P521: &str = "the table names P-384 alone. Page 1 of the same document gives curves \
                            \"other than P-384 or P-521\" as an example of what is not approved";
        const DH: &str = "the list allows Diffie-Hellman with a group of RFC 3526 from 3072 bits, \
                          or with ffdhe3072 or ffdhe4096";
        const RSA: &str = "the list allows RSA with a modulus of 3072 bits or more";
        const NONE: &str = "not on the list of allowed algorithms";
        let p = older();
        let u = user();
        let new = AlgorithmSpec::new;
        let cases: Vec<(AlgorithmSpec, &str)> = vec![
            (
                new(Family::Aes).bits(128).mode(Mode::Gcm),
                "the list allows AES with 256-bit keys in a mode of the NIST SP 800-38 series",
            ),
            (new(Family::Rsa).bits(2048), RSA),
            (new(Family::Rsa).bits(3071), RSA),
            // Too small, whichever group it is.
            (new(Family::Dh).bits(2048), DH),
            (modp::group("modp2048").unwrap(), DH),
            // Large enough, and a group that neither document names: one with
            // a small subgroup, two of RFC 7919, and what SSH agrees on.
            (modp::group("modp2048s256").unwrap(), DH),
            (tls_names::group("ffdhe6144").unwrap(), DH),
            (tls_names::group("ffdhe8192").unwrap(), DH),
            (
                ssh_names::kex("diffie-hellman-group-exchange-sha256").unwrap(),
                DH,
            ),
            // The password exchange SRP is no Diffie-Hellman of the list.
            (new(Family::Dh).set("SRP"), DH),
            (new(Family::Dsa).bits(3072), NONE),
            (
                new(Family::Ecdsa).on(Curve::P256),
                "the list allows ECDSA with the curve P-384",
            ),
            (
                new(Family::Ecdh).on(Curve::P256),
                "the list allows ECDH with the curve P-384",
            ),
            (
                new(Family::Ec).on(Curve::P256),
                "the list allows keys on the curve P-384, for ECDH or ECDSA",
            ),
            // As many bits as P-384, and another curve.
            (
                new(Family::Ecdsa).on(Curve::BrainpoolP384r1),
                "the list allows ECDSA with the curve P-384",
            ),
            // What the document says of P-521 is said with it.
            (new(Family::Ecdsa).on(Curve::P521), P521),
            (new(Family::Ecdh).on(Curve::P521), P521),
            (new(Family::Ec).on(Curve::P521), P521),
            (new(Family::Xdh).on(Curve::Curve25519), NONE),
            (new(Family::EdDsa).on(Curve::Ed25519), NONE),
            (HashAlg::Sha256.spec(), "the list allows SHA-384"),
            (HashAlg::Sha512_256.spec(), "the list allows SHA-384"),
            (
                HashAlg::Sha512.spec(),
                "the table names SHA-384 alone; SHA-512 is on the list of CNSA 2.0",
            ),
            (HashAlg::Sha1.spec(), NONE),
            (HashAlg::Sha3_384.spec(), NONE),
            (new(Family::TripleDes), NONE),
            (new(Family::ChaCha20).set("ChaCha20-Poly1305"), NONE),
            (new(Family::SlhDsa).set("SLH-DSA-SHA2-256s"), NONE),
            // The newer algorithms are not on it, and the reader is told
            // where they stand.
            (
                new(Family::MlKem).set("ML-KEM-1024"),
                "this older list names no post-quantum algorithm; ML-KEM-1024 is on the list of \
                 CNSA 2.0",
            ),
            (
                new(Family::MlDsa).set("ML-DSA-87"),
                "this older list names no post-quantum algorithm; ML-DSA-87 is on the list of \
                 CNSA 2.0",
            ),
            (
                new(Family::Lms).set("LMS_SHA256_M24_H10"),
                "this older list names no post-quantum algorithm; LMS with one level is on the \
                 list of CNSA 2.0, for signing firmware and software",
            ),
            (
                new(Family::Xmss).set("XMSSMT-SHA2_20/2_256"),
                "this older list names no post-quantum algorithm, and the multi-tree XMSS^MT is \
                 not on the list of CNSA 2.0 either",
            ),
            (
                new(Family::Xmss).set("XMSS-SHA2_10_256"),
                "this older list names no post-quantum algorithm; XMSS is on the list of CNSA 2.0, \
                 for signing firmware and software",
            ),
            // The hash of a signature and of a construction.
            (
                new(Family::Rsa)
                    .bits(4096)
                    .scheme(RsaScheme::Pss)
                    .with_digest(HashAlg::Sha256),
                "it uses SHA-256: the list allows SHA-384",
            ),
            (
                new(Family::Hmac).with_digest(HashAlg::Sha1),
                "it uses SHA-1: not on the list of allowed algorithms",
            ),
            // What was not read is said, and not called wrong.
            (
                new(Family::Ecdh),
                "its curve was not read, and the list allows ECDH with the curve P-384",
            ),
            (
                new(Family::Rsa),
                "its size was not read, and the list allows RSA with a modulus of 3072 bits or more",
            ),
        ];
        for (spec, why) in &cases {
            assert_eq!(
                p.violation(spec, &u).as_deref(),
                Some(*why),
                "{}",
                spec.name()
            );
        }
        // A prime of its own, and a name without a group: nothing shows that
        // it is one of those on the list.
        for spec in [new(Family::Dh).bits(3072), new(Family::Dh)] {
            let why = p.violation(&spec, &u).unwrap();
            assert_eq!(why, format!("its group was not identified, and {DH}"));
        }
    }

    /// What a policy says of a cipher suite: as an algorithm entry, and as
    /// the only suite of a protocol entry with a list of groups beside it.
    fn of_a_suite(name: &str, groups: &[&str], policy: &Policy) -> (String, String) {
        use serde_json::json;
        let mut suite = json!({ "name": name });
        if !groups.is_empty() {
            suite["tlsGroups"] = json!(groups);
        }
        let document = json!({ "bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
            "components": [
                { "type": "cryptographic-asset", "bom-ref": "a", "name": name,
                    "cryptoProperties": { "assetType": "algorithm" } },
                { "type": "cryptographic-asset", "bom-ref": "p", "name": "settings",
                    "cryptoProperties": { "assetType": "protocol", "protocolProperties": {
                        "type": "tls", "version": "1.2", "cipherSuites": [suite] } } }] });
        let mut read =
            crate::ingest::read(document, "theirs.cdx.json", 1_800_000_000, 100).unwrap();
        apply(&mut read.inventory, std::slice::from_ref(policy));
        let of = |asset: &str| {
            let all = read.inventory.findings.iter();
            let of_the_entry = all.filter(|f| f.asset == asset);
            of_the_entry.map(|f| f.message.as_str()).collect::<String>()
        };
        (of("a"), of("p"))
    }

    #[test]
    fn a_suite_that_encrypts_nothing_does_not_pass_a_list() {
        const NONE: &str = "without encryption, no cipher suite is shown to be on the list of \
                            allowed algorithms";
        for (name, groups, open) in [
            ("TLS_ECDHE_PSK_WITH_NULL_SHA384", vec!["secp384r1"], true),
            ("ECDHE-PSK-NULL-SHA384", vec!["secp384r1"], true),
            ("TLS_RSA_WITH_NULL_SHA256", vec![], true),
            ("TLS_SHA384_SHA384", vec!["secp384r1"], true),
            // The same with a cipher
            (
                "TLS_DHE_PSK_WITH_AES_256_GCM_SHA384",
                vec!["ffdhe3072"],
                false,
            ),
            ("TLS_AES_256_GCM_SHA384", vec!["secp384r1"], false),
        ] {
            for policy in [cnsa(), older()] {
                let (entry, settings) = of_a_suite(name, &groups, &policy);
                for told in [entry, settings] {
                    assert_eq!(told.contains(NONE), open, "{} {name}: {told}", policy.id);
                    assert_eq!(told.contains(&format!("({name})")), open, "{told}");
                }
            }
        }
        // The same for a suite in which nobody shows who he is.
        const NOBODY: &str = "without authentication, no cipher suite is shown to be on the list";
        for (name, groups, open) in [
            (
                "TLS_DH_anon_WITH_AES_256_GCM_SHA384",
                vec!["ffdhe3072"],
                true,
            ),
            ("AECDH-AES256-SHA", vec!["secp384r1"], true),
            (
                "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
                vec!["ffdhe3072"],
                false,
            ),
            ("TLS_AES_256_GCM_SHA384", vec!["secp384r1"], false),
        ] {
            for policy in [cnsa(), older()] {
                let (entry, settings) = of_a_suite(name, &groups, &policy);
                for told in [entry, settings] {
                    assert_eq!(told.contains(NOBODY), open, "{} {name}: {told}", policy.id);
                }
            }
        }
        // A policy that only denies says nothing of it.
        let deny = Policy::parse(
            r#"{ "id": "d", "title": "D", "deny": [{"algorithm": "md5"}] }"#,
            "d.json",
        )
        .unwrap();
        assert_eq!(
            of_a_suite("TLS_RSA_WITH_NULL_SHA256", &[], &deny),
            (String::new(), String::new())
        );
    }

    #[test]
    fn a_suite_whose_keys_come_from_a_shared_key_alone_does_not_pass_a_list() {
        const NONE: &str = "from a pre-shared key or from Kerberos alone, no cipher suite is \
                            shown to be on the list of allowed algorithms";
        let own = |more: &str| {
            let text = format!(
                r#"{{ "id": "own", "title": "Own", "allow": [{{"algorithm": "aes", "minBits": 256}},
                    {{"algorithm": "sha2", "minBits": 384}}], "constructions": ["hmac"]{more} }}"#
            );
            Policy::parse(&text, "own.json").unwrap()
        };
        let allowed = own(r#", "allowSuitesWithoutKeyExchange": true"#);
        for (name, alone) in [
            ("TLS_PSK_WITH_AES_256_GCM_SHA384", true),
            ("PSK-AES256-CBC-SHA384", true),
            ("TLS_PSK_WITH_AES_256_CCM", true),
            ("TLS_KRB5_WITH_3DES_EDE_CBC_SHA", true),
            // A key exchange stands beside the shared key, or in the place of
            // one, and it is judged.
            ("TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384", false),
            ("TLS_DHE_PSK_WITH_AES_256_GCM_SHA384", false),
            ("TLS_RSA_PSK_WITH_AES_256_GCM_SHA384", false),
            ("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", false),
            ("TLS_DH_anon_WITH_AES_256_GCM_SHA384", false),
            // Its name never says how the keys are agreed on.
            ("TLS_AES_256_GCM_SHA384", false),
        ] {
            for policy in [cnsa(), older(), own("")] {
                let (entry, settings) = of_a_suite(name, &[], &policy);
                for told in [entry, settings] {
                    assert_eq!(told.contains(NONE), alone, "{} {name}: {told}", policy.id);
                    let by_name = format!("{NONE} ({name})");
                    assert_eq!(told.contains(&by_name), alone, "{told}");
                }
            }
            let (entry, settings) = of_a_suite(name, &[], &allowed);
            for told in [entry, settings] {
                assert!(!told.contains(NONE), "{name}: {told}");
            }
        }
        // The algorithms of the name are all on this list, and it says that
        // such suites are allowed.
        let name = "TLS_PSK_WITH_AES_256_GCM_SHA384";
        assert_eq!(
            of_a_suite(name, &[], &allowed),
            (String::new(), String::new())
        );
        // A list that only denies does not judge what it does not name.
        let deny = r#"{"id": "d", "title": "D", "deny": [{"algorithm": "des"}]}"#;
        let deny = Policy::parse(deny, "d.json").unwrap();
        assert_eq!(of_a_suite(name, &[], &deny), (String::new(), String::new()));
    }

    #[test]
    fn many_suites_without_a_key_exchange_are_counted_and_not_all_named() {
        use serde_json::json;
        let names = [
            "TLS_PSK_WITH_AES_256_CCM",
            "TLS_PSK_WITH_AES_256_CCM_8",
            "TLS_PSK_WITH_AES_256_CBC_SHA384",
            "TLS_PSK_WITH_AES_256_GCM_SHA384",
            "TLS_PSK_WITH_AES_256_GCM_SHA384",
            "TLS_PSK_WITH_NULL_SHA384",
        ];
        let suites: Vec<_> = names.iter().map(|name| json!({ "name": name })).collect();
        let told = of_theirs(
            json!({ "type": "tls", "version": "1.2", "cipherSuites": suites }),
            cnsa(),
        );
        assert!(
            told.contains(
                "(TLS_PSK_WITH_AES_256_CBC_SHA384, TLS_PSK_WITH_AES_256_CCM, \
                 TLS_PSK_WITH_AES_256_CCM_8, 2 more)"
            ),
            "{told}"
        );
    }

    #[test]
    fn groups_that_a_cbom_lists_at_its_suites_tell_the_group_of_diffie_hellman() {
        const SUITE: &str = "TLS_DHE_DSS_WITH_AES_256_GCM_SHA384";
        const OPEN: &str = "its group was not identified";
        let told = |groups: &[&str]| of_a_suite(SUITE, groups, &older()).1;
        for (groups, want, never) in [
            (&[][..], Some(OPEN), "ffdhe2048"),
            (&["ffdhe3072"], None, OPEN),
            (&["ffdhe3072", "secp384r1"], None, OPEN),
            (
                &["ffdhe3072", "ffdhe2048"],
                Some("ffdhe2048 (the list allows"),
                OPEN,
            ),
            // No group of Diffie-Hellman stands in the list.
            (&["secp384r1"], Some(OPEN), "P-384"),
            // One name of the list is not known.
            (&["ffdhe3072", "future"], Some(OPEN), "ffdhe3072 (the list"),
        ] {
            let told = told(groups);
            assert!(told.contains("DSA"), "{groups:?}: {told}");
            assert!(
                want.is_none_or(|want| told.contains(want)),
                "{groups:?}: {told}"
            );
            assert!(!told.contains(never), "{groups:?} {never}: {told}");
        }
    }

    #[test]
    fn what_was_only_not_read_is_to_be_looked_up_and_not_replaced() {
        let advice = |specs: &[AlgorithmSpec], policy: &Policy| {
            let place = Occurrence::at("etc/settings");
            let mut found = Found::new();
            for spec in specs {
                keys::emit_algorithm(&mut found, spec, Basis::Read, &place, &[], None);
            }
            let mut inv = Inventory::new(100);
            inv.absorb(found);
            inv.finish();
            apply(&mut inv, std::slice::from_ref(policy));
            inv.findings.iter().map(|f| f.advice.clone()).collect()
        };
        let (rsa, small) = (
            AlgorithmSpec::new(Family::Rsa),
            AlgorithmSpec::new(Family::Rsa).bits(1024),
        );
        let own =
            r#"{"id": "own", "title": "Own", "allow": [{"algorithm": "rsa", "minBits": 3072}]}"#;
        let own = Policy::parse(own, "own.json").unwrap();
        let of =
            |specs: &[AlgorithmSpec], policy: &Policy| -> Vec<String> { advice(specs, policy) };
        assert_eq!(of(std::slice::from_ref(&rsa), &own), [LOOK_IT_UP]);
        assert_eq!(of(std::slice::from_ref(&small), &own), [ADVICE]);
        // A list with advice of its own keeps it.
        let of_the_list = older().advice.unwrap();
        assert_eq!(
            of(&[rsa], &older()),
            [format!("{LOOK_IT_UP} {of_the_list}")]
        );
        assert_eq!(of(&[small], &older()), [of_the_list]);
    }

    #[test]
    fn both_lists_judge_side_by_side_and_hide_no_finding_on_quantum_computers() {
        let mut found = Found::new();
        for (place, spec) in [
            ("a.key", AlgorithmSpec::new(Family::Rsa).bits(3072)),
            (
                "b.key",
                AlgorithmSpec::new(Family::MlKem).set("ML-KEM-1024"),
            ),
            ("c.key", AlgorithmSpec::new(Family::Rsa).bits(2048)),
        ] {
            let facts = keys::bare_facts(spec, Basis::Read);
            let at = Occurrence::at(place);
            keys::emit_private_key(
                &mut found,
                &facts,
                "PKCS#8",
                KeyProtection::NotRead,
                place.as_bytes(),
                &at,
            );
        }
        let mut inv = Inventory::new(100);
        inv.absorb(found);
        inv.finish();
        crate::assess::assess(&mut inv);
        let told = |inv: &Inventory, name: &str, start: &str| -> Vec<&'static str> {
            inv.findings
                .iter()
                .filter(|f| f.asset_name == name && f.rule.starts_with(start))
                .map(|f| f.rule)
                .collect()
        };
        let before = told(&inv, "RSA-3072 private key", "quantum/");
        assert!(!before.is_empty(), "{:?}", inv.findings);
        apply(&mut inv, &[older(), cnsa()]);
        let policies = |name| told(&inv, name, "policy/");
        // On the older list alone, on the later list alone, and on neither.
        assert_eq!(policies("RSA-3072 private key"), ["policy/cnsa-2.0"]);
        assert_eq!(policies("ML-KEM-1024 private key"), ["policy/cnsa-1.0"]);
        assert_eq!(
            policies("RSA-2048 private key"),
            ["policy/cnsa-1.0", "policy/cnsa-2.0"]
        );
        // To be on the older list is no protection against a quantum
        // computer, and the report still says so.
        assert_eq!(told(&inv, "RSA-3072 private key", "quantum/"), before);
        for found in &inv.findings {
            let to_the_list = found.advice == ADVICE;
            match found.rule {
                "policy/cnsa-1.0" => {
                    assert!(found
                        .advice
                        .starts_with("Keep what is on the list of CNSA 2.0"));
                }
                rule => assert_eq!(to_the_list, rule == "policy/cnsa-2.0", "{rule}"),
            }
        }
    }

    #[test]
    fn the_older_list_judges_a_suite_by_what_its_name_says_and_what_it_leaves_open() {
        use serde_json::json;
        let names = [
            // Of the older list, but for the curves, which the name of a
            // suite leaves open.
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
            "TLS_AES_256_GCM_SHA384",
            "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
        ];
        let mut components = Vec::new();
        for (i, name) in names.iter().enumerate() {
            components.push(
                json!({ "type": "cryptographic-asset", "bom-ref": format!("a{i}"), "name": name,
                    "cryptoProperties": { "assetType": "algorithm" } }),
            );
            components.push(json!({ "type": "cryptographic-asset", "bom-ref": format!("p{i}"),
                "name": format!("suite {i}"), "cryptoProperties": { "assetType": "protocol",
                    "protocolProperties": { "type": "tls", "cipherSuites": [{ "name": name }] } } }));
        }
        let document = json!({ "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "components": components });
        let mut read =
            crate::ingest::read(document, "theirs.cdx.json", 1_800_000_000, 100).unwrap();
        crate::assess::assess(&mut read.inventory);
        apply(&mut read.inventory, &[older()]);
        let of = |asset: &str| -> String {
            read.inventory
                .findings
                .iter()
                .filter(|f| f.asset == asset && f.rule == "policy/cnsa-1.0")
                .map(|f| f.message.as_str())
                .collect()
        };
        for at in ["a", "p"] {
            let open = of(&format!("{at}0"));
            for part in [
                "Not allowed by the policy CNSA 1.0 (the older list): ",
                "ECDHE (its curve was not read, and the list allows ECDH with the curve P-384)",
                "ECDSA (its curve was not read, and the list allows ECDSA with the curve P-384)",
            ] {
                assert!(open.contains(part), "{at}0 {part}: {open}");
            }
            assert!(!open.contains("AES"), "{at}0: {open}");
            assert!(!open.contains("SHA-384"), "{at}0: {open}");
            let weak = of(&format!("{at}2"));
            for part in ["AES-128", "SHA-1"] {
                assert!(weak.contains(part), "{at}2 {part}: {weak}");
            }
        }
        // A suite of TLS 1.3 names no key exchange. The suite by itself is
        // on the list; settings that name nothing beside it are not shown to
        // be.
        assert_eq!(of("a1"), "");
        assert_eq!(
            of("p1"),
            "Not allowed by the policy CNSA 1.0 (the older list): its key exchange was not read, \
             so it is not shown to be on the list of allowed algorithms."
        );
    }

    /// What a policy says of a protocol entry in a CBOM of another tool.
    fn of_theirs(protocol: serde_json::Value, policy: Policy) -> String {
        use serde_json::json;
        let document = json!({ "bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
            "components": [{ "type": "cryptographic-asset", "bom-ref": "p", "name": "settings",
                "cryptoProperties": { "assetType": "protocol",
                    "protocolProperties": protocol } }] });
        let mut read =
            crate::ingest::read(document, "theirs.cdx.json", 1_800_000_000, 100).unwrap();
        apply(&mut read.inventory, &[policy]);
        let all = &read.inventory.findings;
        let of_the_entry = all.iter().filter(|f| f.asset == "p");
        of_the_entry
            .map(|f| {
                let (_, reasons) = f.message.split_once(": ").unwrap();
                reasons.to_string()
            })
            .collect()
    }

    #[test]
    fn groups_that_a_cbom_lists_at_its_suites_tell_the_curve() {
        use serde_json::json;
        const OPEN: &str =
            "ECDHE (its curve was not read, and the list allows ECDH with the curve P-384)";
        const RSA: &str = "RSA-PKCS1-1.5 (its size was not read, and the list allows RSA with a \
                           modulus of 3072 bits or more)";
        let suite =
            |groups: &[&str]| json!({ "name": "ECDHE-RSA-AES256-GCM-SHA384", "tlsGroups": groups });
        let said = |suites: &[serde_json::Value]| {
            of_theirs(
                json!({ "type": "tls", "version": "1.2", "cipherSuites": suites }),
                older(),
            )
        };
        assert_eq!(said(&[suite(&["secp384r1"])]), format!("{RSA}."));
        assert_eq!(
            said(&[suite(&["secp384r1", "prime256v1"])]),
            format!("ECDHE-P-256 (the list allows ECDH with the curve P-384); {RSA}.")
        );
        // Set twice with different values: both are in use.
        assert_eq!(
            said(&[suite(&["secp384r1"]), suite(&["x25519"])]),
            format!("{RSA}; x25519 (not on the list of allowed algorithms).")
        );
        // One of two suites says nothing of its groups.
        let bare = json!({ "name": "ECDHE-RSA-AES256-GCM-SHA384" });
        assert_eq!(
            said(&[suite(&["secp384r1"]), bare]),
            format!("{OPEN}; {RSA}.")
        );
        // A name that is not known leaves it open what else is in use, and
        // so does a list without an elliptic curve.
        let unknown = said(&[suite(&["secp384r1", "future"])]);
        assert!(unknown.contains(OPEN), "{unknown}");
        assert!(unknown.contains("TLS keyExchange future"), "{unknown}");
        let finite = said(&[suite(&["ffdhe3072"])]);
        assert_eq!(finite, format!("{OPEN}; {RSA}."));
    }

    #[test]
    fn settings_that_leave_the_key_exchange_or_the_ciphers_open_do_not_pass_a_list() {
        use crate::model::{ProtocolAsset, ProtocolType, Related};
        const NO_EXCHANGE: &str = "its key exchange was not read";
        const BY_DEFAULT: &str = "its key exchange is left to the default of the software";
        const NO_CIPHERS: &str = "its ciphers were not read";
        const TLS: &str = "tls.keyExchange.default";
        const SSH: &str = "ssh.keyExchange.default";
        let aes = AlgorithmSpec::new(Family::Aes).bits(256).mode(Mode::Gcm);
        let p384 = AlgorithmSpec::new(Family::Ecdh).on(Curve::P384);
        let kem = AlgorithmSpec::new(Family::MlKem).set("ML-KEM-1024");
        let judge = |kind: ProtocolType,
                     version: Option<&str>,
                     specs: &[&AlgorithmSpec],
                     property: Option<&str>,
                     policy: Policy| {
            let place = Occurrence::at("etc/settings");
            let mut found = Found::new();
            let mut protocol = ProtocolAsset::new(kind, version);
            for spec in specs {
                let id = keys::emit_algorithm(&mut found, spec, Basis::Read, &place, &[], None);
                protocol.related.push(Related::new("algorithm", &id));
            }
            let mut settings = Asset::new(
                "settings/1".to_string(),
                "settings".to_string(),
                AssetKind::Protocol(Box::new(protocol)),
                Basis::Read,
                place,
            );
            if let Some(name) = property {
                settings = settings.with(name, "the file does not set it".to_string());
            }
            found.add(settings);
            let mut inv = Inventory::new(100);
            inv.absorb(found);
            inv.finish();
            apply(&mut inv, &[policy]);
            let all = inv.findings.iter().filter(|f| f.asset == "settings/1");
            all.map(|f| f.message.as_str()).collect::<String>()
        };
        let (tls, ssh) = (ProtocolType::Tls, ProtocolType::Ssh);
        let new = Some("1.3");
        for (kind, version, specs, property, want) in [
            // Everything is said, and all of it is on the list.
            (tls, new, vec![&aes, &p384], None, vec![]),
            (ssh, Some("2"), vec![&aes, &p384], None, vec![]),
            (tls, new, vec![&aes], None, vec![NO_EXCHANGE]),
            (tls, new, vec![&aes], Some(TLS), vec![BY_DEFAULT]),
            // `secp384r1:auto`: the library adds its own groups.
            (tls, new, vec![&aes, &p384], Some(TLS), vec![BY_DEFAULT]),
            (tls, new, vec![&p384], None, vec![NO_CIPHERS]),
            (ssh, Some("2"), vec![&aes], Some(SSH), vec![BY_DEFAULT]),
            (ssh, Some("2"), vec![&p384], None, vec![NO_CIPHERS]),
            // Before TLS 1.3 the ciphers that are missing say it all: the
            // suite would name the key exchange.
            (tls, Some("1.2"), vec![&p384], Some(TLS), vec![NO_CIPHERS]),
            // The versions are open, as in most files of OpenVPN.
            (tls, None, vec![&aes], Some(TLS), vec![BY_DEFAULT]),
            (tls, None, vec![&aes, &p384], Some(TLS), vec![BY_DEFAULT]),
            (tls, None, vec![&aes, &p384], None, vec![]),
            (tls, None, vec![&aes], None, vec![NO_EXCHANGE]),
            // Another protocol, of which this tool cannot say what is open.
            (ProtocolType::Wpa, None, vec![&aes], None, vec![]),
        ] {
            let told = judge(kind, version, &specs, property, older());
            for line in [NO_EXCHANGE, BY_DEFAULT, NO_CIPHERS] {
                let times = usize::from(want.contains(&line));
                assert_eq!(
                    told.matches(line).count(),
                    times,
                    "{specs:?} {line}: {told}"
                );
            }
            assert_eq!(told.is_empty(), want.is_empty(), "{specs:?}: {told}");
        }
        // The later list asks the same, and a list that only denies does not.
        assert_eq!(judge(tls, new, &[&aes, &kem], None, cnsa()), "");
        let told = judge(tls, new, &[&aes], Some(TLS), cnsa());
        assert!(told.contains(BY_DEFAULT), "{told}");
        let deny = r#"{"id": "d", "title": "D", "deny": [{"algorithm": "des"}]}"#;
        let denies = Policy::parse(deny, "d.json").unwrap();
        assert_eq!(judge(tls, new, &[&aes], Some(TLS), denies), "");
    }

    /// The settings of a server for TLS 1.2: a suite, properties of the entry
    /// (`tls.groups` with the curves that the settings list), and the keys of
    /// the certificates that they name. What a policy says of the settings.
    fn server(
        suite: &str,
        said: &[(&str, &str)],
        certificates: &[AlgorithmSpec],
        policy: Policy,
    ) -> String {
        use crate::model::{CertificateAsset, CipherSuite, ProtocolAsset, ProtocolType, Related};
        let place = Occurrence::at("etc/nginx.conf");
        let mut found = Found::new();
        let algorithm = |found: &mut Found, spec: &AlgorithmSpec| {
            keys::emit_algorithm(found, spec, Basis::Read, &place, &[], None)
        };
        let mut protocol = ProtocolAsset::new(ProtocolType::Tls, Some("1.2"));
        let (_, parts) = tls_names::suite(suite).unwrap();
        protocol.cipher_suites.push(CipherSuite {
            name: Some(suite.to_string()),
            algorithms: parts
                .algorithms()
                .into_iter()
                .map(|spec| algorithm(&mut found, spec))
                .collect(),
            ..CipherSuite::default()
        });
        for (number, key) in certificates.iter().enumerate() {
            let at = Occurrence::at(&format!("etc/{number}.crt"));
            let facts = keys::bare_facts(key.clone(), Basis::Read);
            // Of a certificate whose key was not read, nothing stands here.
            let read = key.family != Family::Unknown;
            let held = CertificateAsset {
                subject_public_key: read
                    .then(|| keys::emit_public_key(&mut found, &facts, "SPKI", &at)),
                signature_algorithm: read.then(|| algorithm(&mut found, key)),
                ..CertificateAsset::default()
            };
            let reference = format!("cert/{number}");
            found.add(Asset::new(
                reference.clone(),
                format!("CN={number}"),
                AssetKind::Certificate(Box::new(held)),
                Basis::Read,
                at,
            ));
            protocol.related.push(Related::new(CERTIFICATE, &reference));
        }
        let mut settings = Asset::new(
            "tls/1".to_string(),
            "TLS 1.2 settings".to_string(),
            AssetKind::Protocol(Box::new(protocol)),
            Basis::Read,
            place.clone(),
        )
        .with("tls.product", "nginx");
        for (name, value) in said {
            settings = settings.with(name, (*value).to_string());
        }
        found.add(settings);
        let mut inv = Inventory::new(100);
        inv.absorb(found);
        inv.finish();
        apply(&mut inv, &[policy]);
        let of_the_settings = inv.findings.iter().filter(|f| f.asset == "tls/1");
        of_the_settings.map(|f| f.message.as_str()).collect()
    }

    #[test]
    fn what_a_suite_leaves_open_is_judged_as_the_settings_beside_it_tell() {
        const SUITE: &str = "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384";
        const NO_CURVE: &str = "its curve was not read";
        let key = |curve| AlgorithmSpec::new(Family::Ec).on(curve);
        let p384 = [key(Curve::P384)];
        let said = |said: &[(&str, &str)], certificates: &[AlgorithmSpec]| {
            server(SUITE, said, certificates, older())
        };
        // Set by the older list, with the certificate in the same scan.
        assert_eq!(said(&[("tls.groups", "secp384r1")], &p384), "");
        // Each of these leaves something open or names a thing that is not on
        // the list. What was read is never said to be not read.
        let ecdhe = format!("ECDHE ({NO_CURVE}");
        let ecdsa = format!("ECDSA ({NO_CURVE}");
        let missing = "/etc/a.crt (no certificate was found there in this scan)";
        let one = ("tls.groups", "secp384r1");
        for (settings, certificates, want, never) in [
            (vec![], &p384[..], ecdhe.as_str(), ecdsa.as_str()),
            (vec![one], &[][..], &ecdsa, &ecdhe),
            (
                vec![one, (files::NOT_LINKED, missing)],
                &p384,
                &ecdsa,
                &ecdhe,
            ),
            // The certificate can be that of a client: the key of the suite
            // is the one of the server on the other side.
            (vec![one, ("tls.product", "OpenVPN")], &p384, &ecdsa, &ecdhe),
            // The library's own list is in use beside the curve.
            (
                vec![("tls.groups", "DEFAULT:secp384r1")],
                &p384,
                &ecdhe,
                &ecdsa,
            ),
            // A part of the list is chosen at run time.
            (
                vec![one, ("tls.groups.note", "a part")],
                &p384,
                &ecdhe,
                &ecdsa,
            ),
            (
                vec![("tls.groups", "prime256v1:secp384r1")],
                &p384,
                "ECDHE-P-256 (the list allows ECDH with the curve P-384)",
                NO_CURVE,
            ),
            (
                vec![("tls.groups", "X25519")],
                &p384,
                "x25519 (not on the list of allowed algorithms)",
                NO_CURVE,
            ),
            // The key of one certificate, and of the one that signed it.
            (
                vec![one],
                &[key(Curve::P384), key(Curve::P256)],
                "ECDSA-P-256 (the list allows ECDSA with the curve P-384)",
                NO_CURVE,
            ),
            // Two certificates, and the key of one of them was not read: it
            // may be the one that is used.
            (
                vec![one],
                &[key(Curve::P384), AlgorithmSpec::unknown("a key")],
                &ecdsa,
                &ecdhe,
            ),
        ] {
            let told = said(&settings, certificates);
            assert!(told.contains(want), "{settings:?} {want}: {told}");
            assert!(!told.contains(never), "{settings:?} {never}: {told}");
        }
        // The certificate tells what the key that was not found would tell.
        let no_key = "/etc/a.key (no private key was found there in this scan)";
        assert_eq!(said(&[one, (files::NOT_LINKED, no_key)], &p384), "");
        // The size of an RSA key.
        let rsa = |bits| {
            let key = [AlgorithmSpec::new(Family::Rsa).bits(bits)];
            server(
                "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
                &[one],
                &key,
                older(),
            )
        };
        assert_eq!(rsa(3072), "");
        let small = rsa(2048);
        let allowed = "the list allows RSA with a modulus of 3072 bits or more";
        assert!(small.contains("2048") && small.contains(allowed), "{small}");
        assert!(!small.contains("not read"), "{small}");
        // A list that names no curve says what it says of the family.
        let later = server(SUITE, &[one], &p384, cnsa());
        for family in ["ECDHE", "ECDSA"] {
            let line = format!("{family} (not on the list of allowed algorithms)");
            assert!(later.contains(&line), "{line}: {later}");
        }
    }

    #[test]
    fn under_a_list_what_is_not_shown_to_be_allowed_is_not_allowed() {
        let p = cnsa();
        let u = user();
        // An algorithm that was not identified.
        let why = p.violation(&AlgorithmSpec::unknown("x"), &u).unwrap();
        assert!(why.contains("not identified"), "{why}");
        // A construction whose hash was not read.
        let why = p.violation(&AlgorithmSpec::new(Family::Hmac), &u).unwrap();
        assert!(
            why.contains("the hash it is built on was not read"),
            "{why}"
        );
        // A message authentication code on AES is judged as AES with its key.
        let why = p
            .violation(&AlgorithmSpec::new(Family::Cmac).set("AES").bits(128), &u)
            .unwrap();
        assert!(
            why.contains("the list allows AES with 256-bit keys"),
            "{why}"
        );
        assert!(p
            .violation(&AlgorithmSpec::new(Family::Cmac).set("AES"), &u)
            .is_some());
        assert!(p.violation(&AlgorithmSpec::new(Family::Gmac), &u).is_some());
        // LMS whose number of levels was not read is not shown to have one.
        let lms = AlgorithmSpec::new(Family::Lms).set("LMS_SHA256_M24_H10");
        let why = |spec: &AlgorithmSpec, user: &Asset| p.violation(spec, user).unwrap();
        let levels = "its number of levels was not read, and the list allows LMS";
        assert!(why(&lms, &u).starts_with(levels), "{}", why(&lms, &u));
        // Two levels were read, and are too many; a set that is not listed is
        // against the list by itself.
        let two = u.clone().with("hashsig.levels", "2");
        assert!(why(&lms, &two).starts_with("the list allows LMS"));
        let other = AlgorithmSpec::new(Family::Lms).set("LMS_X");
        assert!(why(&other, &u).starts_with("the list allows LMS"));

        // A policy that only denies cannot judge any of these.
        let deny = Policy::parse(
            r#"{ "id": "no-md5", "title": "No MD5", "deny": [ { "algorithm": "md5" } ], "constructions": ["hmac", "cmac"] }"#,
            "test",
        )
        .unwrap();
        assert_eq!(deny.violation(&AlgorithmSpec::unknown("x"), &u), None);
        assert_eq!(deny.violation(&AlgorithmSpec::new(Family::Hmac), &u), None);
        assert_eq!(
            deny.violation(&AlgorithmSpec::new(Family::Cmac).set("AES").bits(128), &u),
            None
        );
        assert_eq!(deny.violation(&lms, &u), None);
    }

    #[test]
    fn a_certificate_is_judged_by_its_key_as_well_as_by_its_signature() {
        use crate::model::{CertificateAsset, MaterialAsset, MaterialType, Related};
        // Signed with ML-DSA-87, which the suite allows, over an RSA-1024
        // key, which it does not.
        let certificate = |key: AlgorithmSpec| -> Inventory {
            let mut found = Found::new();
            let place = Occurrence::at("c.pem");
            let signature = keys::emit_algorithm(
                &mut found,
                &AlgorithmSpec::new(Family::MlDsa).set("ML-DSA-87"),
                Basis::Read,
                &place,
                &[],
                None,
            );
            let key_algorithm =
                keys::emit_algorithm(&mut found, &key, Basis::Read, &place, &[], None);
            let mut public = MaterialAsset::new(MaterialType::PublicKey);
            public.algorithm = Some(key_algorithm.clone());
            public
                .related
                .push(Related::new("algorithm", &key_algorithm));
            found.add(Asset::new(
                "key/public".to_string(),
                "public key".to_string(),
                AssetKind::Material(Box::new(public)),
                Basis::Read,
                place.clone(),
            ));
            let held = CertificateAsset {
                signature_algorithm: Some(signature.clone()),
                subject_public_key: Some("key/public".to_string()),
                related: vec![
                    Related::new("algorithm", &signature),
                    Related::new("publicKey", "key/public"),
                ],
                ..CertificateAsset::default()
            };
            found.add(Asset::new(
                "cert/1".to_string(),
                "CN=test".to_string(),
                AssetKind::Certificate(Box::new(held)),
                Basis::Read,
                place,
            ));
            let mut inv = Inventory::new(100);
            inv.absorb(found);
            inv.finish();
            apply(&mut inv, &[cnsa()]);
            inv
        };
        let weak = certificate(AlgorithmSpec::new(Family::Rsa).bits(1024));
        let found: Vec<&Finding> = weak
            .findings
            .iter()
            .filter(|f| f.rule == "policy/cnsa-2.0")
            .collect();
        assert_eq!(found.len(), 1, "{:?}", weak.findings);
        assert_eq!(found[0].asset_name, "CN=test");
        assert!(
            found[0].message.contains("RSA-1024"),
            "{}",
            found[0].message
        );
        // With a key the suite allows, the certificate passes.
        let allowed = certificate(AlgorithmSpec::new(Family::MlDsa).set("ML-DSA-87"));
        assert!(
            allowed.findings.iter().all(|f| f.rule != "policy/cnsa-2.0"),
            "{:?}",
            allowed.findings
        );
    }

    #[test]
    fn under_a_list_a_part_that_was_not_read_is_not_shown_to_be_allowed() {
        use crate::model::{CertificateAsset, MaterialAsset, MaterialType, Related};
        let allowed = AlgorithmSpec::new(Family::MlDsa).set("ML-DSA-87");
        // A certificate signed with ML-DSA-87, whose key is given by `key`:
        // `None` for no key at all, `Some(None)` for a key whose algorithm
        // was not read. `signed` false leaves the signature out.
        let certificate = |key: Option<Option<AlgorithmSpec>>, signed: bool| -> Inventory {
            let mut found = Found::new();
            let place = Occurrence::at("c.pem");
            let mut held = CertificateAsset::default();
            if signed {
                let signature =
                    keys::emit_algorithm(&mut found, &allowed, Basis::Read, &place, &[], None);
                held.signature_algorithm = Some(signature.clone());
                held.related.push(Related::new("algorithm", &signature));
            }
            if let Some(key) = key {
                let mut public = MaterialAsset::new(MaterialType::PublicKey);
                if let Some(spec) = key {
                    let algorithm =
                        keys::emit_algorithm(&mut found, &spec, Basis::Read, &place, &[], None);
                    public.algorithm = Some(algorithm.clone());
                    public.related.push(Related::new("algorithm", &algorithm));
                }
                found.add(Asset::new(
                    "key/public".to_string(),
                    "public key".to_string(),
                    AssetKind::Material(Box::new(public)),
                    Basis::Read,
                    place.clone(),
                ));
                held.subject_public_key = Some("key/public".to_string());
                held.related.push(Related::new("publicKey", "key/public"));
            }
            found.add(Asset::new(
                "cert/1".to_string(),
                "CN=test".to_string(),
                AssetKind::Certificate(Box::new(held)),
                Basis::Read,
                place,
            ));
            let mut inv = Inventory::new(100);
            inv.absorb(found);
            inv.finish();
            inv
        };
        let message = |mut inv: Inventory, policy: &Policy| -> Option<String> {
            apply(&mut inv, std::slice::from_ref(policy));
            inv.findings
                .iter()
                .find(|f| f.rule == policy.rule && f.asset_name == "CN=test")
                .map(|f| f.message.clone())
        };
        let p = cnsa();
        for (key, signed, why) in [
            (None, true, "the algorithm of its key was not read"),
            (Some(None), true, "the algorithm of its key was not read"),
            (
                Some(Some(allowed.clone())),
                false,
                "the algorithm of its issuer's signature was not read",
            ),
        ] {
            let said = message(certificate(key.clone(), signed), &p);
            assert!(
                said.as_deref().is_some_and(|m| m.contains(why)),
                "{key:?} {signed}: {said:?}"
            );
        }
        // Both read and allowed: the certificate passes.
        assert_eq!(
            message(certificate(Some(Some(allowed.clone())), true), &p),
            None
        );
        // An asset that was not read, beside an allowed algorithm.
        let unread = |read: &str| -> Inventory {
            let mut found = Found::new();
            let aes = keys::emit_algorithm(
                &mut found,
                &AlgorithmSpec::new(Family::Aes).bits(256).mode(Mode::Gcm),
                Basis::Read,
                &Occurrence::at("m.bin"),
                &[],
                None,
            );
            let mut data = MaterialAsset::new(MaterialType::Ciphertext);
            data.related
                .push(Related::new("contentEncryptionAlgorithm", &aes));
            found.add(
                Asset::new(
                    "data/1".to_string(),
                    "CN=test".to_string(),
                    AssetKind::Material(Box::new(data)),
                    Basis::Read,
                    Occurrence::at("m.bin"),
                )
                .with("read", read)
                .with("read.reason", "the file is too large"),
            );
            let mut inv = Inventory::new(100);
            inv.absorb(found);
            inv.finish();
            inv
        };
        let said = message(unread("false"), &p);
        assert!(
            said.as_deref()
                .is_some_and(|m| m.contains("it was not read")),
            "{said:?}"
        );
        assert_eq!(message(unread("true"), &p), None);
        // A policy that only denies cannot judge what was not read.
        let deny = Policy::parse(
            r#"{ "id": "no-md5", "title": "No MD5", "deny": [ { "algorithm": "md5" } ] }"#,
            "test",
        )
        .unwrap();
        assert_eq!(message(certificate(None, true), &deny), None);
        assert_eq!(message(unread("false"), &deny), None);
    }

    #[test]
    fn the_levels_of_a_certificates_key_are_not_those_of_its_issuers_key() {
        use crate::model::{CertificateAsset, MaterialAsset, MaterialType, Related};
        // A certificate with an LMS key of one level, signed by an issuer
        // with HSS/LMS: the identifier of the signature does not give the
        // issuer's levels (RFC 8708, section 3: its parameters "MUST be
        // absent"), and the certificate's key is not the issuer's key
        // unless the certificate is self-signed.
        let certificate = |self_signed: &str| -> Vec<Finding> {
            let mut found = Found::new();
            let place = Occurrence::at("c.pem");
            let signature = keys::emit_algorithm(
                &mut found,
                &AlgorithmSpec::new(Family::Lms),
                Basis::Read,
                &place,
                &[],
                None,
            );
            let key = keys::emit_algorithm(
                &mut found,
                &AlgorithmSpec::new(Family::Lms).set("LMS_SHA256_M24_H10"),
                Basis::Read,
                &place,
                &[],
                None,
            );
            let mut public = MaterialAsset::new(MaterialType::PublicKey);
            public.algorithm = Some(key.clone());
            public.related.push(Related::new("algorithm", &key));
            found.add(
                Asset::new(
                    "key/public".to_string(),
                    "LMS public key".to_string(),
                    AssetKind::Material(Box::new(public)),
                    Basis::Read,
                    place.clone(),
                )
                .with("hashsig.levels", "1"),
            );
            let held = CertificateAsset {
                signature_algorithm: Some(signature.clone()),
                subject_public_key: Some("key/public".to_string()),
                related: vec![
                    Related::new("algorithm", &signature),
                    Related::new("publicKey", "key/public"),
                ],
                ..CertificateAsset::default()
            };
            found.add(
                Asset::new(
                    "cert/1".to_string(),
                    "CN=firmware".to_string(),
                    AssetKind::Certificate(Box::new(held)),
                    Basis::Read,
                    place,
                )
                .with("x509.selfSigned", self_signed),
            );
            let mut inv = Inventory::new(100);
            inv.absorb(found);
            inv.finish();
            apply(&mut inv, &[cnsa()]);
            inv.findings
                .into_iter()
                .filter(|f| f.rule == "policy/cnsa-2.0")
                .collect()
        };
        let issued = certificate("false");
        assert_eq!(issued.len(), 1, "{issued:?}");
        assert!(
            issued[0]
                .message
                .contains("LMS (its parameter set was not read, and the list allows LMS with"),
            "{}",
            issued[0].message
        );
        // Self-signed: the issuer's key is the certificate's own key, as
        // the reader of certificates takes it.
        assert!(certificate("true").is_empty());
    }

    #[test]
    fn a_limit_in_bits_holds_for_a_curve_known_only_by_its_name() {
        let u = user();
        let rule = |text: &str| serde_json::from_str::<Matcher>(text).unwrap();
        let ec = |set: &str| AlgorithmSpec::new(Family::Ec).set(set);
        let at_least = rule(r#"{ "algorithm": "ec", "minBits": 256 }"#);
        let below = rule(r#"{ "algorithm": "ec", "maxBits": 255 }"#);
        for (set, large, small) in [
            ("brainpoolP320r1", true, false),
            ("secp160r1", false, true),
            ("sect233k1", false, true),
            // Of a curve without a size, no limit is shown to hold.
            ("curve OID 1.2.3.4.5", false, false),
        ] {
            assert_eq!(at_least.matches(&ec(set), &u), large, "{set}");
            assert_eq!(below.matches(&ec(set), &u), small, "{set}");
        }
    }

    #[test]
    fn xcbc_and_a_cmac_whose_cipher_was_not_read_are_not_aes_cmac() {
        let u = user();
        let policy = |allow: &str| {
            Policy::parse(
                &format!(
                    r#"{{ "id": "house", "title": "House", "allow": [ {allow} ], "constructions": ["cmac", "gmac"] }}"#
                ),
                "test",
            )
            .unwrap()
        };
        let aes128 = policy(r#"{ "algorithm": "aes", "minBits": 128 }"#);
        let any_aes = policy(r#"{ "algorithm": "aes" }"#);
        let xcbc = AlgorithmSpec::new(Family::Cmac).set("AES-XCBC").bits(128);
        let unread = AlgorithmSpec::new(Family::Cmac);
        let unread_sized = AlgorithmSpec::new(Family::Cmac).bits(256);
        for p in [&aes128, &any_aes] {
            let why = p.violation(&xcbc, &u);
            assert!(
                why.as_deref().is_some_and(|w| w.contains("XCBC")),
                "{why:?}"
            );
            for spec in [&unread, &unread_sized] {
                let why = p.violation(spec, &u);
                assert!(
                    why.as_deref().is_some_and(|w| w.contains("was not read")),
                    "{}: {why:?}",
                    spec.name()
                );
            }
        }
        // Under CNSA 2.0 the reason is not that XCBC is AES with a short key.
        let why = cnsa().violation(&xcbc, &u).unwrap_or_default();
        assert!(
            why.contains("XCBC") && !why.contains("built on AES"),
            "{why}"
        );
        // CMAC on AES, and GMAC (which is on AES), are judged as AES.
        let cmac = AlgorithmSpec::new(Family::Cmac).set("AES").bits(128);
        assert_eq!(aes128.violation(&cmac, &u), None);
        assert_eq!(
            aes128.violation(&AlgorithmSpec::new(Family::Gmac).bits(128), &u),
            None
        );
        assert!(aes128
            .violation(
                &AlgorithmSpec::new(Family::Gmac).set("CAMELLIA").bits(128),
                &u
            )
            .is_some());
    }

    #[test]
    fn xmss_names_that_cnsa_refused_by_name_are_still_refused() {
        let p = cnsa();
        let u = user();
        for written in [
            "XMSS^MT",
            "XMSSMT",
            "xmss^mt",
            "XMSSMT-SHA2_20/2_256",
            "XMSSMT-SHA2_20/2_512",
            "XMSSMT-SHAKE256_60/12_192",
            "XMSS-SHA2_10_512",
            "XMSS-SHAKE_10_256",
            "XMSS-SHAKE_20_512",
            "XMSS-SHA2_10_999",
            "XMSSMT-SHA2_20/2_999",
            "XMSS",
        ] {
            let refused = crate::knowledge::names::parse(written)
                .is_none_or(|spec| p.violation(&spec, &u).is_some());
            assert!(refused, "{written}");
        }
    }

    #[test]
    fn an_xmss_name_is_judged_by_its_own_parameter_set() {
        let p = cnsa();
        let u = user();
        let named = |written: &str| crate::knowledge::names::parse(written).unwrap();
        // A single-tree set that the suite lists is allowed by its name.
        for written in ["XMSS-SHA2_10_256", "XMSS-SHAKE256_20_192"] {
            assert_eq!(p.violation(&named(written), &u), None, "{written}");
        }
        // The multi-tree rule names itself.
        for written in ["XMSS^MT", "XMSSMT-SHA2_20/2_256", "XMSSMT-SHA2_20/2_512"] {
            assert_eq!(
                p.violation(&named(written), &u).as_deref(),
                Some("the multi-tree XMSS^MT is not allowed"),
                "{written}"
            );
        }
    }

    #[test]
    fn the_multi_tree_variant_of_xmss_is_told_by_its_identifier_alone() {
        // 1.3.6.1.5.5.7.6.35 is XMSS^MT. CNSA 2.0 allows XMSS and not the
        // multi-tree variant, and the identifier is all a signature or a
        // private key gives.
        let p = cnsa();
        let u = user();
        let multi = crate::knowledge::oids::signature("1.3.6.1.5.5.7.6.35").unwrap();
        assert_eq!(
            p.violation(&multi, &u).as_deref(),
            Some("the multi-tree XMSS^MT is not allowed")
        );
        // The single-tree scheme is allowed with a parameter set of SP
        // 800-208. Its identifier alone does not give the set, so it is not
        // shown to be on the list; a set that SP 800-208 leaves out is not
        // on it.
        let single = crate::knowledge::oids::signature("1.3.6.1.5.5.7.6.34").unwrap();
        assert!(p
            .violation(&single, &u)
            .unwrap()
            .contains("the list allows XMSS"));
        let xmss = |set: &str| AlgorithmSpec::new(Family::Xmss).set(set.to_string());
        assert_eq!(p.violation(&xmss("XMSS-SHA2_10_256"), &u), None);
        assert_eq!(p.violation(&xmss("XMSS-SHAKE256_20_192"), &u), None);
        assert!(p.violation(&xmss("XMSS-SHA2_10_512"), &u).is_some());
        assert!(p.violation(&xmss("XMSS-SHAKE_10_256"), &u).is_some());
    }

    #[test]
    fn the_pre_hash_form_of_ml_dsa_is_not_on_the_list() {
        // NSA, CNSA 2.0 FAQ: HashML-DSA is not allowed at the present time.
        let p = cnsa();
        let u = user();
        let named = crate::knowledge::names::parse("HashML-DSA-87-SHA512").unwrap();
        assert!(p.violation(&named, &u).is_some(), "{}", named.name());
        let by_identifier = crate::knowledge::oids::signature("2.16.840.1.101.3.4.3.34").unwrap();
        assert!(
            p.violation(&by_identifier, &u).is_some(),
            "{}",
            by_identifier.name()
        );
        assert_eq!(
            p.violation(&crate::knowledge::names::parse("ML-DSA-87").unwrap(), &u),
            None
        );
        // HMAC over SHA-512/256 is judged by that hash, not by SHA-512.
        let hmac = crate::knowledge::names::parse("HmacSHA512/256").unwrap();
        assert!(p.violation(&hmac, &u).unwrap().contains("SHA-512/256"));
    }

    #[test]
    fn assets_of_which_nothing_was_identified_do_not_pass_a_list() {
        use crate::model::{MaterialAsset, MaterialType, ProtocolAsset, ProtocolType, Related};
        let material = |reference: &str, name: &str, held: MaterialAsset, basis: Basis| {
            Asset::new(
                reference.to_string(),
                name.to_string(),
                AssetKind::Material(Box::new(held)),
                basis,
                Occurrence::at(reference),
            )
        };
        let mut found = Found::new();
        // A key file of which nothing was read.
        found.add(material(
            "key/unread",
            "a key",
            MaterialAsset::new(MaterialType::PrivateKey),
            Basis::Assumed,
        ));
        // Encrypted data whose cipher this tool does not know.
        let unknown = keys::emit_algorithm(
            &mut found,
            &AlgorithmSpec::unknown("content encryption algorithm OID 1.2.3.4"),
            Basis::Read,
            &Occurrence::at("m.p7m"),
            &[],
            None,
        );
        let mut data = MaterialAsset::new(MaterialType::Ciphertext);
        data.related
            .push(Related::new("contentEncryptionAlgorithm", &unknown));
        found.add(material("data/1", "encrypted data", data, Basis::Read));
        // Settings that name an allowed cipher and a group this tool does
        // not know.
        let aes = keys::emit_algorithm(
            &mut found,
            &AlgorithmSpec::new(Family::Aes).bits(256).mode(Mode::Gcm),
            Basis::Read,
            &Occurrence::at("server.conf"),
            &[],
            None,
        );
        let mut protocol = ProtocolAsset::new(ProtocolType::Tls, Some("1.3"));
        protocol.related.push(Related::new("encryption", &aes));
        found.add(
            Asset::new(
                "protocol/1".to_string(),
                "TLS settings".to_string(),
                AssetKind::Protocol(Box::new(protocol)),
                Basis::Read,
                Occurrence::at("server.conf"),
            )
            .with("tls.groups.notRecognised", "FutureGroup2048"),
        );
        // An HSS/LMS private key with two levels: the levels are a fact of
        // the public key it carries.
        let lms = keys::emit_algorithm(
            &mut found,
            &AlgorithmSpec::new(Family::Lms).set("LMS_SHA256_M32_H10"),
            Basis::Read,
            &Occurrence::at("fw.key"),
            &[],
            None,
        );
        let mut public = MaterialAsset::new(MaterialType::PublicKey);
        public.algorithm = Some(lms.clone());
        found.add(
            material("key/lms-public", "LMS public key", public, Basis::Read)
                .with("hashsig.levels", "2"),
        );
        let mut private = MaterialAsset::new(MaterialType::PrivateKey);
        private.algorithm = Some(lms.clone());
        private
            .related
            .push(Related::new("publicKey", "key/lms-public"));
        found.add(material(
            "key/lms-private",
            "LMS private key",
            private,
            Basis::Read,
        ));

        let mut inv = Inventory::new(100);
        inv.absorb(found);
        inv.finish();
        apply(&mut inv, &[cnsa()]);
        let message_of = |name: &str| -> String {
            inv.findings
                .iter()
                .find(|f| f.rule == "policy/cnsa-2.0" && f.asset_name == name)
                .map(|f| f.message.clone())
                .unwrap_or_default()
        };
        assert!(
            message_of("a key").contains("no algorithm was identified"),
            "{:?}",
            inv.findings
        );
        assert!(
            message_of("encrypted data").contains("it was not identified"),
            "{:?}",
            inv.findings
        );
        assert!(
            message_of("TLS settings").contains("names that were not identified (FutureGroup2048)"),
            "{:?}",
            inv.findings
        );
        assert!(
            message_of("LMS private key").contains("the list allows LMS"),
            "{:?}",
            inv.findings
        );

        // With one level the key is allowed.
        let mut one_level = Inventory::new(100);
        for asset in inv.assets() {
            let mut asset = asset.clone();
            if asset.bom_ref == "key/lms-public" {
                asset = asset.with("hashsig.levels", "1");
            }
            one_level.insert(asset);
        }
        one_level.finish();
        apply(&mut one_level, &[cnsa()]);
        assert!(!one_level
            .findings
            .iter()
            .any(|f| f.asset_name == "LMS private key"));
    }

    #[test]
    fn hss_with_more_than_one_level_is_not_lms_for_cnsa() {
        let p = cnsa();
        let lms = AlgorithmSpec::new(Family::Lms).set("LMS_SHA256_M32_H10");
        let single = user().with("hashsig.levels", "1");
        let multi = user().with("hashsig.levels", "2");
        assert_eq!(p.violation(&lms, &single), None);
        assert!(p.violation(&lms, &multi).is_some());
    }

    #[test]
    fn assets_get_one_finding_for_each_policy() {
        let mut found = Found::new();
        let facts = keys::bare_facts(AlgorithmSpec::new(Family::Rsa).bits(3072), Basis::Read);
        let enc = keys::read_dek_info("AES-128-CBC,00");
        keys::emit_private_key(
            &mut found,
            &facts,
            "PKCS#1",
            KeyProtection::Password(&enc),
            b"x",
            &Occurrence::at("a.key"),
        );
        let pq = keys::bare_facts(
            AlgorithmSpec::new(Family::MlKem).set("ML-KEM-1024"),
            Basis::Read,
        );
        keys::emit_private_key(
            &mut found,
            &pq,
            "PKCS#8",
            KeyProtection::NotRead,
            b"y",
            &Occurrence::at("b.key"),
        );
        let mut inv = Inventory::new(100);
        inv.absorb(found);
        inv.finish();
        crate::assess::assess(&mut inv);
        let before = inv.findings.len();
        apply(&mut inv, &[cnsa()]);
        let mine: Vec<&Finding> = inv
            .findings
            .iter()
            .filter(|f| f.rule == "policy/cnsa-2.0")
            .collect();
        assert_eq!(mine.len(), 1);
        assert_eq!(inv.findings.len(), before + 1);
        assert_eq!(mine[0].asset_name, "RSA-3072 private key");
        assert_eq!(mine[0].category, Category::Policy);
        assert!(mine[0]
            .message
            .starts_with("Not allowed by the policy CNSA 2.0: "));
        assert!(mine[0]
            .message
            .contains("RSA-3072 (not on the list of allowed algorithms)"));
        assert!(mine[0]
            .message
            .contains("AES-128-CBC (the list allows AES with 256-bit keys in a mode of"));
        assert!(mine[0].message.contains("EVP_BytesToKey-MD5"));
        // No policy: nothing changes.
        let count = inv.findings.len();
        apply(&mut inv, &[]);
        assert_eq!(inv.findings.len(), count);
    }

    #[test]
    fn what_locks_one_copy_of_a_key_is_said_at_that_copy() {
        let mut found = crate::model::Found::new();
        let mut facts = keys::bare_facts(
            AlgorithmSpec::new(Family::MlDsa).set("ML-DSA-87"),
            Basis::Read,
        );
        facts.public_bytes = Some(b"the public half".to_vec());
        for (place, bits) in [("a.key", 256), ("b.key", 128)] {
            let lock = keys::Encryption {
                kdf: None,
                cipher: Some(AlgorithmSpec::new(Family::Aes).bits(bits).mode(Mode::Cbc)),
                iterations: None,
                unknown_oid: None,
                notes: Vec::new(),
            };
            let how = KeyProtection::Password(&lock);
            let place = Occurrence::at(place);
            keys::emit_private_key(&mut found, &facts, "PKCS#8", how, b"x", &place);
        }
        let mut inv = Inventory::new(100);
        inv.absorb(found);
        inv.finish();
        apply(&mut inv, &[cnsa()]);
        assert_eq!(inv.findings.len(), 1, "{:?}", inv.findings);
        let found = &inv.findings[0];
        assert!(found.message.contains("AES-128"), "{}", found.message);
        assert!(!found.message.contains("ML-DSA-87"), "{}", found.message);
        let places = found.only_at.as_ref().unwrap();
        assert_eq!(places.len(), 1);
        assert_eq!(places[0].location, "b.key");
    }

    #[test]
    fn a_policy_of_ones_own() {
        let text = r#"{
            "id": "house-rules", "title": "House rules", "severity": "medium",
            "deny": [
                {"algorithm": "rsa", "maxBits": 2047, "note": "RSA below 2048 bits"},
                {"algorithm": "*", "digests": ["SHA-1", "MD5"], "note": "SHA-1 and MD5 are not used"},
                {"algorithm": "aes", "modes": ["ECB"]}
            ]
        }"#;
        let p = Policy::parse(text, "house.json").unwrap();
        let u = user();
        assert_eq!(p.severity, Severity::Medium);
        assert_eq!(p.rule, "policy/house-rules");
        assert_eq!(
            p.violation(&AlgorithmSpec::new(Family::Rsa).bits(1024), &u)
                .as_deref(),
            Some("RSA below 2048 bits")
        );
        assert_eq!(
            p.violation(&AlgorithmSpec::new(Family::Rsa).bits(2048), &u),
            None
        );
        // CBC names its form with ciphertext stealing too, CFB the one of 8
        // bits, and neither names CTR.
        let of_modes = text.replace("[\"ECB\"]", "[\"CBC\", \"CFB\"]");
        let of_modes = Policy::parse(&of_modes, "house.json").unwrap();
        for (mode, denied) in [
            (Mode::Cbc, true),
            (Mode::Cts, true),
            (Mode::Cfb8, true),
            (Mode::Ctr, false),
        ] {
            let spec = AlgorithmSpec::new(Family::Aes).bits(256).mode(mode);
            assert_eq!(of_modes.violation(&spec, &u).is_some(), denied, "{mode:?}");
        }
        // A size that was not read is not below 2048.
        assert_eq!(p.violation(&AlgorithmSpec::new(Family::Rsa), &u), None);
        let sha1_signature = AlgorithmSpec::new(Family::Rsa)
            .bits(2048)
            .scheme(RsaScheme::Pkcs1v15Signature)
            .with_digest(HashAlg::Sha1);
        assert_eq!(
            p.violation(&sha1_signature, &u).as_deref(),
            Some("SHA-1 and MD5 are not used")
        );
        assert_eq!(
            p.violation(
                &AlgorithmSpec::new(Family::Aes).bits(256).mode(Mode::Ecb),
                &u
            )
            .as_deref(),
            Some("denied by the policy")
        );
        assert_eq!(
            p.violation(
                &AlgorithmSpec::new(Family::Aes).bits(256).mode(Mode::Gcm),
                &u
            ),
            None
        );
    }

    #[test]
    fn files_that_are_not_policies_are_refused_with_the_reason() {
        for (text, part) in [
            ("{", "not a policy"),
            (
                r#"{"id":"x","title":"t","source":"s","allow":["AES-256"]}"#,
                r#"expected an object such as {"algorithm": "aes", "minBits": 256}"#,
            ),
            (
                r#"{"id": "x", "title": "t"}"#,
                "needs an \"allow\" list or a \"deny\" list",
            ),
            (
                r#"{"id": "Bad Id", "title": "t", "deny": [{"algorithm": "rsa"}]}"#,
                "lower-case",
            ),
            (
                r#"{"id": "x", "title": "t", "deny": [{"algorithm": "rot13"}]}"#,
                "not an algorithm family",
            ),
            (
                r#"{"id": "x", "title": "t", "severity": "loud", "deny": [{"algorithm": "rsa"}]}"#,
                "severity",
            ),
            (
                r#"{"id": "x", "title": "t", "deny": [{"algorithm": "rsa", "minBitz": 1}]}"#,
                "not a policy",
            ),
            (
                r#"{"id": "x", "title": "t", "deny": [{"algorithm": "rsa"}], "constructions": ["nope"]}"#,
                "constructions",
            ),
            // Names that this tool spells otherwise would match nothing.
            (
                r#"{"id": "x", "title": "t", "deny": [{"algorithm": "ecdh", "curves": ["P-256", "P384"]}]}"#,
                "\"P384\" in \"curves\" is not a name this tool knows (known: P-192, ",
            ),
            (
                r#"{"id": "x", "title": "t", "deny": [{"algorithm": "*", "digests": ["SHA1"]}]}"#,
                "\"SHA1\" in \"digests\" is not a name",
            ),
            (
                r#"{"id": "x", "title": "t", "allow": [{"algorithm": "aes", "modes": ["zork"]}]}"#,
                "\"zork\" in \"modes\" is not a name",
            ),
            (
                r#"{"id": "x", "title": "t", "deny": [{"algorithm": "ec", "curves": []}]}"#,
                "\"curves\" is an empty list",
            ),
            (
                r#"{"id": "x", "title": "t", "deny": [{"algorithm": "rsa", "minBits": 4096, "maxBits": 1024}]}"#,
                "\"minBits\" 4096 is above \"maxBits\" 1024",
            ),
        ] {
            let error = Policy::parse(text, "p.json").unwrap_err().to_string();
            assert!(error.contains(part), "{text}: {error}");
        }
        // Capital letters make no other name.
        let small = r#"{"id": "x", "title": "t", "deny": [
            {"algorithm": "ecdh", "curves": ["p-256"], "digests": ["sha-1"], "modes": ["ecb"]}]}"#;
        assert!(Policy::parse(small, "p.json").is_ok());
    }

    #[test]
    fn policies_are_loaded_by_name_or_from_a_file_and_not_twice() {
        let read = |name: &str| -> Result<String> {
            if name == "own.json" {
                Ok(r#"{"id": "own", "title": "Own", "deny": [{"algorithm": "des"}]}"#.to_string())
            } else {
                Err(Error::invalid(name, "no such file"))
            }
        };
        let loaded = load(&["cnsa-2.0".to_string(), "own.json".to_string()], read).unwrap();
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[1].id, "own");
        assert!(load(&["cnsa-2.0".to_string(), "cnsa-2.0".to_string()], read).is_err());
        assert!(load(&["missing.json".to_string()], read).is_err());
    }

    #[test]
    fn under_a_policy_a_suite_that_is_read_is_judged_by_its_parts_wherever_it_stands() {
        use serde_json::json;
        // Each name as an algorithm entry (`a<i>`) and as the one suite of a
        // protocol entry (`p<i>`) of a document of another tool.
        let names = [
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            "TLS_AES_256_GCM_SHA384",
            "TLS_SHA384_SHA384",
            "PSK-AES256-CBC-SHA384",
            "TLS_RSA_WITH_NULL_MD5",
            "TLS_NULL_WITH_NULL_NULL",
            "TLS_RSA_WITH_RC4_128_MD5",
            // Not read: it keeps the line it has today.
            "TLS_AEGIS_256_SHA512",
            // Hostile: white space and other letters.
            " tls_aes_256_gcm_sha384 ",
        ];
        let mut components = Vec::new();
        for (i, name) in names.iter().enumerate() {
            components.push(
                json!({ "type": "cryptographic-asset", "bom-ref": format!("a{i}"),
                "name": name, "cryptoProperties": { "assetType": "algorithm" } }),
            );
            components.push(json!({ "type": "cryptographic-asset", "bom-ref": format!("p{i}"),
                "name": format!("suite {i}"), "cryptoProperties": { "assetType": "protocol",
                    "protocolProperties": { "type": "tls", "cipherSuites": [{ "name": name }] } } }));
        }
        let document = json!({ "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "components": components });
        // A policy of one's own that only denies, and the built-in list.
        let house = Policy::parse(
            r#"{ "id": "house-rules", "title": "House rules", "severity": "medium",
                 "deny": [ {"algorithm": "rc4", "note": "RC4 is not used"} ] }"#,
            "house.json",
        )
        .unwrap();
        for policy in [cnsa(), house] {
            let mut read =
                crate::ingest::read(document.clone(), "theirs.cdx.json", 1_800_000_000, 100)
                    .unwrap();
            crate::assess::assess(&mut read.inventory);
            apply(&mut read.inventory, std::slice::from_ref(&policy));
            let of = |asset: &str| -> Vec<(Severity, String)> {
                read.inventory
                    .findings
                    .iter()
                    .filter(|f| f.asset == asset && f.category == Category::Policy)
                    .map(|f| (f.severity, f.message.clone()))
                    .collect()
            };
            for (i, name) in names.iter().enumerate() {
                let (a, p) = (of(&format!("a{i}")), of(&format!("p{i}")));
                if policy.id == "cnsa-2.0" && i == 2 {
                    // RFC 9150: integrity alone, and nothing is encrypted.
                    let none = "without encryption, no cipher suite is shown to be on the list \
                                of allowed algorithms (TLS_SHA384_SHA384)";
                    for told in [&a, &p] {
                        assert!(told.len() == 1 && told[0].1.contains(none), "{told:?}");
                    }
                    assert!(p[0].1.contains("its key exchange was not read"), "{p:?}");
                    continue;
                }
                if policy.id == "cnsa-2.0" && matches!(i, 1 | 8) {
                    // The parts are on the list, but settings with a suite
                    // of TLS 1.3 alone say nothing of the key exchange.
                    let open = "Not allowed by the policy CNSA 2.0: its key exchange was not \
                                read, so it is not shown to be on the list of allowed algorithms.";
                    assert_eq!(p, [(Severity::High, open.to_string())], "{name}");
                    assert!(a.is_empty(), "{name}: {a:?}");
                    continue;
                }
                assert_eq!(a, p, "{} {name}", policy.id);
            }
            if policy.id == "house-rules" {
                // The deny list judges the parts: RC4 is named, as in the
                // protocol entry.
                assert!(
                    of("a6").iter().any(|(_, m)| m.contains("RC4 is not used")),
                    "{:?}",
                    of("a6")
                );
                assert!(of("a0").is_empty());
                continue;
            }
            // Every part on the list: no finding.
            for at in ["a1", "a8"] {
                assert!(of(at).is_empty(), "{at}: {:?}", of(at));
            }
            // The keys of this suite come from a pre-shared key alone.
            assert_eq!(of("a3").len(), 1, "{:?}", of("a3"));
            // The same parts named in both places.
            let named = |at: &str, part: &str| of(at).iter().any(|(_, m)| m.contains(part));
            assert!(
                named("a0", "ECDHE") && named("a0", "RSA-PKCS1-1.5"),
                "{:?}",
                of("a0")
            );
            assert!(named("a4", "HMAC-MD5"), "{:?}", of("a4"));
            assert!(!named("a0", "it was not identified"), "{:?}", of("a0"));
            // A suite with no algorithm, as in the protocol entry.
            assert!(named("a5", "no algorithm was identified"), "{:?}", of("a5"));
            // A suite that is not read keeps the line it has today.
            assert!(named("a7", "it was not identified"), "{:?}", of("a7"));
        }
    }
}
