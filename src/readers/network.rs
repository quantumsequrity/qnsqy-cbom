//! Common output and test helpers for network configuration readers.
use super::{keys, Ctx};
use crate::error::Result;
use crate::fsio::FileView;
use crate::knowledge::tls_names::{self, SuiteParts};
use crate::model::{
    AlgorithmSpec, Asset, AssetKind, Basis, CipherSuite, Class, Family, Found, HashAlg, Mode,
    Occurrence, ProtocolAsset, ProtocolType, Related,
};
use std::collections::BTreeMap;

pub(super) const DEFAULT: &str = "left to the default";
/// How `passwordHash.scheme` begins for a setting that keeps passwords in
/// clear.
pub(crate) const KEPT_AS_THEY_ARE: &str = "none: passwords are kept as they are";
const MAX_ENTRIES: usize = 2_000;
const MAX_ALGORITHMS: usize = 512;

/// Whether a text holds one of these words, in any case of the letters. The
/// words are written in lower case.
pub(super) fn mentions(text: &str, words: &[&str]) -> bool {
    words
        .iter()
        .any(|w| crate::parse::pem::find_ignoring_case(text.as_bytes(), w.as_bytes()).is_some())
}

/// Borrow the bounded file buffer. In particular do not copy credential fields
/// into the model, diagnostics or identifiers.
///
/// A file with more or longer lines than the limits allow is not read here. It
/// is reported as read in part only where it holds one of `words`: without one
/// of them it has nothing that the reader would take. An empty list is for a
/// file whose name alone says what it is.
pub(super) fn text<'a>(
    view: &'a mut FileView,
    cx: &Ctx<'_>,
    words: &[&str],
    out: &mut Found,
) -> Result<Option<&'a str>> {
    // `read_file` has made every text one in UTF-8, and says of a text above
    // the size limit that it was read in part.
    let Some(Ok(text)) = view
        .full(cx.limits.max_file_bytes)?
        .map(std::str::from_utf8)
    else {
        return Ok(None);
    };
    let too_long = text.split_inclusive('\n').enumerate().any(|(i, line)| {
        i >= cx.limits.text_max_lines
            || line.trim_end_matches('\n').len() > cx.limits.text_max_line_bytes
    });
    if too_long {
        // A later disable or deletion can invalidate any earlier setting.
        out.partly_read |= words.is_empty() || mentions(text, words);
        return Ok(None);
    }
    Ok(Some(text))
}

/// One configured policy or directive. Labels, roles and property names are
/// constants. Values must come from recognized vocabulary or parsed numbers.
pub(super) struct Setting {
    label: &'static str,
    line: u32,
    /// The numbers are places in a binary file, and no lines
    offsets: bool,
    protocol: ProtocolAsset,
    notes: BTreeMap<&'static str, String>,
    algorithms: Vec<(u32, &'static str, AlgorithmSpec)>,
    cut: bool,
    /// The server that another tool looked at, and the name of that tool
    seen: Option<(String, &'static str)>,
}

/// The value of the property `found.by` of what another tool saw.
pub(crate) const NETWORK_SCAN: &str = "network scan";

/// The property that says why what is sent is not encrypted.
const NO_ENCRYPTION: &str = "protocol.noEncryption";
/// The property with the standard that defines a setting without encryption as
/// one for integrity alone.
pub(crate) const INTEGRITY_ONLY: &str = "protocol.integrityOnly";
/// The suites of TLS 1.3 for integrity alone.
pub(crate) const SUITES_OF_RFC_9150: &str = "RFC 9150, section 1";
/// ESP with ENCR_NULL and an algorithm for integrity.
pub(super) const ESP_WITH_NULL: &str = "RFC 2410; RFC 8221, section 5";
/// ESP with ENCR_NULL_AUTH_AES_GMAC.
pub(super) const ESP_WITH_GMAC: &str = "RFC 4543, section 3";
/// AH without ESP.
pub(super) const AH_ALONE: &str = "RFC 4302, section 1";
/// The property for data that nothing protects against changes.
pub(super) const NO_INTEGRITY: &str = "protocol.noIntegrity";

/// Whether a cipher leaves the protection against changes to an algorithm
/// beside it.
pub(super) fn needs_a_mac(spec: &AlgorithmSpec) -> bool {
    spec.class() == Class::Symmetric
        && spec.family != Family::ChaCha20
        && !spec.mode.is_some_and(Mode::is_authenticated)
}

impl Setting {
    pub(super) fn new(label: &'static str, kind: ProtocolType, line: u32) -> Self {
        Self {
            label,
            line,
            offsets: false,
            protocol: ProtocolAsset::new(kind, None),
            notes: BTreeMap::new(),
            algorithms: Vec::new(),
            cut: false,
            seen: None,
        }
    }

    /// The numbers of the lines are offsets of bytes.
    pub(super) fn at_offsets(&mut self) {
        self.offsets = true;
    }

    /// Not a setting, but what a scanner says about a server.
    pub(super) fn seen(&mut self, server: String, tool: &'static str) {
        self.seen = Some((server, tool));
    }

    pub(super) fn version(&mut self, version: &str) {
        self.protocol.version = Some(version.into());
    }

    pub(super) fn note(&mut self, name: &'static str, value: impl Into<String>) {
        if name == NO_ENCRYPTION {
            self.notes.remove(INTEGRITY_ONLY);
        }
        self.notes.insert(name, value.into());
    }

    /// What is sent is not encrypted, by a setting that a standard defines for
    /// integrity alone. Another setting without encryption, which was made to
    /// encrypt, says more.
    pub(super) fn integrity_only(&mut self, why: &'static str, standard: &'static str) {
        if self.notes.contains_key(NO_ENCRYPTION) && !self.notes.contains_key(INTEGRITY_ONLY) {
            return;
        }
        self.note(NO_ENCRYPTION, why);
        self.note(INTEGRITY_ONLY, standard);
    }

    /// The data has no algorithm against changes, for the reason that `why`
    /// gives. It is said where a cipher does not protect the data itself.
    pub(super) fn without_integrity(&mut self, why: &str) {
        let mut ciphers = self
            .algorithms
            .iter()
            .filter(|(_, role, _)| *role == "encryption");
        if let Some((_, _, cipher)) = ciphers.find(|(_, _, spec)| needs_a_mac(spec)) {
            let cipher = cipher.name();
            self.note(
                NO_INTEGRITY,
                format!("{why}, and {cipher} does not protect the data itself"),
            );
        }
    }

    /// Whether a word of the setting was not recognised.
    pub(super) fn has_unknown(&self, name: &str) -> bool {
        self.notes.contains_key(name)
    }

    pub(super) fn is_ipsec(&self) -> bool {
        self.protocol.kind == ProtocolType::Ipsec
    }

    /// Whether a note has this value.
    pub(super) fn says(&self, name: &str, value: &str) -> bool {
        self.notes.get(name).is_some_and(|said| said == value)
    }

    /// Takes a note back that does not hold for this entry.
    pub(super) fn leave_out(&mut self, name: &str) {
        self.notes.remove(name);
    }

    pub(super) fn unknown(&mut self, name: &'static str) {
        self.note(name, "unrecognised or incomplete setting");
    }

    /// Each once for a line: the suites of a list share most of theirs.
    pub(super) fn algorithm(&mut self, line: u32, role: &'static str, spec: AlgorithmSpec) {
        let algorithm = (line, role, spec);
        if self.algorithms.contains(&algorithm) {
            return;
        }
        if self.algorithms.len() >= MAX_ALGORITHMS {
            self.cut = true;
            return;
        }
        self.algorithms.push(algorithm);
    }

    /// Keep suite preference order, and only write known suite names.
    pub(super) fn suite(&mut self, line: u32, word: &str) {
        if self.protocol.cipher_suites.len() >= MAX_ALGORITHMS {
            self.cut = true;
            return;
        }
        let Some((standard, parts)) = tls_names::suite(word) else {
            self.unknown("tls.cipherSuites.notRecognised");
            return;
        };
        self.suite_of(line, standard.unwrap_or(word), &parts);
    }

    /// A suite by its parts, for a name that the tables of TLS do not hold.
    pub(super) fn suite_of(&mut self, line: u32, name: &str, parts: &SuiteParts) {
        if self.protocol.cipher_suites.len() >= MAX_ALGORITHMS {
            self.cut = true;
            return;
        }
        let mut suite = CipherSuite {
            name: Some(name.into()),
            ..CipherSuite::default()
        };
        for spec in parts.algorithms() {
            suite.algorithms.push(Asset::algorithm_ref(spec));
            self.algorithm(line, "algorithm", spec.clone());
        }
        // What a server takes is not said of a setting, and the other way
        // round.
        let seen = self.seen.is_some();
        let words = |setting, server| if seen { server } else { setting };
        if parts.null_cipher {
            let why = words(
                "the cipher suite disables encryption",
                "the server takes a cipher suite that does not encrypt",
            );
            if parts.tls13 {
                self.integrity_only(why, SUITES_OF_RFC_9150);
            } else {
                self.note(NO_ENCRYPTION, why);
            }
        }
        if parts.anonymous {
            self.note(
                "tls.permits.anonymous",
                words(
                    "an anonymous cipher suite is configured",
                    "the server takes an anonymous cipher suite",
                ),
            );
        }
        if parts.export {
            self.note(
                "tls.permits.export",
                words(
                    "an export cipher suite is configured",
                    "the server takes an export cipher suite",
                ),
            );
        }
        self.protocol.cipher_suites.push(suite);
    }

    pub(super) fn emit(mut self, rel: &str, out: &mut Found) {
        if out.assets.len() >= MAX_ENTRIES {
            out.partly_read = true;
            return;
        }
        out.partly_read |= self.cut;
        let at = |line| {
            let place = Occurrence::at(rel);
            let place = if self.offsets {
                place.offset(u64::from(line))
            } else {
                place.line(line)
            };
            match &self.seen {
                Some((server, _)) => place.context(format!("server {server}")),
                None => place.symbol(self.label.to_string()),
            }
        };
        let mut key = format!("{}\0{rel}\0{}", self.label, self.line);
        if let Some((server, tool)) = &self.seen {
            key.push_str(&format!("\0{server}\0{tool}"));
        }
        // One line can hold several settings of a product. Under one identifier
        // they would be one entry, and what the second one says would be lost.
        let own = at(self.line);
        let earlier = out
            .assets
            .iter()
            .filter(|asset| asset.name == self.label && asset.occurrences.first() == Some(&own))
            .count();
        if earlier > 0 {
            key.push_str(&format!("\0{earlier}"));
        }
        let id = keys::public_id(key.as_bytes());
        let reference = format!("crypto/protocol/settings/{id}");
        // ESP without a cipher, beside an algorithm for integrity.
        if self.protocol.kind == ProtocolType::Ipsec
            && self.notes.contains_key(NO_ENCRYPTION)
            && !self.notes.contains_key(INTEGRITY_ONLY)
        {
            let macs = || {
                let specs = self.algorithms.iter().map(|(_, _, spec)| spec);
                specs.filter(|spec| spec.class() == Class::Mac)
            };
            if macs().any(|spec| spec.family == Family::Gmac) {
                self.notes.insert(INTEGRITY_ONLY, ESP_WITH_GMAC.to_string());
            } else if macs().next().is_some() {
                self.notes.insert(INTEGRITY_ONLY, ESP_WITH_NULL.to_string());
            }
        }
        for (line, role, spec) in self.algorithms {
            let basis = match spec.family {
                _ if self.seen.is_some() => Basis::Reported,
                Family::Rsa | Family::Dh | Family::Aes if spec.key_bits.is_none() => {
                    Basis::FamilyOnly
                }
                _ => Basis::Read,
            };
            let target = keys::emit_algorithm(out, &spec, basis, &at(line), &[], None);
            let link = Related::new(role, &target);
            if !self.protocol.related.contains(&link) {
                out.uses(&reference, &target);
                self.protocol.related.push(link);
            }
        }
        let kind = AssetKind::Protocol(Box::new(self.protocol));
        let mut asset = match &self.seen {
            Some((server, tool)) => Asset::new(
                reference,
                format!("{} at {server}, as {tool} saw it", self.label),
                kind,
                Basis::Reported,
                own,
            )
            .with("kind", "observed-server")
            .with("found.by", NETWORK_SCAN)
            .with("scan.tool", *tool),
            None => Asset::new(reference, self.label.to_string(), kind, Basis::Read, own)
                .with("kind", "protocol-settings"),
        };
        for (name, value) in self.notes {
            asset = asset.with(name, value);
        }
        out.add(asset);
    }
}

/// Only full tokens are recognized. Suffixes can be arbitrary data.
pub(super) fn digest(name: &str) -> Option<HashAlg> {
    Some(match name {
        "md5" => HashAlg::Md5,
        "sha" | "sha1" | "sha-1" => HashAlg::Sha1,
        "sha224" | "sha-224" => HashAlg::Sha224,
        "sha256" | "sha-256" | "sha2-256" => HashAlg::Sha256,
        "sha384" | "sha-384" | "sha2-384" => HashAlg::Sha384,
        "sha512" | "sha-512" | "sha2-512" => HashAlg::Sha512,
        _ => return None,
    })
}

pub(super) fn privacy(name: &str) -> Option<AlgorithmSpec> {
    Some(match name {
        "aes" => AlgorithmSpec::new(Family::Aes),
        "aes128" | "aes-128" => AlgorithmSpec::new(Family::Aes).bits(128),
        "aes192" | "aes-192" => AlgorithmSpec::new(Family::Aes).bits(192),
        "aes256" | "aes-256" => AlgorithmSpec::new(Family::Aes).bits(256),
        "des" => AlgorithmSpec::new(Family::Des),
        "3des" | "des3" => AlgorithmSpec::new(Family::TripleDes),
        _ => return None,
    })
}

/// A cipher of SNMP in the mode that the protocol fixes, where its name has
/// none: AES in CFB mode (RFC 3826, and the draft with the two longer keys),
/// DES in CBC mode (RFC 3414, section 8) and Triple DES in the same mode.
pub(super) fn in_snmp(spec: AlgorithmSpec) -> AlgorithmSpec {
    if spec.family == Family::Aes && spec.mode.is_none() {
        return spec.mode(Mode::Cfb);
    }
    in_cbc(spec)
}

/// A block cipher in CBC mode, where its name has no mode. In IKE, in ESP and
/// in the older cipher suites of TLS a name without one stands for CBC (RFC
/// 3602 for AES); GCM and the other modes have names of their own there.
pub(super) fn in_cbc(spec: AlgorithmSpec) -> AlgorithmSpec {
    let is_a_block_cipher = matches!(spec.family, Family::Aes | Family::Des | Family::TripleDes);
    if is_a_block_cipher && spec.mode.is_none() {
        return spec.mode(Mode::Cbc);
    }
    spec
}

#[cfg(test)]
pub(super) fn scan(name: &str, text: &str) -> crate::model::Found {
    let limits = crate::limits::Limits::default();
    let mut view = crate::fsio::FileView::from_bytes(name, text.as_bytes().to_vec(), &limits);
    let cx = super::Ctx {
        limits: &limits,
        now_unix: 1_800_000_000,
    };
    let (out, error) = super::read_file(&mut view, &cx);
    assert!(error.is_none());
    for a in &out.assets {
        assert!(a
            .occurrences
            .iter()
            .all(|o| o.location == name && o.line.is_some()));
    }
    assert!(!format!("{:?}", out.assets)
        .to_ascii_lowercase()
        .contains("filler"));
    out
}

#[cfg(test)]
pub(super) fn at(found: &crate::model::Found, line: u32, family: crate::model::Family) -> bool {
    found.assets.iter().any(|a| {
        a.spec().is_some_and(|s| s.family == family)
            && a.occurrences.iter().any(|o| o.line == Some(line))
    })
}
