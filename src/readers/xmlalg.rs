//! Algorithms that a settings file names by their address: XML signatures and
//! XML encryption (SAML metadata, the settings of an identity provider, signed
//! documents), the suites of WS-SecurityPolicy, and the security policies of
//! OPC UA.
//!
//! - The addresses: RFC 9231, "Additional XML Security Uniform Resource
//!   Identifiers"; W3C, "XML Signature Syntax and Processing" and "XML
//!   Encryption Syntax and Processing".
//! - The suites: OASIS, "WS-SecurityPolicy 1.2", section 6.1; for the same
//!   names in a configuration of .NET, `SecurityAlgorithmSuite` of WCF.
//! - What stands around a suite: "Extensible Markup Language (XML) 1.0",
//!   sections 2.5 to 2.7 (comments, processing instructions, CDATA) and 3.1
//!   (tags).
//! - OPC UA: OPC 10000-7, the profiles of the security policies.
//!
//! An address counts as a whole only, and not in a comment, in a document or
//! in program code. A name space (`xmldsig#`) names no algorithm.
use super::network::{self, Setting};
use super::Ctx;
use crate::error::Result;
use crate::fsio::FileView;
use crate::knowledge::names;
use crate::model::{
    AlgorithmSpec, Class, Family, Found, HashAlg, Mode, Primitive, ProtocolType, RsaScheme,
};
use crate::parse::pem::find;
use std::collections::BTreeMap;

/// What this reader looks for.
pub const ABOUT: &str =
    "Algorithms named by their address in settings and metadata: XML signatures and XML \
     encryption (SAML), the suites of WS-SecurityPolicy, the security policies of OPC UA";

const W3C: &str = "http://www.w3.org/";
const OPC_UA: &str = "http://opcfoundation.org/UA/SecurityPolicy#";

/// A text without one of these holds nothing for this reader.
const WORDS: [&str; 4] = [
    "/xmldsig",
    "/xmlenc",
    "/ua/securitypolicy#",
    "algorithmsuite",
];

/// The most lines that are given for one algorithm. A list of thousands of
/// partners says the same of each of them.
const MAX_LINES: usize = 16;

/// The longest address.
const MAX_ADDRESS: usize = 160;

/// What an algorithm does, as the entry says it.
fn role(spec: &AlgorithmSpec) -> &'static str {
    match spec.primitive() {
        Primitive::Hash | Primitive::Xof => "digest",
        Primitive::Signature => "signature",
        Primitive::Mac => "mac",
        // RSA encrypts the key of the data here, and exchanges no key as in
        // TLS: its padding is judged.
        Primitive::Pke => "keyEncryptionAlgorithm",
        Primitive::KeyAgree | Primitive::Kem => "keyExchange",
        _ if spec.class() == Class::ClassicalPublicKey => "keyExchange",
        _ => "encryption",
    }
}

/// What an address stands for.
enum Named {
    Algorithm(AlgorithmSpec),
    /// A transform, a type of key, the mask of a padding: no algorithm of its
    /// own
    Other,
    /// An address of these lists that this tool does not know
    Unknown,
}

/// The hash in front of `-rsa-MGF1` (RFC 9231, section 2.3.10). More than the
/// settings of a network device take, and the whole word only.
fn pss_digest(lower: &str) -> Option<HashAlg> {
    Some(match lower {
        "md2" => HashAlg::Md2,
        "sha3-224" => HashAlg::Sha3_224,
        "sha3-256" => HashAlg::Sha3_256,
        "sha3-384" => HashAlg::Sha3_384,
        "sha3-512" => HashAlg::Sha3_512,
        "ripemd128" => HashAlg::Ripemd128,
        "ripemd160" => HashAlg::Ripemd160,
        "whirlpool" => HashAlg::Whirlpool,
        _ => return network::digest(lower),
    })
}

/// The algorithm of an address of the W3C lists.
fn algorithm(address: &str) -> Option<Named> {
    let (list, name) = address.strip_prefix(W3C)?.split_once('#')?;
    let known = ["/xmldsig", "/xmlenc", "/xmlsec-ghc"];
    // The lists begin with the year of their name space. `TR/xmldsig-core/#sec-X`
    // is a chapter of the standard.
    let dated = list.starts_with(|c: char| c.is_ascii_digit());
    if !dated || !known.iter().any(|part| list.contains(part)) || name.is_empty() {
        return None;
    }
    let lower = name.to_ascii_lowercase();
    // The keys, transforms and types of both standards.
    let other = lower.starts_with("mgf1")
        || lower.starts_with("raw")
        || matches!(
            lower.as_str(),
            "enveloped-signature"
                | "base64"
                | "minimal"
                | "keyname"
                | "keyvalue"
                | "retrievalmethod"
                | "pkcs7signeddata"
                | "xptr"
                | "object"
                | "manifest"
                | "signatureproperties"
                | "dsakeyvalue"
                | "rsakeyvalue"
                | "dhkeyvalue"
                | "eckeyvalue"
                | "derkeyvalue"
                | "deringed-key-value"
                | "x509data"
                | "pgpdata"
                | "spkidata"
                | "mgmtdata"
                | "encryptedkey"
                | "derivedkey"
                | "element"
                | "content"
                | "encryptedkeytype"
                // Elements of the schemas, which a text can name by address.
                | "signature"
                | "signaturevalue"
                | "signedinfo"
                | "canonicalizationmethod"
                | "signaturemethod"
                | "reference"
                | "transforms"
                | "transform"
                | "digestmethod"
                | "digestvalue"
                | "keyinfo"
                | "keyinforeference"
                | "derencodedkeyvalue"
                | "x509digest"
                | "encrypteddata"
                | "encryptionmethod"
                | "encryptionproperties"
                | "cipherdata"
                | "ciphervalue"
                | "cipherreference"
                | "referencelist"
                | "agreementmethod"
        );
    if other {
        return Some(Named::Other);
    }
    let spec = match lower.as_str() {
        // The two paddings of the old key transport: the first with nothing
        // said of its use would be a signature as well.
        "rsa-1_5" => Some(AlgorithmSpec::new(Family::Rsa).scheme(RsaScheme::Pkcs1v15Encryption)),
        "rsa-oaep" | "rsa-oaep-mgf1p" => {
            Some(AlgorithmSpec::new(Family::Rsa).scheme(RsaScheme::Oaep))
        }
        "rsa-pss" => Some(AlgorithmSpec::new(Family::Rsa).scheme(RsaScheme::Pss)),
        _ => match lower.split_once("-rsa-mgf1") {
            Some((hash, "")) => pss_digest(hash).map(|hash| {
                AlgorithmSpec::new(Family::Rsa)
                    .scheme(RsaScheme::Pss)
                    .with_digest(hash)
            }),
            _ => names::parse(name),
        },
    };
    Some(spec.map_or(Named::Unknown, Named::Algorithm))
}

/// The algorithms of a security policy of OPC UA, each with what it does.
fn opc_ua(name: &str) -> Option<Vec<(&'static str, AlgorithmSpec)>> {
    let (hash, bits, signature, wrap) = match name {
        "None" => return Some(Vec::new()),
        "Basic128Rsa15" => (HashAlg::Sha1, 128, RsaScheme::Pkcs1v15Signature, "1.5"),
        "Basic256" => (HashAlg::Sha1, 256, RsaScheme::Pkcs1v15Signature, "oaep"),
        "Basic256Sha256" => (HashAlg::Sha256, 256, RsaScheme::Pkcs1v15Signature, "oaep"),
        "Aes128_Sha256_RsaOaep" => (HashAlg::Sha256, 128, RsaScheme::Pkcs1v15Signature, "oaep"),
        "Aes256_Sha256_RsaPss" => (HashAlg::Sha256, 256, RsaScheme::Pss, "oaep2"),
        _ => return None,
    };
    let rsa = AlgorithmSpec::new(Family::Rsa);
    let wrap = match wrap {
        "1.5" => rsa.clone().scheme(RsaScheme::Pkcs1v15Encryption),
        "oaep" => rsa
            .clone()
            .scheme(RsaScheme::Oaep)
            .with_digest(HashAlg::Sha1),
        _ => rsa
            .clone()
            .scheme(RsaScheme::Oaep)
            .with_digest(HashAlg::Sha256),
    };
    Some(vec![
        ("mac", AlgorithmSpec::new(Family::Hmac).with_digest(hash)),
        (
            "encryption",
            AlgorithmSpec::new(Family::Aes).bits(bits).mode(Mode::Cbc),
        ),
        ("signature", rsa.scheme(signature).with_digest(hash)),
        ("keyEncryptionAlgorithm", wrap),
    ])
}

/// The algorithms of a suite of WS-SecurityPolicy. All of them sign with
/// SHA-1, whatever the digest is; .NET signs with SHA-256 in those that end
/// so.
fn suite(name: &str, dot_net: bool) -> Option<Vec<(&'static str, AlgorithmSpec)>> {
    let (cipher, rest) = [
        ("Basic256", Some(256)),
        ("Basic192", Some(192)),
        ("Basic128", Some(128)),
        ("TripleDes", None),
    ]
    .into_iter()
    .find_map(|(start, bits)| Some((bits, name.strip_prefix(start)?)))?;
    let (digest, rest) = match rest.strip_prefix("Sha256") {
        Some(rest) => (HashAlg::Sha256, rest),
        None => (HashAlg::Sha1, rest),
    };
    let wrap = match rest {
        "" => RsaScheme::Oaep,
        "Rsa15" => RsaScheme::Pkcs1v15Encryption,
        _ => return None,
    };
    let signs = if dot_net { digest } else { HashAlg::Sha1 };
    let cipher = match cipher {
        Some(bits) => AlgorithmSpec::new(Family::Aes).bits(bits),
        None => AlgorithmSpec::new(Family::TripleDes),
    };
    let rsa = AlgorithmSpec::new(Family::Rsa);
    Some(vec![
        ("digest", digest.spec()),
        ("mac", AlgorithmSpec::new(Family::Hmac).with_digest(signs)),
        (
            "signature",
            rsa.clone()
                .scheme(RsaScheme::Pkcs1v15Signature)
                .with_digest(signs),
        ),
        ("encryption", cipher.mode(Mode::Cbc)),
        ("keyEncryptionAlgorithm", rsa.scheme(wrap)),
    ])
}

/// The places of a text that a comment of XML takes, and with `instructions`
/// those of a processing instruction. A comment without an end goes to the end
/// of the text. A sign in a section of CDATA begins a comment only when the
/// comment ends there too, and the same holds for an instruction.
fn hidden(data: &str, instructions: bool) -> Vec<(usize, usize)> {
    let mut places = Vec::new();
    let (mut from, mut section) = (0, 0);
    let (mut more_sections, mut more_instructions) = (true, instructions);
    // Up to this place `<?` is text.
    let mut only_text = 0;
    let end_of = |from: usize, sign: &str| {
        let rest = data.get(from..)?;
        rest.find(sign).map(|end| from + end + sign.len())
    };
    while let Some(next) = data.get(from..).and_then(|rest| rest.find('<')) {
        let start = from + next;
        let rest = data.get(start..).unwrap_or("");
        from = start + 1;
        if rest.starts_with("<!--") {
            let end = end_of(start + 4, "-->").unwrap_or(data.len());
            if start < section && end > section {
                from = section;
            } else {
                places.push((start, end));
                from = end;
            }
        } else if more_sections && start >= section && rest.starts_with("<![CDATA[") {
            match end_of(start, "]]>") {
                Some(end) => section = end,
                None => more_sections = false,
            }
        } else if more_instructions && start >= only_text && rest.starts_with("<?") {
            match end_of(start, "?>") {
                Some(end) if start < section && end > section => only_text = section,
                Some(end) => {
                    places.push((start, end));
                    from = end;
                }
                None => more_instructions = false,
            }
        }
    }
    places
}

/// A text, with the number of the line at places that go up, and the places
/// that a comment takes.
struct Text<'a> {
    data: &'a str,
    at: usize,
    line: u32,
    hidden: Vec<(usize, usize)>,
}

impl<'a> Text<'a> {
    fn new(data: &'a str) -> Self {
        Self::with(data, hidden(data, false))
    }

    fn with(data: &'a str, hidden: Vec<(usize, usize)>) -> Self {
        Self {
            data,
            at: 0,
            line: 1,
            hidden,
        }
    }

    fn line(&mut self, at: usize) -> u32 {
        let between = self.data.get(self.at..at).unwrap_or("");
        let more = between.bytes().filter(|b| *b == b'\n').count();
        self.line = self
            .line
            .saturating_add(u32::try_from(more).unwrap_or(u32::MAX));
        self.at = self.at.max(at);
        self.line
    }

    /// Whether a place is in a comment: one of XML, or a line that starts with
    /// the sign for one.
    fn in_a_comment(&self, at: usize) -> bool {
        let before = self.hidden.partition_point(|(start, _)| *start <= at);
        let last = before.checked_sub(1).and_then(|i| self.hidden.get(i));
        if last.is_some_and(|(_, end)| at < *end) {
            return true;
        }
        let start = self
            .data
            .get(..at)
            .and_then(|before| before.rfind('\n'))
            .map_or(0, |i| i + 1);
        let line = self.data.get(start..at).unwrap_or("").trim_start();
        ["#", "//", ";", "!"]
            .iter()
            .any(|sign| line.starts_with(sign))
    }
}

/// Whether the address at a place is one that Java refuses: the word
/// `disallowAlg` stands in front of it in the property
/// `jdk.xml.dsig.secureValidationPolicy` of `java.security`, which says what
/// that word means: "Uri is the algorithm URI String that is not allowed". A
/// backslash at the end of a line goes on in the next one.
fn is_refused(data: &str, at: usize) -> bool {
    let between = |c: char| c.is_whitespace() || c == '\\';
    let mut words = data
        .get(..at)
        .unwrap_or("")
        .rsplit(between)
        .filter(|word| !word.is_empty());
    // The first one is the address itself.
    words
        .nth(1)
        .is_some_and(|word| word.rsplit([',', '=', ':']).next() == Some("disallowAlg"))
}

/// The word around a place: up to a blank, a quote, a bracket or the sign
/// between a name and its value. A backslash in front of a sign, as files of
/// Java and JSON write it, is left out.
fn word(data: &str, at: usize) -> String {
    let ends = |c: char| c.is_whitespace() || "\"'<>,()[]{}=;|`".contains(c);
    let before = data.get(..at).unwrap_or("");
    let start = before
        .char_indices()
        .rev()
        .take(MAX_ADDRESS)
        .find(|(_, c)| ends(*c))
        .map_or_else(
            || at.saturating_sub(MAX_ADDRESS.min(at)),
            |(i, c)| i + c.len_utf8(),
        );
    let rest = data.get(start..).unwrap_or("");
    let end = rest
        .char_indices()
        .take(2 * MAX_ADDRESS)
        .find(|(_, c)| ends(*c))
        .map_or(rest.len().min(2 * MAX_ADDRESS), |(i, _)| i);
    rest.get(..end).unwrap_or("").replace('\\', "")
}

/// The lines of each algorithm of a file, by what it does.
#[derive(Default)]
struct Seen {
    lines: BTreeMap<(&'static str, String), (AlgorithmSpec, Vec<u32>)>,
    /// The line of the first address that is not known
    unknown: Option<u32>,
}

impl Seen {
    fn add(&mut self, line: u32, role: &'static str, spec: AlgorithmSpec) {
        let (_, lines) = self
            .lines
            .entry((role, spec.name()))
            .or_insert_with(|| (spec, Vec::new()));
        if lines.len() < MAX_LINES && lines.last() != Some(&line) {
            lines.push(line);
        }
    }

    fn emit(self, label: &'static str, rel: &str, out: &mut Found) {
        let first = self
            .lines
            .values()
            .filter_map(|(_, lines)| lines.first())
            .min()
            .or(self.unknown.as_ref());
        let Some(first) = first else {
            return;
        };
        let mut s = Setting::new(label, ProtocolType::Other, *first);
        for ((role, _), (spec, lines)) in self.lines {
            for line in lines {
                s.algorithm(line, role, spec.clone());
            }
        }
        if self.unknown.is_some() {
            s.unknown("xml.algorithm.notRecognised");
        }
        s.emit(rel, out);
    }
}

/// The addresses of XML signatures and XML encryption.
fn addresses(data: &str, rel: &str, out: &mut Found) {
    let mut text = Text::new(data);
    let mut seen = Seen::default();
    let mut last = usize::MAX;
    for (at, _) in data.match_indices('#') {
        let start = at.saturating_sub(MAX_ADDRESS);
        let start = (start..=at)
            .find(|i| data.is_char_boundary(*i))
            .unwrap_or(at);
        let before = data.get(start..at).unwrap_or("");
        let here = ["xmldsig", "xmlenc", "xmlsec"]
            .iter()
            .any(|word| before.contains(word));
        if !here || last == at {
            continue;
        }
        last = at;
        if is_refused(data, at) {
            continue;
        }
        match algorithm(&word(data, at)) {
            Some(Named::Algorithm(spec)) => {
                if !text.in_a_comment(at) {
                    let line = text.line(at);
                    seen.add(line, role(&spec), spec);
                }
            }
            Some(Named::Unknown) => {
                if seen.unknown.is_none() && !text.in_a_comment(at) {
                    seen.unknown = Some(text.line(at));
                }
            }
            Some(Named::Other) | None => {}
        }
    }
    seen.emit("XML signature and encryption settings", rel, out);
}

/// The security policies of OPC UA.
fn policies(data: &str, rel: &str, out: &mut Found) {
    let mut text = Text::new(data);
    for (count, (at, _)) in data.match_indices("UA/SecurityPolicy#").enumerate() {
        if count >= 1_000 {
            out.partly_read = true;
            return;
        }
        let address = word(data, at);
        let Some(name) = address.strip_prefix(OPC_UA).filter(|n| !n.is_empty()) else {
            continue;
        };
        if text.in_a_comment(at) {
            continue;
        }
        let line = text.line(at);
        let mut s = Setting::new("OPC UA security policy", ProtocolType::Other, line);
        match opc_ua(name) {
            Some(algorithms) if algorithms.is_empty() => {
                s.note(
                    "protocol.noEncryption",
                    "the security policy None neither signs nor encrypts",
                );
            }
            Some(algorithms) => {
                s.note("opcua.policy", name);
                for (role, spec) in algorithms {
                    s.algorithm(line, role, spec);
                }
            }
            None => s.unknown("opcua.policy.notRecognised"),
        }
        s.emit(rel, out);
    }
}

/// The most elements inside each other, and the most suites of one element.
const MAX_INSIDE: usize = 64;

/// The name of an element without its prefix.
fn local(name: &str) -> &str {
    name.rsplit(':').next().unwrap_or(name)
}

/// The end of a tag: the first `>` that stands in no value. None when the
/// text ends before it or another tag begins.
fn tag_end(tag: &str) -> Option<usize> {
    let mut mark = None;
    for (i, c) in tag.char_indices() {
        match (mark, c) {
            (_, '<') => return None,
            (None, '>') => return Some(i),
            (None, '"' | '\'') => mark = Some(c),
            (Some(open), _) if open == c => mark = None,
            _ => {}
        }
    }
    None
}

/// The name of the element whose tag begins with the word that ends at `end`.
fn opened(data: &str, end: usize) -> Option<&str> {
    let before = data.get(..end)?;
    let part = |c: char| c.is_alphanumeric() || "_-.:".contains(c);
    let start = before.trim_end_matches(part);
    let outside = start.strip_suffix('<')?;
    let name = before.get(start.len()..)?;
    // `List<AlgorithmSuite>` is a type of a program. A name with a prefix is
    // none, and neither is one behind a new line as JSON writes it.
    let is_xml = (name.contains(':') && !name.contains("::"))
        || ["\\n", "\\r", "\\t"]
            .iter()
            .any(|sign| outside.ends_with(sign));
    if outside.ends_with(char::is_alphanumeric) && !is_xml {
        return None;
    }
    let behind = data.get(end..)?.chars().next();
    let ends = behind.is_none_or(|c| c.is_whitespace() || matches!(c, '>' | '/'));
    ends.then_some(name)
}

/// The name at the start of what stands in a tag.
fn name_of(tag: &str) -> &str {
    let ends = |c: char| c == '/' || c.is_ascii_whitespace();
    tag.split(ends).next().unwrap_or("")
}

/// Whether a document of XML breaks off: the element that holds all others has
/// no end ("There is exactly one element, called the root", XML 1.0, section
/// 2.1), or the text ends in a tag, a comment or a section of CDATA. Only a text
/// that says it is XML is judged, by its first line or by a name space in its
/// first element. A page of HTML can have one too, and leaves out the ends of
/// others (`<br>`), so only the elements with the name of the root are counted.
fn breaks_off(data: &str) -> bool {
    const NO_ELEMENT: [(&str, &str); 3] = [("<!--", "-->"), ("<![CDATA[", "]]>"), ("<?", "?>")];
    let mut rest = data.trim_start_matches('\u{feff}').trim_start();
    if !rest.starts_with('<') {
        return false;
    }
    let mut is_xml = rest.starts_with("<?xml");
    let mut root = "";
    let mut open = 0_usize;
    while let Some(next) = rest.find('<') {
        rest = rest.get(next..).unwrap_or("");
        let apart = NO_ELEMENT.iter().find(|(begin, _)| rest.starts_with(begin));
        if let Some((begin, end)) = apart {
            let behind = rest.get(begin.len()..).unwrap_or("");
            let Some((_, behind)) = behind.split_once(end) else {
                return is_xml;
            };
            rest = behind;
            continue;
        }
        let tag = rest.get(1..).unwrap_or("");
        if tag.starts_with('!') {
            // The declarations of a document type stand in brackets. Each
            // search goes on where the last one ended: a text with a hundred
            // thousand `<!` is read once.
            let Some(end) = tag.find(['>', '[']) else {
                return is_xml;
            };
            let behind = tag.get(end..).unwrap_or("");
            let last = if behind.starts_with('[') { ']' } else { '>' };
            let Some((_, behind)) = behind.split_once(last) else {
                return is_xml;
            };
            rest = behind;
            continue;
        }
        let Some(end) = tag_end(tag) else {
            // A `<` that begins no tag is text that XML does not allow.
            if tag.contains('<') {
                rest = tag;
                continue;
            }
            return is_xml;
        };
        let inside = tag.get(..end).unwrap_or("");
        if let Some(name) = inside.strip_prefix('/').map(name_of) {
            open = open.saturating_sub(usize::from(name.eq_ignore_ascii_case(root)));
        } else {
            is_xml |= inside.contains("xmlns");
            if !is_xml {
                return false;
            }
            if !inside.ends_with('/') {
                let name = name_of(inside);
                if open == 0 {
                    root = name;
                }
                open += usize::from(name.eq_ignore_ascii_case(root));
            }
        }
        rest = tag.get(end..).unwrap_or("");
    }
    open > 0
}

/// What an element `AlgorithmSuite` holds.
struct Inside<'a> {
    /// The suites, each with its place
    names: Vec<(&'a str, usize)>,
    /// Whether it was read up to its own closing tag
    whole: bool,
    /// The place up to which it was read
    end: usize,
}

/// Reads an element from behind its name to its closing tag. Comments,
/// processing instructions and CDATA hold no element.
fn inside<'a>(data: &'a str, start: usize, name: &'a str) -> Inside<'a> {
    let mut found = Inside {
        names: Vec::new(),
        whole: false,
        end: start,
    };
    let rest = data.get(start..).unwrap_or("");
    let Some(end) = tag_end(rest) else {
        return found;
    };
    found.end = start + end + 1;
    if rest.get(..end).is_some_and(|tag| tag.ends_with('/')) {
        found.whole = true;
        return found;
    }
    let mut open = vec![name];
    while let Some(next) = data.get(found.end..).and_then(|rest| rest.find('<')) {
        let at = found.end + next;
        let rest = data.get(at..).unwrap_or("");
        let no_element = [("<!--", "-->"), ("<![CDATA[", "]]>"), ("<?", "?>")]
            .into_iter()
            .find_map(|(sign, end)| Some((rest.strip_prefix(sign)?, sign.len(), end)));
        if let Some((text, sign, end)) = no_element {
            let Some(length) = text.find(end) else {
                break;
            };
            found.end = at + sign + length + end.len();
            continue;
        }
        let tag = rest.get(1..).unwrap_or("");
        let Some(end) = tag_end(tag) else {
            break;
        };
        let tag = tag.get(..end).unwrap_or("");
        if let Some(closed) = tag.strip_prefix('/') {
            if open.pop() != Some(closed.trim_end()) {
                break;
            }
            found.end = at + end + 2;
            if open.is_empty() {
                found.whole = true;
                break;
            }
            continue;
        }
        let name = tag
            .split(|c: char| c.is_whitespace() || c == '/')
            .next()
            .unwrap_or("");
        let own = local(name);
        if own == "AlgorithmSuite" || open.len() >= MAX_INSIDE || found.names.len() >= MAX_INSIDE {
            break;
        }
        let holder = |name: &str| matches!(name, "Policy" | "All" | "ExactlyOne");
        // What may stand beside a suite: how a signature brings its text into
        // one form. WSS4J, CXF and Rampart write `Soap`, others `SOAP`.
        let beside = matches!(
            own,
            "InclusiveC14N"
                | "InclusiveC14N11"
                | "SOAPNormalization10"
                | "SoapNormalization10"
                | "STRTransform10"
                | "XPath10"
                | "XPathFilter20"
                | "AbsXPath"
        );
        if !holder(own) && !beside && open.iter().skip(1).all(|name| holder(local(name))) {
            found.names.push((own, at));
        }
        if !tag.ends_with('/') {
            open.push(name);
        }
        found.end = at + end + 2;
    }
    found
}

/// The value of an attribute, from behind its name. An empty name stands for a
/// value that is cut off, and None for what is no attribute.
fn value(behind: &str) -> Option<&str> {
    let value = behind.trim_start().strip_prefix('=')?.trim_start();
    let Some(mark) = value.chars().next() else {
        return Some("");
    };
    if !matches!(mark, '"' | '\'') {
        return None;
    }
    let (name, _) = value.get(1..)?.split_once(mark).unwrap_or_default();
    Some(name)
}

/// The entry of a suite, `whole` when the element around it was read up to
/// its end.
fn emit_suite(line: u32, name: &str, dot_net: bool, whole: bool, rel: &str, out: &mut Found) {
    let mut s = Setting::new(
        "WS-SecurityPolicy algorithm suite",
        ProtocolType::Other,
        line,
    );
    let algorithms = suite(name, dot_net);
    if algorithms.is_none() || !whole {
        s.unknown("wsSecurity.suite.notRecognised");
    }
    if let Some(algorithms) = algorithms {
        s.note("wsSecurity.suite", name);
        for (role, spec) in algorithms {
            s.algorithm(line, role, spec);
        }
    }
    s.emit(rel, out);
}

/// Whether a place is in an opening tag, behind its `<`.
fn in_a_tag(data: &str, at: usize) -> bool {
    let before = data.get(..at).unwrap_or("");
    let tag = before.rfind(['<', '>']).and_then(|i| before.get(i..));
    tag.is_some_and(|tag| tag.starts_with('<') && !tag.starts_with("</"))
}

/// The suites of WS-SecurityPolicy: the elements inside `AlgorithmSuite`, or
/// in a configuration of .NET the value of `algorithmSuite` and
/// `defaultAlgorithmSuite`.
fn suites(data: &str, rel: &str, out: &mut Found) {
    let mut text = Text::with(data, hidden(data, true));
    let mut end_of_last = 0;
    for (count, (at, found)) in data.match_indices("lgorithmSuite").enumerate() {
        if count >= 1_000 {
            out.partly_read = true;
            return;
        }
        if at < end_of_last || text.in_a_comment(at) {
            continue;
        }
        let end = at + found.len();
        let behind = data.get(end..).unwrap_or("");
        if let Some(name) = value(behind) {
            if name != "Default" {
                emit_suite(text.line(at), name, true, true, rel, out);
            }
        } else if let Some(name) = opened(data, end) {
            let inside = inside(data, end, name);
            end_of_last = inside.end;
            if inside.names.is_empty() {
                emit_suite(text.line(at), "", false, false, rel, out);
            }
            for (name, place) in inside.names {
                emit_suite(text.line(place), name, false, inside.whole, rel, out);
            }
        } else if behind.trim().is_empty() && in_a_tag(data, at) {
            // The text ends in a tag, behind the name of the attribute.
            emit_suite(text.line(at), "", true, false, rel, out);
        }
    }
}

pub(super) fn read(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    if !crate::parse::looks_like_text(view.head()) {
        return Ok(());
    }
    let rel = view.rel().to_string();
    let name = view.name().to_string();
    if super::unread::is_a_document_or_code(&rel, &name) {
        return Ok(());
    }
    let Some(data) = view.full(cx.limits.max_file_bytes)? else {
        return Ok(());
    };
    let holds = |word: &[u8]| find(data, word).is_some();
    let xml = holds(b"/xmldsig") || holds(b"/xmlenc") || holds(b"/xmlsec-ghc");
    let opc = holds(b"UA/SecurityPolicy#");
    let policy = holds(b"lgorithmSuite");
    if !xml && !opc && !policy {
        return Ok(());
    }
    let Some(text) = network::text(view, cx, &WORDS, out)? else {
        return Ok(());
    };
    if xml {
        addresses(text, &rel, out);
    }
    if opc {
        policies(text, &rel, out);
    }
    if policy {
        suites(text, &rel, out);
    }
    // What stood behind the end can name more.
    out.partly_read |= !out.assets.is_empty() && breaks_off(text);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::readers::network::{at, scan};

    fn names_at(found: &Found, line: u32) -> Vec<String> {
        let mut all: Vec<String> = found
            .assets
            .iter()
            .filter(|a| matches!(a.kind, crate::model::AssetKind::Algorithm(_)))
            .filter(|a| a.occurrences.iter().any(|o| o.line == Some(line)))
            .map(|a| a.name.clone())
            .collect();
        all.sort();
        all
    }

    #[test]
    fn an_algorithm_that_java_refuses_is_not_in_use() {
        let policy = |lines: &str| format!("jdk.xml.dsig.secureValidationPolicy=\\\n{lines}\n");
        let more = "http://www.w3.org/2001/04/xmldsig-more#";
        // As the file of the JDK has it, on one line, with the address on the
        // next line, with a tab, and with an address that is not known.
        for text in [
            policy(&format!(
                "    disallowAlg {more}rsa-md5,\\\n    disallowAlg {more}md5,\\\n    maxTransforms 5"
            )),
            format!("jdk.xml.dsig.secureValidationPolicy=disallowAlg {more}rsa-md5,disallowAlg {more}md5\n"),
            format!("jdk.xml.dsig.secureValidationPolicy: disallowAlg\t{more}rsa-md5\n"),
            policy(&format!("  disallowAlg \\\n  {more}rsa-md5")),
            policy(&format!("  disallowAlg {more}rsa-md99")),
            // Cut off in the middle.
            policy(&format!("  disallowAlg {more}rsa-m")),
        ] {
            for text in [text.clone(), text.replace('\n', "\r\n")] {
                let found = scan("java.security", &text);
                assert!(found.assets.is_empty(), "{text}: {:?}", found.assets);
            }
        }
        // The opposite: another word in front, or none, and the address behind
        // a refused one.
        for text in [
            format!("a=allowAlg {more}rsa-md5\n"),
            format!("a={more}rsa-md5\n"),
            format!("a=\\\n{more}rsa-md5\n"),
            format!("a=disallowAlg {more}md5\\\n b={more}rsa-md5\n"),
        ] {
            let found = scan("sign.properties", &text);
            let line = u32::try_from(text.lines().count()).unwrap();
            assert_eq!(names_at(&found, line), ["RSA-PKCS1-1.5-MD5"], "{text}");
        }
    }

    #[test]
    fn every_address_of_the_register_has_its_algorithm_and_what_it_does() {
        for (address, name, does) in [
            ("2000/09/xmldsig#sha1", "SHA-1", "digest"),
            ("2000/09/xmldsig#hmac-sha1", "HMAC-SHA-1", "mac"),
            ("2000/09/xmldsig#dsa-sha1", "DSA-SHA-1", "signature"),
            ("2009/xmldsig11#dsa-sha256", "DSA-SHA-256", "signature"),
            ("2001/04/xmldsig-more#md5", "MD5", "digest"),
            ("2001/04/xmldsig-more#sha384", "SHA-384", "digest"),
            ("2001/04/xmldsig-more#hmac-md5", "HMAC-MD5", "mac"),
            (
                "2001/04/xmldsig-more#ecdsa-sha256",
                "ECDSA-SHA-256",
                "signature",
            ),
            ("2001/04/xmlenc#tripledes-cbc", "3DES-CBC", "encryption"),
            ("2001/04/xmlenc#aes128-cbc", "AES-128-CBC", "encryption"),
            ("2001/04/xmlenc#kw-aes256", "AES-256-KW", "encryption"),
            ("2001/04/xmlenc#kw-tripledes", "3DES", "encryption"),
            ("2001/04/xmlenc#sha256", "SHA-256", "digest"),
            ("2001/04/xmlenc#ripemd160", "RIPEMD-160", "digest"),
            ("2001/04/xmlenc#dh", "FFDH", "keyExchange"),
            ("2009/xmlenc11#aes256-gcm", "AES-256-GCM", "encryption"),
            ("2009/xmlenc11#ECDH-ES", "ECDH", "keyExchange"),
            ("2007/05/xmldsig-more#sha3-256", "SHA3-256", "digest"),
            ("2007/05/xmldsig-more#whirlpool", "Whirlpool", "digest"),
            ("2021/04/xmldsig-more#eddsa-ed25519", "Ed25519", "signature"),
            ("2021/04/xmldsig-more#x25519", "x25519", "keyExchange"),
        ] {
            let Some(Named::Algorithm(spec)) = algorithm(&format!("{W3C}{address}")) else {
                panic!("{address}");
            };
            assert_eq!(role(&spec), does, "{address}");
            assert!(spec.name().starts_with(name), "{address}: {}", spec.name());
        }
        for (address, scheme, hash) in [
            (
                "2000/09/xmldsig#rsa-sha1",
                RsaScheme::Pkcs1v15Signature,
                Some(HashAlg::Sha1),
            ),
            (
                "2001/04/xmldsig-more#rsa-md5",
                RsaScheme::Pkcs1v15Signature,
                Some(HashAlg::Md5),
            ),
            (
                "2001/04/xmldsig-more#rsa-sha512",
                RsaScheme::Pkcs1v15Signature,
                Some(HashAlg::Sha512),
            ),
            (
                "2007/05/xmldsig-more#sha256-rsa-MGF1",
                RsaScheme::Pss,
                Some(HashAlg::Sha256),
            ),
            ("2007/05/xmldsig-more#rsa-pss", RsaScheme::Pss, None),
            (
                "2001/04/xmlenc#rsa-1_5",
                RsaScheme::Pkcs1v15Encryption,
                None,
            ),
            ("2001/04/xmlenc#rsa-oaep-mgf1p", RsaScheme::Oaep, None),
            ("2009/xmlenc11#rsa-oaep", RsaScheme::Oaep, None),
        ] {
            let Some(Named::Algorithm(spec)) = algorithm(&format!("{W3C}{address}")) else {
                panic!("{address}");
            };
            assert_eq!(spec.family, Family::Rsa, "{address}");
            assert_eq!(spec.rsa_scheme, Some(scheme), "{address}");
            assert_eq!(spec.digest, hash, "{address}");
        }
        // A name space, a transform, and what is no list of algorithms.
        for address in [
            "2000/09/xmldsig#",
            "2000/09/xmldsig#enveloped-signature",
            "2009/xmlenc11#mgf1sha256",
            "2001/10/xml-exc-c14n#",
            "2001/10/xml-exc-c14n#WithComments",
            "2001/XMLSchema#base64Binary",
        ] {
            assert!(
                matches!(
                    algorithm(&format!("{W3C}{address}")),
                    None | Some(Named::Other)
                ),
                "{address}"
            );
        }
        assert!(algorithm("https://example.org/2000/09/xmldsig#sha1").is_none());
    }

    /// Which files get the finding for the padding of RSA encryption, and in
    /// which line of them stands what they are judged for.
    #[test]
    fn the_old_padding_of_rsa_encryption_is_judged_in_every_kind_of_settings() {
        let told = |text: &str| -> usize {
            let mut inventory = crate::model::Inventory::new(100);
            inventory.absorb(scan("a.xml", text));
            inventory.finish();
            crate::assess::assess(&mut inventory);
            inventory
                .findings
                .iter()
                .filter(|f| f.rule == "weak/rsa-encryption-padding")
                .count()
        };
        let enc = "http://www.w3.org/2001/04/xmlenc#";
        let opc = "http://opcfoundation.org/UA/SecurityPolicy#";
        let method = |name: &str| format!("<EncryptionMethod Algorithm=\"{enc}{name}\"/>\n");
        for (text, wanted) in [
            (method("rsa-1_5"), 1),
            // Once, however often and beside whatever else.
            (
                method("rsa-1_5") + &method("rsa-oaep-mgf1p") + &method("rsa-1_5"),
                1,
            ),
            (
                format!("<EncryptionMethod\n  Algorithm = '{enc}rsa-1_5'\n/>"),
                1,
            ),
            (method("rsa-oaep-mgf1p"), 0),
            (format!("<r><!-- {} --></r>", method("rsa-1_5")), 0),
            // A signature with the padding of the same name
            (
                "<SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\"/>"
                    .to_string(),
                0,
            ),
            (format!("<p>{opc}Basic128Rsa15</p>"), 1),
            (format!("<p>{opc}Basic256Sha256</p>"), 0),
            (
                "<sp:AlgorithmSuite><sp:Basic256Rsa15/></sp:AlgorithmSuite>".to_string(),
                1,
            ),
            (
                "<sp:AlgorithmSuite><sp:Basic256/></sp:AlgorithmSuite>".to_string(),
                0,
            ),
        ] {
            assert_eq!(told(&text), wanted, "{text}");
        }
    }

    #[test]
    fn the_metadata_of_a_saml_partner_says_what_it_takes() {
        let text = "<md:EntityDescriptor xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">\n<!-- <md:EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#des-cbc\"/>\n-->\n<alg:SigningMethod Algorithm=\"http://www.w3.org/2000/09/xmldsig#rsa-sha1\"/>\n<md:EncryptionMethod Algorithm='http://www.w3.org/2001/04/xmlenc#tripledes-cbc'/>\n<md:EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#rsa-1_5\"/>\n<ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"/>\n</md:EntityDescriptor>\n";
        let found = scan("metadata.xml", text);
        assert!(at(&found, 4, Family::Rsa) && at(&found, 5, Family::TripleDes));
        assert!(at(&found, 6, Family::Rsa));
        assert!(!found.assets.iter().any(|a| a.name.starts_with("DES")));
        let entries: Vec<_> = found
            .assets
            .iter()
            .filter(|a| a.name == "XML signature and encryption settings")
            .collect();
        assert_eq!(entries.len(), 1);
        assert!(!entries[0]
            .properties
            .contains_key("xml.algorithm.notRecognised"));
        // The same address in files of Java and in JSON, which mark signs with
        // a backslash, and in YAML.
        for (name, text) in [
            (
                "wss4j.properties",
                "signatureAlgorithm=http\\://www.w3.org/2001/04/xmldsig-more\\#rsa-md5\n",
            ),
            (
                "saml.json",
                "{\"signatureAlgorithm\":\"http:\\/\\/www.w3.org\\/2001\\/04\\/xmldsig-more#rsa-md5\"}\n",
            ),
            (
                "saml.yml",
                "alg: http://www.w3.org/2001/04/xmldsig-more#rsa-md5\n",
            ),
        ] {
            let found = scan(name, text);
            assert_eq!(names_at(&found, 1).len(), 1, "{name}");
            assert!(at(&found, 1, Family::Rsa), "{name}");
        }
        // A document, program code and a comment are no settings.
        for (name, text) in [
            (
                "saml.md",
                "Use http://www.w3.org/2000/09/xmldsig#rsa-sha1 for old partners.\n",
            ),
            (
                "saml.xsd",
                "<enumeration value=\"http://www.w3.org/2000/09/xmldsig#rsa-sha1\"/>\n",
            ),
            (
                "saml.properties",
                "# alg=http://www.w3.org/2000/09/xmldsig#rsa-sha1\n",
            ),
        ] {
            assert!(scan(name, text).assets.is_empty(), "{name}");
        }
        // An address of the list that is not known is said to be one.
        let text = "<a Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#FILLER\"/>\n<b Algorithm=\"http://www.w3.org/2000/09/xmldsig#sha1\"/>\n";
        let found = scan("a.xml", text);
        assert!(found
            .assets
            .iter()
            .any(|a| a.properties.contains_key("xml.algorithm.notRecognised")));
    }

    /// Every algorithm with its line, and the lines of the entries that say
    /// that an address is not known.
    fn said(found: &Found) -> (Vec<(u32, String)>, Vec<u32>) {
        let lines = |a: &crate::model::Asset| -> Vec<u32> {
            a.occurrences.iter().filter_map(|o| o.line).collect()
        };
        let mut algorithms: Vec<(u32, String)> = found
            .assets
            .iter()
            .filter(|a| matches!(a.kind, crate::model::AssetKind::Algorithm(_)))
            .flat_map(|a| lines(a).into_iter().map(|line| (line, a.name.clone())))
            .collect();
        algorithms.sort();
        let unknown = found
            .assets
            .iter()
            .filter(|a| a.properties.contains_key("xml.algorithm.notRecognised"))
            .flat_map(lines)
            .collect();
        (algorithms, unknown)
    }

    const PSS: &str = "http://www.w3.org/2007/05/xmldsig-more#";

    #[test]
    fn every_signature_with_pss_of_the_rfc_has_its_hash() {
        for (name, hash) in [
            ("md2", HashAlg::Md2),
            ("md5", HashAlg::Md5),
            ("sha1", HashAlg::Sha1),
            ("sha224", HashAlg::Sha224),
            ("sha256", HashAlg::Sha256),
            ("sha384", HashAlg::Sha384),
            ("sha512", HashAlg::Sha512),
            ("sha3-224", HashAlg::Sha3_224),
            ("sha3-256", HashAlg::Sha3_256),
            ("sha3-384", HashAlg::Sha3_384),
            ("sha3-512", HashAlg::Sha3_512),
            ("ripemd128", HashAlg::Ripemd128),
            ("ripemd160", HashAlg::Ripemd160),
            ("whirlpool", HashAlg::Whirlpool),
        ] {
            for name in [name.to_string(), name.to_ascii_uppercase()] {
                let Some(Named::Algorithm(spec)) = algorithm(&format!("{PSS}{name}-rsa-MGF1"))
                else {
                    panic!("{name}");
                };
                assert_eq!(spec.family, Family::Rsa, "{name}");
                assert_eq!(spec.rsa_scheme, Some(RsaScheme::Pss), "{name}");
                assert_eq!(spec.digest, Some(hash), "{name}");
            }
        }
        // Several, one of them in capital letters, one in a comment, and one
        // that is cut off.
        let text = format!(
            "<a Algorithm=\"{PSS}sha3-256-rsa-MGF1\"/>\n<a Algorithm=\"{PSS}SHA3-384-rsa-MGF1\"/>\n<!-- <a Algorithm=\"{PSS}sha3-512-rsa-MGF1\"/> -->\n<a Algorithm=\"{PSS}md2-rsa-MGF1\"/>\n"
        );
        let (algorithms, unknown) = said(&scan("metadata.xml", &text));
        assert_eq!(
            algorithms,
            [
                (1, "RSA-PSS-SHA3-256".to_string()),
                (2, "RSA-PSS-SHA3-384".to_string()),
                (4, "RSA-PSS-MD2".to_string()),
            ]
        );
        assert!(unknown.is_empty());
        let (algorithms, unknown) = said(&scan(
            "metadata.xml",
            &format!("<a>\n<a Algorithm=\"{PSS}sha3-256-rsa-MG"),
        ));
        assert_eq!((algorithms.len(), unknown), (0, vec![2]));
    }

    #[test]
    fn an_address_that_is_not_known_is_said_also_when_it_stands_alone() {
        let filler = format!("<a Algorithm=\"{PSS}FILLER\"/>");
        for (text, lines) in [
            (format!("<m>\n{filler}\n{filler}\n</m>\n"), vec![2]),
            (format!("<m>\n<!-- {filler}\n{filler} -->\n</m>\n"), vec![]),
            (format!("<m>\n<!-- {filler} -->\n{filler}\n</m>\n"), vec![3]),
            // What is no algorithm: name spaces, transforms, elements of the
            // schema, a chapter of the standard.
            (
                "<m xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" xmlns:x=\"http://www.w3.org/2001/04/xmldsig-more#\">\n<ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"/>\n<a type=\"http://www.w3.org/2000/09/xmldsig#KeyInfo\"/>\n<a type=\"http://www.w3.org/2009/xmldsig11#DEREncodedKeyValue\"/>\n<a href=\"http://www.w3.org/TR/xmldsig-core/#sec-KeyInfo\"/></m>\n".to_string(),
                vec![],
            ),
        ] {
            let found = scan("metadata.xml", &text);
            assert_eq!(said(&found), (Vec::new(), lines.clone()), "{text}");
            assert_eq!(found.assets.len(), lines.len(), "{text}");
        }
    }

    /// The rules and the lines of the findings of a file.
    fn rules(text: &str) -> Vec<(String, Option<u32>)> {
        let mut inv = crate::model::Inventory::new(100);
        inv.absorb(scan("metadata.xml", text));
        inv.finish();
        crate::assess::assess(&mut inv);
        let mut all: Vec<_> = inv
            .findings
            .iter()
            .map(|f| {
                let asset = inv.assets().find(|a| a.bom_ref == f.asset);
                let line = asset.and_then(|a| a.occurrences.first()?.line);
                (f.rule.to_string(), line)
            })
            .collect();
        all.sort();
        all
    }

    #[test]
    fn a_weak_hash_and_an_address_that_is_not_known_get_their_rule() {
        let of = |name: &str| rules(&format!("<m>\n<a Algorithm=\"{PSS}{name}\"/>\n</m>\n"));
        let quantum = ("quantum/signature".to_string(), Some(2));
        assert_eq!(of("sha3-256-rsa-MGF1"), std::slice::from_ref(&quantum));
        assert_eq!(
            of("md2-rsa-MGF1"),
            [quantum, ("weak/broken-hash".to_string(), Some(2))]
        );
        assert_eq!(
            of("FILLER"),
            [("review/not-identified".to_string(), Some(2))]
        );
    }

    #[test]
    fn many_partners_give_each_algorithm_with_a_few_places() {
        let one = "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#aes128-cbc\"/>\n";
        let found = scan("metadata.xml", &one.repeat(5_000));
        assert!(!found.partly_read);
        // One entry for the settings, and one for each place that is kept.
        assert_eq!(found.assets.len(), 1 + MAX_LINES);
    }

    #[test]
    fn a_suite_of_ws_security_policy_stands_for_five_algorithms() {
        let text = "<sp:AlgorithmSuite>\n<wsp:Policy>\n<sp:TripleDesRsa15/>\n</wsp:Policy>\n</sp:AlgorithmSuite>\n<sp:AlgorithmSuite><wsp:Policy><sp:Basic256Sha256/></wsp:Policy></sp:AlgorithmSuite>\n";
        let found = scan("policy.xml", text);
        let first = names_at(&found, 3);
        assert_eq!(first.len(), 5, "{first:?}");
        assert!(at(&found, 3, Family::TripleDes) && at(&found, 3, Family::Sha1));
        // The digest is SHA-256, and the signature still one with SHA-1.
        assert!(at(&found, 6, Family::Sha2) && at(&found, 6, Family::Aes));
        assert!(names_at(&found, 6).iter().any(|n| n == "HMAC-SHA-1"));
        assert!(!names_at(&found, 6).iter().any(|n| n == "HMAC-SHA-256"));
        // .NET signs with SHA-256 there.
        let text = "<configuration><security defaultAlgorithmSuite=\"Basic256Sha256\"/>\n<message algorithmSuite='Basic128Rsa15'/>\n<message algorithmSuite='Default'/></configuration>\n";
        let found = scan("web.config", text);
        assert!(names_at(&found, 1).iter().any(|n| n == "HMAC-SHA-256"));
        assert!(names_at(&found, 2).iter().any(|n| n == "HMAC-SHA-1"));
        let found = scan(
            "policy.xml",
            "<sp:AlgorithmSuite><sp:FILLER/></sp:AlgorithmSuite>",
        );
        assert!(found
            .assets
            .iter()
            .any(|a| a.properties.contains_key("wsSecurity.suite.notRecognised")));
    }

    #[test]
    fn a_security_policy_of_opc_ua_stands_for_its_algorithms() {
        let text = "<SecurityPolicyUri>http://opcfoundation.org/UA/SecurityPolicy#Basic128Rsa15</SecurityPolicyUri>\n<a>http://opcfoundation.org/UA/SecurityPolicy#Aes256_Sha256_RsaPss</a>\n<a>http://opcfoundation.org/UA/SecurityPolicy#None</a>\n";
        let found = scan("server.xml", text);
        assert_eq!(names_at(&found, 1).len(), 4);
        assert!(names_at(&found, 1).iter().any(|n| n == "HMAC-SHA-1"));
        assert!(at(&found, 2, Family::Aes) && at(&found, 2, Family::Rsa));
        let open: Vec<_> = found
            .assets
            .iter()
            .filter(|a| a.properties.contains_key("protocol.noEncryption"))
            .collect();
        assert_eq!(open.len(), 1);
        assert_eq!(open[0].occurrences[0].line, Some(3));
    }

    /// The suites of a file, each with its line and whether something was left
    /// open, and the rules that speak of them.
    fn suites_of(name: &str, text: &str) -> (Vec<(String, u32, bool)>, Vec<&'static str>) {
        let mut found = scan(name, text);
        found
            .assets
            .retain(|a| a.name == "WS-SecurityPolicy algorithm suite" || a.spec().is_some());
        let mut all: Vec<_> = found
            .assets
            .iter()
            .filter(|a| a.name == "WS-SecurityPolicy algorithm suite")
            .map(|a| {
                let suite = a.properties.get("wsSecurity.suite");
                let open = a.properties.contains_key("wsSecurity.suite.notRecognised");
                let line = a.occurrences[0].line.unwrap();
                (
                    suite.map(ToString::to_string).unwrap_or_default(),
                    line,
                    open,
                )
            })
            .collect();
        all.sort_by_key(|(_, line, _)| *line);
        let mut inv = crate::model::Inventory::new(100);
        inv.absorb(found);
        inv.finish();
        crate::assess::assess(&mut inv);
        let mut rules: Vec<_> = inv.findings.iter().map(|f| f.rule).collect();
        rules.sort_unstable();
        rules.dedup();
        (all, rules)
    }

    fn is(name: &str, line: u32) -> (String, u32, bool) {
        (name.to_string(), line, false)
    }

    #[test]
    fn what_stands_around_a_suite_changes_nothing() {
        for (text, wanted) in [
            // As it is usual.
            ("<sp:AlgorithmSuite>\n<wsp:Policy>\n<sp:TripleDesRsa15/>\n</wsp:Policy>\n</sp:AlgorithmSuite>\n", 3),
            // A comment in front of it, with another suite.
            ("<sp:AlgorithmSuite>\n<!-- <sp:Basic256Sha256/> -->\n<wsp:Policy>\n<sp:TripleDesRsa15/>\n</wsp:Policy>\n</sp:AlgorithmSuite>\n", 4),
            // A comment with the closing tag, and one behind the suite.
            ("<sp:AlgorithmSuite>\n<!-- </sp:AlgorithmSuite>\n-->\n<sp:TripleDesRsa15/><!-- <sp:Basic256/> --></sp:AlgorithmSuite>\n", 4),
            // Processing instructions and CDATA hold no element.
            ("<sp:AlgorithmSuite>\n<?x <sp:Basic256/> ?><![CDATA[<sp:Basic256/>]]>\n<sp:TripleDesRsa15/></sp:AlgorithmSuite>\n", 3),
            // Blanks and new lines in the tags.
            ("<sp:AlgorithmSuite>\n<sp:TripleDesRsa15/></sp:AlgorithmSuite >\n", 2),
            ("<sp:AlgorithmSuite\n>\n<wsp:Policy\t>\n<sp:TripleDesRsa15\n/></wsp:Policy\n></sp:AlgorithmSuite\n>\n", 4),
            ("<sp:AlgorithmSuite>\n<sp:TripleDesRsa15></sp:TripleDesRsa15 ></sp:AlgorithmSuite\t>\n", 2),
            // A `>` in a value, no prefix.
            ("<AlgorithmSuite a=\"/>\" b='>'>\n<TripleDesRsa15 a='\"/>'/></AlgorithmSuite>\n", 2),
            // What says how a text is brought into one form is no suite.
            ("<sp:AlgorithmSuite><wsp:Policy><sp:SoapNormalization10/><sp:SOAPNormalization10/><sp:STRTransform10/>\n<sp:TripleDesRsa15/></wsp:Policy></sp:AlgorithmSuite>\n", 2),
            // An instruction that begins in CDATA is text, and hides nothing.
            ("<a><![CDATA[ <?php <? ]]>\n<sp:AlgorithmSuite><sp:TripleDesRsa15/></sp:AlgorithmSuite>\n<?end ?></a>\n", 2),
            // Text right in front of the tag
            ("<a>x\n1<sp:AlgorithmSuite><sp:TripleDesRsa15/></sp:AlgorithmSuite></a>\n", 2),
            ("<sp:AlgorithmSuite><wsp:Policy><sp:InclusiveC14N/><sp:XPath10/>\n<sp:TripleDesRsa15/></wsp:Policy></sp:AlgorithmSuite>\n", 2),
        ] {
            for text in [text.to_string(), text.replace('\n', "\r\n"), format!("\u{feff}{text}")] {
                let (all, rules) = suites_of("policy.xml", &text);
                assert_eq!(all, [is("TripleDesRsa15", wanted)], "{text}");
                assert_eq!(names_at(&scan("policy.xml", &text), wanted).len(), 5, "{text}");
                assert!(rules.contains(&"weak/triple-des"), "{rules:?}");
                assert!(!rules.contains(&"review/not-identified"), "{text}");
            }
        }
    }

    #[test]
    fn a_policy_in_a_text_of_json_is_read() {
        for prefix in ["sp:", ""] {
            let text = format!("{{\"a\": 1,\n\"policy\": \"<a>\\n<{prefix}AlgorithmSuite>\\n<{prefix}TripleDesRsa15/>\\n</{prefix}AlgorithmSuite>\\n</a>\"}}\n");
            let (all, rules) = suites_of("policy.json", &text);
            assert_eq!(all, [is("TripleDesRsa15", 2)], "{text}");
            assert!(rules.contains(&"weak/triple-des"), "{rules:?}");
            let off = text.replace("<a>", "<!--").replace("</a>", "-->");
            assert!(suites_of("policy.json", &off).0.is_empty(), "{off}");
        }
        // Types of programs
        let types = "a List<AlgorithmSuite> b vector<sp::AlgorithmSuite> c\n";
        assert!(scan("notes.conf", types).assets.is_empty());
    }

    #[test]
    fn a_suite_that_is_commented_out_is_not_in_use() {
        let one = "<sp:AlgorithmSuite>\n<sp:TripleDesRsa15/>\n</sp:AlgorithmSuite >\n";
        for text in [
            format!("<a>\n<!--\n{one}-->\n</a>\n"),
            format!("<a>\n<?old {one}?>\n</a>\n"),
            format!("<a><![CDATA[<!--\n{one}-->]]></a>\n"),
            "<a><!-- <message algorithmSuite=\"TripleDes\"/> --></a>\n".to_string(),
            "public List<AlgorithmSuite> all;\nThe AlgorithmSuite is <b>old</b>\n".to_string(),
        ] {
            assert!(scan("policy.xml", &text).assets.is_empty(), "{text}");
            // The one behind it is.
            let (all, _) = suites_of(
                "policy.xml",
                &format!("{text}{}", one.replace("TripleDes", "Basic256")),
            );
            let line = u32::try_from(text.lines().count()).unwrap() + 2;
            assert_eq!(all, [is("Basic256Rsa15", line)], "{text}");
        }
        // A sign in CDATA that begins no comment hides nothing.
        let (all, _) = suites_of("policy.xml", &format!("<a><![CDATA[ <!-- ]]></a>\n{one}"));
        assert_eq!(all, [is("TripleDesRsa15", 3)]);
        // Only a comment inside: no suite is named.
        let (all, rules) = suites_of(
            "policy.xml",
            "<sp:AlgorithmSuite>\n<!-- <sp:TripleDes/> -->\n</sp:AlgorithmSuite>\n",
        );
        assert_eq!(all, [(String::new(), 1, true)]);
        assert_eq!(rules, ["review/not-identified"]);
    }

    #[test]
    fn each_of_several_suites_is_said() {
        // Two elements, and two that a policy lets a partner choose from.
        let text = "<sp:AlgorithmSuite>\n<sp:Basic256/></sp:AlgorithmSuite >\n<sp:AlgorithmSuite>\n<sp:TripleDesRsa15/></sp:AlgorithmSuite\n>\n";
        let (all, _) = suites_of("policy.xml", text);
        assert_eq!(all, [is("Basic256", 2), is("TripleDesRsa15", 4)]);
        let text = "<sp:AlgorithmSuite><wsp:Policy><wsp:ExactlyOne>\n<wsp:All><sp:Basic256/></wsp:All>\n<wsp:All><sp:TripleDesRsa15/></wsp:All>\n<x:Own><x:Part/></x:Own></wsp:ExactlyOne></wsp:Policy></sp:AlgorithmSuite>\n";
        let (all, rules) = suites_of("policy.xml", text);
        let own = (String::new(), 4, true);
        assert_eq!(all, [is("Basic256", 2), is("TripleDesRsa15", 3), own]);
        assert!(rules.contains(&"review/not-identified") && rules.contains(&"weak/triple-des"));
    }

    #[test]
    fn a_document_that_breaks_off_is_said_to_be_read_in_part() {
        let method =
            "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#aes256-cbc\"/>";
        let space = "xmlns=\"http://www.w3.org/2001/04/xmlenc#\"";
        let whole = format!(
            "<?xml version=\"1.0\"?>\n<!-- <a> -->\n<r {space}>\n<EncryptedData>{method}<b/>\n\
             <![CDATA[<c>]]></EncryptedData >\n</r>\n<!-- end -->\n"
        );
        // Whole ones: with a type of its own, in two pieces, as an empty
        // element, and one of HTML, which leaves many an end out.
        for text in [
            whole.clone(),
            format!("\u{feff}{whole}"),
            format!("<!DOCTYPE r [\n<!ENTITY e \"<x>\">\n]>\n<r {space}>{method}</r>"),
            format!("<!DOCTYPE r SYSTEM \"r.dtd\">\n<r {space}>{method}</r>"),
            format!("<a {space}>{method}</a>\n<b>{method}</b>\n"),
            "<EncryptionMethod xmlns=\"x\" Algorithm=\"http://www.w3.org/2001/04/xmlenc#aes256-cbc\"/>"
                .to_string(),
            format!("<div><p>{method}<br></div>\n"),
            format!("<!DOCTYPE html>\n<html {space}><p>{method}<br></body></html>\n"),
            format!("<HTML {space}><P>{method}<BR></P></html>\n"),
            format!("<a {space}><a/><a>{method}</a>\n</a\n>"),
            format!("[a]\nx = {method}<b>\n"),
        ] {
            let found = scan("a.config", &text);
            assert!(!found.assets.is_empty(), "{text}");
            assert!(!found.partly_read, "{text}");
        }
        // Cut off at each place behind the first address, up to the last tag.
        let from = whole.find("aes256-cbc\"/>").unwrap() + 13;
        let to = whole.find("</r>").unwrap() + 4;
        for end in from..to {
            let found = scan("a.config", &whole[..end]);
            assert!(!found.assets.is_empty(), "{end}");
            assert!(found.partly_read, "{}", &whole[..end]);
        }
        assert!(!scan("a.config", &whole[..to]).partly_read);
        // The end of an element in it is not the end of the whole.
        for text in [
            format!("<a {space}><a>{method}</a>"),
            format!("<a {space}>{method}</a>\n<b><c>{method}</c>"),
            format!("<!DOCTYPE html>\n<html {space}><p>{method}<br></p>"),
        ] {
            assert!(scan("a.config", &text).partly_read, "{text}");
        }
        // Nothing is said of a file that names no algorithm.
        assert!(!scan("a.config", &format!("<r {space}>\n<b>")).partly_read);
        // Cut off in its type, and in the declarations of it.
        for text in [
            "<!DOCTYPE r [\n<!ENTITY e \"http://www.w3.org/2001/04/xmlenc#aes256-cbc\">\n",
            "<!ENTITY e \"http://www.w3.org/2001/04/xmlenc#aes256-cbc\"",
        ] {
            let found = scan("a.config", &format!("<?xml version=\"1.0\"?>\n{text}"));
            assert!(!found.assets.is_empty() && found.partly_read, "{text}");
        }
    }

    #[test]
    fn a_text_of_beginnings_without_an_end_is_read_once() {
        let head = "<?xml version=\"1.0\"?>\n<EncryptionMethod \
                    Algorithm=\"http://www.w3.org/2001/04/xmlenc#aes256-cbc\"/>";
        let start = std::time::Instant::now();
        for piece in [
            "<!a", "<!a[", "<!a[]", "<!", "<a ", "<a \"", "</", "<!--", "<?", "<a>",
        ] {
            let lines = format!("{}\n", piece.repeat(200)).repeat(1500);
            let found = scan("a.config", &format!("{head}\n{lines}"));
            assert!(!found.assets.is_empty(), "{piece}");
        }
        assert!(start.elapsed().as_secs() < 60);
    }

    #[test]
    fn a_suite_that_is_cut_off_is_said_to_be_incomplete() {
        let open = |name: &str, line| (name.to_string(), line, true);
        for (text, wanted) in [
            ("<sp:AlgorithmSuite", vec![open("", 1)]),
            ("<sp:AlgorithmSuite>\n<!-- <sp:Basic256/>", vec![open("", 1)]),
            ("<sp:AlgorithmSuite>\n<sp:Basic256", vec![open("", 1)]),
            ("<sp:AlgorithmSuite>\n<sp:Basic256/>\n</sp:Algo", vec![open("Basic256", 2)]),
            ("<sp:AlgorithmSuite>\n<sp:Basic256/>\n</wsp:Policy>\n", vec![open("Basic256", 2)]),
            // The next one is still read.
            (
                "<sp:AlgorithmSuite>\n<sp:Basic256/>\n<sp:AlgorithmSuite>\n<sp:TripleDes/></sp:AlgorithmSuite>\n",
                vec![open("Basic256", 2), is("TripleDes", 4)],
            ),
            // `Basic256Sha256`, cut off, is not `Basic256`.
            ("<c>\n<message algorithmSuite=\"Basic256", vec![open("", 2)]),
            ("<c>\n<message algorithmSuite=", vec![open("", 2)]),
            ("<c>\n<message algorithmSuite", vec![open("", 2)]),
            ("<c>\n<message algorithmSuite\n= 'Basic256'", vec![is("Basic256", 2)]),
        ] {
            let (all, rules) = suites_of("policy.xml", text);
            assert_eq!(all, wanted, "{text}");
            let said = all.iter().any(|(_, _, open)| *open);
            assert_eq!(rules.contains(&"review/not-identified"), said, "{text}");
        }
        // Cut off at each place: the suite is named as it is, or it is said to
        // be open.
        let text = "<a>\n<sp:AlgorithmSuite >\n<!-- é <sp:TripleDes/> -->\n<sp:Basic256Sha256Rsa15 />\n</sp:AlgorithmSuite\n>";
        let from = text.find("Suite").unwrap() + 5;
        for end in (from..text.len()).filter(|end| text.is_char_boundary(*end)) {
            let (all, _) = suites_of("policy.xml", &text[..end]);
            assert_eq!(all.len(), 1, "{end}");
            assert!(
                all[0].2 && matches!(all[0].0.as_str(), "" | "Basic256Sha256Rsa15"),
                "{all:?}"
            );
        }
        assert_eq!(
            suites_of("policy.xml", text).0,
            [is("Basic256Sha256Rsa15", 4)]
        );
    }
}
