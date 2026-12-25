//! Results of network scanners: what a server accepts, as another tool saw
//! it.
//!
//! A scanner connects to servers, which this tool does not. Its result file
//! says which versions, cipher suites, groups and SSH algorithms a server
//! takes. Each service of a server becomes one entry, marked as reported by
//! that tool.

use super::{network, versions, xml, Ctx, FileView, Found, Result, Setting};
use crate::knowledge::tls_names::SuiteParts;
use crate::knowledge::{iana, names, ssh_names, tls_names};
use crate::model::{AlgorithmSpec, Family, HashAlg, Mode, ProtocolType};
use crate::parse::pem::find;
use crate::readers::tlsconf::Version;
use crate::readers::unread;
use serde_json::{Map, Value};
use std::collections::{BTreeSet, HashMap, HashSet};

/// What it looks for.
pub(in crate::readers) const ABOUT: &str = "Results of network scanners: nmap (-oX) with the \
     scripts ssl-enum-ciphers, sslv2, ssh2-enum-algos and ssh-hostkey, testssl.sh (JSON and CSV), \
     sslscan (--xml), SSLyze and ssh-audit (JSON)";

/// The largest JSON document that is taken apart.
const LARGEST_JSON: usize = 16 * 1024 * 1024;
/// The most services of one file.
const MOST_SERVICES: usize = 2_000;

/// What stays open about a server, beside a version that was not tested.
const BROKEN_OFF: &str = "the rest of the scan, which was broken off";
const NOT_SCANNED: &str = "everything, since the scanner did not get a result";
const DOUBTFUL: &str = "whether each answer is right, since the scanner had trouble to connect";
const GOOD_LEFT_OUT: &str = "what the scanner rates as good, which the file leaves out";
const LATER_VERSIONS: &str = "SSL 3.0 and all later versions, and their cipher suites";
const GROUPS: &str = "the groups of the key exchange";
const CIPHER_NAME: &str = "the name of a cipher suite that the server takes";
const GROUP_SIZE: &str = "the size of the Diffie-Hellman group";
const CERTIFICATE: &str = "the certificate";
const CERTIFICATE_KEY: &str = "the key of the certificate";
const CERTIFICATE_SIGNATURE: &str = "the signature of the certificate";
const SIGNATURES: &str = "a signature algorithm of the handshake";
const WEAK_NAMES: &str = "the names of the weak cipher suites that the scanner found";

/// The roles of the four lists of SSH, and the property of each.
#[derive(Clone, Copy, PartialEq, Eq)]
enum List {
    KeyExchange,
    HostKey,
    Cipher,
    Mac,
}

/// What a scanner says about one service of a server.
struct Service {
    setting: Setting,
    versions: Vec<Version>,
    /// What was taken already: a suite is named once for each version
    taken: BTreeSet<String>,
    groups: Vec<String>,
    /// The names in the lists of SSH
    lists: [Vec<String>; 4],
    /// What the scanner could not find out, or what its result leaves out
    open: Vec<&'static str>,
    /// Whether every cipher suite that the scanner found is named
    every_suite: bool,
}

/// The words for a server: its address or name, and the port.
fn server(address: &str, port: &str) -> String {
    let fits = |text: &str, most: usize| {
        !text.is_empty()
            && text.len() <= most
            && text
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '-' | '_' | '%'))
    };
    let address = address.trim().trim_matches(['[', ']']);
    let address = if fits(address, 253) {
        address
    } else {
        "an address that is not stated"
    };
    if fits(port, 5) && port.bytes().all(|b| b.is_ascii_digit()) {
        format!("{address}, port {port}")
    } else {
        address.to_string()
    }
}

/// The number in front of the word `bits`, or the only number.
fn bits_in(text: &str) -> Option<u32> {
    text.split(|c: char| !c.is_ascii_digit())
        .find(|part| !part.is_empty())
        .and_then(|part| part.parse().ok())
        .filter(|bits| (128..=65_536).contains(bits))
}

/// A cipher of SSL 2.0, which is no suite of TLS: its name in the draft of SSL
/// 2.0 (appendix C.4), and its parts. The key is sent under the RSA key of the
/// server (section 5.5.2), and the MAC is a hash over a secret and the data,
/// no HMAC (section 4.1.1). nmap begins the names in another way, and up to
/// version 6.47 it wrote one name for both kinds of RC2. RC4 with 64 bits is
/// an addition of SSLeay.
fn of_ssl2(name: &str) -> Option<(String, SuiteParts)> {
    let name = name
        .strip_prefix("SSL_CK_")
        .or_else(|| name.strip_prefix("SSL2_"))?
        .replace("RC2_CBC_128_CBC", "RC2_128_CBC");
    let (cipher, hash) = name.split_once("_WITH_")?;
    let hash = match hash {
        "MD5" => HashAlg::Md5,
        "SHA" => HashAlg::Sha1,
        _ => return None,
    };
    let of = AlgorithmSpec::new;
    let cipher = match cipher {
        "RC4_128" => Some(of(Family::Rc4).bits(128)),
        "RC4_128_EXPORT40" => Some(of(Family::Rc4).bits(40)),
        "RC4_64" => Some(of(Family::Rc4).bits(64)),
        "RC2_128_CBC" => Some(of(Family::Rc2).bits(128).mode(Mode::Cbc)),
        "RC2_128_CBC_EXPORT40" => Some(of(Family::Rc2).bits(40).mode(Mode::Cbc)),
        "IDEA_128_CBC" => Some(of(Family::Idea).mode(Mode::Cbc)),
        "DES_64_CBC" => Some(of(Family::Des).mode(Mode::Cbc)),
        "DES_192_EDE3_CBC" => Some(of(Family::TripleDes).bits(168).mode(Mode::Cbc)),
        "NULL" => None,
        _ => return None,
    };
    let rsa = tls_names::suite_parts("TLS_RSA_WITH_RC4_128_MD5")?;
    let parts = SuiteParts {
        null_cipher: cipher.is_none(),
        export: name.contains("EXPORT40"),
        cipher,
        mac: Some(hash.spec()),
        ..rsa
    };
    Some((format!("SSL_CK_{name}"), parts))
}

/// The ciphers of SSL 2.0: the number (appendix C.4 of the draft), the name of
/// OpenSSL, and the name in the draft (`etc/cipher-mapping.txt` of testssl.sh
/// has the three side by side). OpenSSL gave some of its names twice:
/// `RC4-MD5` is also a suite of TLS.
const OF_SSL2: [(&str, &str, &str); 10] = [
    ("010080", "RC4-MD5", "SSL_CK_RC4_128_WITH_MD5"),
    ("020080", "EXP-RC4-MD5", "SSL_CK_RC4_128_EXPORT40_WITH_MD5"),
    ("030080", "RC2-CBC-MD5", "SSL_CK_RC2_128_CBC_WITH_MD5"),
    (
        "040080",
        "EXP-RC2-CBC-MD5",
        "SSL_CK_RC2_128_CBC_EXPORT40_WITH_MD5",
    ),
    ("050080", "IDEA-CBC-MD5", "SSL_CK_IDEA_128_CBC_WITH_MD5"),
    ("060040", "DES-CBC-MD5", "SSL_CK_DES_64_CBC_WITH_MD5"),
    ("060140", "DES-CBC-SHA", "SSL_CK_DES_64_CBC_WITH_SHA"),
    ("0700c0", "DES-CBC3-MD5", "SSL_CK_DES_192_EDE3_CBC_WITH_MD5"),
    ("0701c0", "DES-CBC3-SHA", "SSL_CK_DES_192_EDE3_CBC_WITH_SHA"),
    ("080080", "RC4-64-MD5", "SSL_CK_RC4_64_WITH_MD5"),
];

/// The name in the draft for the number or the OpenSSL name of a cipher of
/// SSL 2.0. Any other word stays as it is.
fn name_of_ssl2(word: &str) -> &str {
    OF_SSL2
        .iter()
        .find(|(number, openssl, _)| *number == word || *openssl == word)
        .map_or(word, |(_, _, name)| name)
}

impl Service {
    fn tls(tool: &'static str, server: String, line: u32) -> Self {
        Self::new(tool, "TLS", ProtocolType::Tls, server, line)
    }

    fn ssh(tool: &'static str, server: String, line: u32) -> Self {
        Self::new(tool, "SSH", ProtocolType::Ssh, server, line)
    }

    fn new(
        tool: &'static str,
        label: &'static str,
        kind: ProtocolType,
        server: String,
        line: u32,
    ) -> Self {
        let mut setting = Setting::new(label, kind, line);
        setting.seen(server, tool);
        Self {
            setting,
            versions: Vec::new(),
            taken: BTreeSet::new(),
            groups: Vec::new(),
            lists: Default::default(),
            open: Vec::new(),
            every_suite: false,
        }
    }

    fn is_empty(&self) -> bool {
        self.versions.is_empty() && self.taken.is_empty()
    }

    /// Something that the scanner could not find out about this server, or
    /// that its result leaves out.
    fn open(&mut self, what: &'static str) {
        if !self.open.contains(&what) {
            self.open.push(what);
        }
    }

    /// A version of which it is not known whether the server takes it.
    fn open_version(&mut self, word: &str) {
        if let Some(version) = Version::parse(word) {
            self.open(version.label());
        }
    }

    /// A version that the server refuses. A second scan in the same file can
    /// answer what the first one left open.
    fn refused_version(&mut self, word: &str) {
        if let Some(version) = Version::parse(word) {
            self.open.retain(|what| *what != version.label());
        }
    }

    fn version(&mut self, word: &str) {
        match Version::parse(word) {
            Some(version) if !self.versions.contains(&version) => self.versions.push(version),
            Some(_) => {}
            None => self.setting.unknown("tls.versions.notRecognised"),
        }
    }

    fn suite(&mut self, line: u32, name: &str) {
        // nmap writes the suites of TLS 1.3 as if they had a key exchange.
        let name = name.trim().replace("TLS_AKE_WITH_", "TLS_");
        if name.is_empty() {
            return;
        }
        let known = of_ssl2(&name).or_else(|| {
            let (standard, parts) = tls_names::suite(&name)?;
            Some((standard.unwrap_or(&name).to_string(), parts))
        });
        // One suite has several names, and each counts as the same one.
        let kept = known.as_ref().map_or(&name, |(name, _)| name);
        if !self.taken.insert(format!("suite {kept}")) {
            return;
        }
        match known {
            Some((name, parts)) => self.setting.suite_of(line, &name, &parts),
            None => self.setting.unknown("tls.cipherSuites.notRecognised"),
        }
    }

    /// A kind of cipher suite that the scanner found, without its name.
    fn permits(&mut self, property: &'static str) {
        self.setting.note(property, "the scanner found one of them");
        self.taken.insert(format!("permits {property}"));
    }

    /// A signature that the server takes in a handshake. testssl.sh has names
    /// of its own for some (`sigalgs_strings`). With brainpool each hash has
    /// one curve (RFC 8734, section 4).
    fn signature(&mut self, line: u32, name: &str) {
        let name = name.trim().to_ascii_lowercase();
        let known = match name.as_str() {
            "sm2+sm3" => "sm2sig_sm3".to_string(),
            "ecdsa-brainpool+sha256" => "ecdsa_brainpoolp256r1tls13_sha256".to_string(),
            "ecdsa-brainpool+sha384" => "ecdsa_brainpoolp384r1tls13_sha384".to_string(),
            "ecdsa-brainpool+sha512" => "ecdsa_brainpoolp512r1tls13_sha512".to_string(),
            _ => name
                .replace("rsa-pss-rsae+", "rsa-pss+")
                .replace("rsa-pss-pss+", "rsa-pss+")
                .replace("ml-dsa-", "mldsa"),
        };
        if known.is_empty() || !self.taken.insert(format!("scheme {known}")) {
            return;
        }
        match tls_names::signature_scheme(&known) {
            Some(spec) => self.setting.algorithm(line, "signature", spec),
            None => self.open(SIGNATURES),
        }
    }

    /// A group of the key exchange by its name.
    fn group(&mut self, line: u32, name: &str) {
        let name = name.trim();
        let known = name.strip_prefix("ecdh_").unwrap_or(name);
        let known = match known {
            "25519" => "x25519",
            "448" => "x448",
            other => other,
        };
        if known.is_empty() || !self.taken.insert(format!("group {known}")) {
            return;
        }
        match tls_names::group(known) {
            Some(spec) => {
                self.setting.algorithm(line, "keyExchange", spec);
                self.groups.push(known.to_string());
            }
            None => self.setting.unknown("tls.groups.notRecognised"),
        }
    }

    /// An algorithm that a scanner gives by its family and a size.
    fn sized(&mut self, line: u32, role: &'static str, family: Family, bits: u32) {
        if self.taken.insert(format!("{role} {family:?} {bits}")) {
            self.setting
                .algorithm(line, role, AlgorithmSpec::new(family).bits(bits));
        }
    }

    /// The key of the certificate: the kind of key and its size. A size of
    /// 256 bits is no curve: P-256 has it, and so has brainpoolP256r1.
    /// sslscan gives no size for DSA.
    fn certificate_key(&mut self, line: u32, kind: &str, size: &str) {
        let family = match kind.to_ascii_uppercase().as_str() {
            "RSA" => Family::Rsa,
            "DSA" => Family::Dsa,
            "DH" => Family::Dh,
            "EC" | "ECDSA" => Family::Ecdsa,
            _ => {
                self.open(CERTIFICATE_KEY);
                return;
            }
        };
        match bits_in(size) {
            Some(bits) => self.sized(line, "certificate", family, bits),
            None => self.certificate(line, AlgorithmSpec::new(family)),
        }
    }

    /// The key of the certificate by the name of its algorithm.
    fn certificate_name(&mut self, line: u32, name: &str) {
        match names::parse(name.trim()) {
            Some(spec) => self.certificate(line, spec),
            None => self.open(CERTIFICATE_KEY),
        }
    }

    fn certificate(&mut self, line: u32, spec: AlgorithmSpec) {
        if self.taken.insert(format!("certificate {}", spec.name())) {
            self.setting.algorithm(line, "certificate", spec);
        }
    }

    /// The key of the certificate by the name of its curve.
    fn certificate_curve(&mut self, line: u32, curve: &str) {
        let spec = names::parse(&format!("ECDSA-{}", curve.trim()))
            .filter(|spec| spec.family == Family::Ecdsa)
            .unwrap_or_else(|| AlgorithmSpec::new(Family::Ecdsa));
        self.certificate(line, spec);
    }

    /// What a scanner says about the machine or the program behind a port.
    /// The words are not ours, so only short and plain ones are repeated.
    fn fact(&mut self, name: &'static str, value: &str) {
        let value = value.trim();
        let plain = |c: char| c.is_ascii_alphanumeric() || " ._-+/:()~,*%".contains(c);
        if value.is_empty() {
            return;
        }
        if value.len() <= 256 && value.chars().all(plain) {
            self.setting.note(name, value);
        } else {
            self.setting
                .note(name, "stated in a form that is not repeated here");
        }
    }

    /// The signature of the certificate by its name.
    fn certificate_signature(&mut self, line: u32, name: &str) {
        let Some(spec) = names::parse(name) else {
            self.open(CERTIFICATE_SIGNATURE);
            return;
        };
        if self.taken.insert(format!("signature {name}")) {
            self.setting.algorithm(line, "certificateSignature", spec);
        }
    }

    /// A name in one of the lists of SSH.
    fn ssh_name(&mut self, line: u32, list: List, name: &str, bits: Option<u32>) {
        let name = name.trim();
        let mark = format!("{} {name} {bits:?}", list as usize);
        if name.is_empty() || ssh_names::is_kex_marker(name) || !self.taken.insert(mark) {
            return;
        }
        let (role, unknown, spec) = match list {
            List::KeyExchange => ("keyExchange", "ssh.kex.notRecognised", ssh_names::kex(name)),
            List::HostKey => (
                "hostKey",
                "ssh.hostKey.notRecognised",
                ssh_names::key_algorithm(name),
            ),
            List::Cipher => (
                "encryption",
                "ssh.ciphers.notRecognised",
                ssh_names::cipher(name),
            ),
            List::Mac => ("mac", "ssh.macs.notRecognised", ssh_names::mac(name)),
        };
        // A connection can go without the two of them.
        if name == "none" {
            if list == List::Cipher {
                self.setting.note(
                    "protocol.noEncryption",
                    "the server takes a connection without encryption",
                );
            }
            return;
        }
        let Some(spec) = spec else {
            self.setting.unknown(unknown);
            return;
        };
        let spec = match (spec.family, spec.key_bits, bits) {
            (Family::Rsa | Family::Dsa, None, Some(bits)) => spec.bits(bits),
            _ => spec,
        };
        self.setting.algorithm(line, role, spec);
        let old = ssh_names::kex_with_sha1(name).filter(|_| list == List::KeyExchange);
        if let Some(hash) = old {
            self.setting.algorithm(line, role, hash);
        }
        if let Some(names) = self.lists.get_mut(list as usize) {
            if !names.iter().any(|known| known == name) {
                names.push(name.to_string());
            }
        }
    }

    fn emit(mut self, rel: &str, out: &mut Found) {
        // Another row, or a second scan in the same file, can answer what one
        // left open.
        let known: Vec<&str> = self.versions.iter().map(|v| v.label()).collect();
        let sized = self
            .taken
            .iter()
            .any(|key| key.starts_with("keyExchange Dh"));
        self.open.retain(|what| match *what {
            WEAK_NAMES => !self.every_suite,
            GROUP_SIZE => !sized,
            what => !known.contains(&what),
        });
        // Said also for a server without an entry.
        out.partly_read |= !self.open.is_empty();
        if self.is_empty() {
            return;
        }
        if !self.open.is_empty() {
            self.setting.note("server.notKnown", self.open.join("; "));
        }
        if !self.versions.is_empty() {
            let list: Vec<&str> = self.versions.iter().map(|v| v.label()).collect();
            // The labels of versions have a space in them.
            let list: String = list.join("|").replace(' ', "v");
            versions(&mut self.setting, &list);
        }
        if !self.groups.is_empty() {
            self.setting.note("tls.groups", self.groups.join(", "));
        }
        // `none` as the MAC counts with a cipher that needs one.
        let without = format!("{} none None", List::Mac as usize);
        let needs_one = self
            .lists
            .get(List::Cipher as usize)
            .is_some_and(|names| names.iter().any(|name| !ssh_names::protects_itself(name)));
        if needs_one && self.taken.contains(&without) {
            self.setting.note(
                "protocol.noIntegrity",
                "the server takes a connection without a MAC",
            );
        }
        for (names, property) in
            self.lists
                .iter()
                .zip(["ssh.kex", "ssh.hostKey", "ssh.ciphers", "ssh.macs"])
        {
            if !names.is_empty() {
                self.setting.note(property, names.join(", "));
            }
        }
        self.setting.emit(rel, out);
    }
}

pub(in crate::readers) fn read(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    // The first bytes say which one it is, before anything is read.
    let head = view.head().trim_ascii_start();
    let json = head.starts_with(b"{") || head.starts_with(b"[");
    let csv = head.starts_with(b"\"id\",\"fqdn/ip\",\"port\",\"severity\",\"finding\"");
    if !json && !csv && !head.starts_with(b"<") {
        return Ok(());
    }
    let rel = view.rel().to_string();
    let words: &[&str] = &[
        "<nmaprun",
        "<ssltest",
        "\"fqdn/ip\"",
        "\"finding\"",
        "\"scanresult\"",
        "\"server_scan_results\"",
        "\"kex\"",
    ];
    let Some(data) = network::text(view, cx, words, out)? else {
        return Ok(());
    };
    // Whether nothing but refusals names cryptography in the file.
    let mut others_name_none = false;
    let services = if csv {
        // A table is not looked through for names that no reader took.
        testssl(csv_rows(data, out), out)
    } else if json {
        if !network::mentions(data, words) {
            return Ok(());
        }
        if data.len() > LARGEST_JSON {
            out.partly_read = true;
            return Ok(());
        }
        let (values, whole) = json_values(data);
        let services = from_json(data, &values, out);
        // Also where the servers in it have refused all so far, or where a row
        // stands alone because its server is cut off.
        let a_row = |value: &Value| value.get("finding").is_some();
        out.partly_read |= !whole && (!services.is_empty() || values.iter().any(a_row));
        if whole && !services.is_empty() && services.iter().all(Service::is_empty) {
            let others: Vec<Value> = values.iter().filter_map(without_refusals).collect();
            others_name_none = !unread::json_names_some(&Value::Array(others).to_string());
        }
        services
    } else if data.contains("<nmaprun") {
        let services = nmap(data, out);
        if services.iter().all(Service::is_empty) {
            others_name_none =
                nmap_without_refusals(data).is_some_and(|others| !unread::xml_names_some(&others));
        }
        services
    } else if data.contains("<ssltest") {
        let services = sslscan(data, out);
        others_name_none = services.iter().all(Service::is_empty) && sslscan_tests_alone(data);
        services
    } else {
        return Ok(());
    };
    for service in services {
        service.emit(&rel, out);
    }
    // A server that refused all it was asked for gives no entry. The file was
    // understood all the same, unless something was left open.
    out.answers_read = others_name_none && !out.partly_read;
    Ok(())
}

/// Whether a scanner says that the server refused something, in whichever
/// letters and at whichever place of its sentence.
fn says_no(text: &str) -> bool {
    let words: Vec<&str> = text.split_whitespace().collect();
    let text = words.join(" ").to_ascii_lowercase();
    [
        "not a/v",
        "not offered",
        "not supported",
        "not available",
        "not accepted",
        "unsupported",
        "unavailable",
    ]
    .iter()
    .any(|no| text.contains(no))
}

// nmap.

fn nmap(data: &str, out: &mut Found) -> Vec<Service> {
    let mut services = Vec::new();
    let data = &without_xml_comments(data);
    // Host by host: a scan that was broken off, or one of very many hosts,
    // is read all the same.
    let mut from = 0;
    let mut line = 1u32;
    out.partly_read |= !nmap_ended(data);
    while let Some(start) = next_host(data, from) {
        line = line.saturating_add(lines_in(data, from, start));
        let length = data.get(start..).and_then(|rest| rest.find("</host>"));
        let Some(length) = length.filter(|_| services.len() < MOST_SERVICES) else {
            out.partly_read = true;
            break;
        };
        let end = start + length + "</host>".len();
        for host in xml::roots(data.get(start..end).unwrap_or_default(), out) {
            // nmap gave this host up (`--host-timeout`).
            out.partly_read |= host.attr("timedout") == Some("true");
            nmap_host(&host, line - 1, &mut services);
        }
        line = line.saturating_add(lines_in(data, start, end));
        from = end;
    }
    services
}

/// The text with its comments taken out and their line ends kept, so that a
/// host or an end of the scan in a comment does not count. Elsewhere `<` is
/// written `&lt;`, so these signs always begin one. One without an end goes on
/// to the end of the file.
fn without_xml_comments(data: &str) -> String {
    let mut out = String::with_capacity(data.len());
    let mut rest = data;
    while let Some((before, comment)) = rest.split_once("<!--") {
        out.push_str(before);
        let (inside, behind) = comment.split_once("-->").unwrap_or((comment, ""));
        out.extend(inside.chars().filter(|sign| *sign == '\n'));
        rest = behind;
    }
    out.push_str(rest);
    out
}

/// Whether each scan in the file came to its end. `runstats` is the last part
/// of the document type (`nmap.dtd` of nmap 7.92), and `finished` in it says
/// how the scan ended. A scan that was stopped has neither.
fn nmap_ended(data: &str) -> bool {
    let end = "</runstats>";
    data.split("<nmaprun").skip(1).all(|run| {
        run.rfind("<runstats")
            .and_then(|at| run.get(at..))
            .and_then(|rest| rest.get(..rest.find(end)? + end.len()))
            .and_then(xml::parse)
            .is_some_and(|parts| {
                parts
                    .iter()
                    .filter_map(|stats| stats.child("finished"))
                    .any(|finished| finished.attr("exit") != Some("error"))
            })
    })
}

/// Where the next element `host` begins. Its attributes may all be missing
/// (`nmap.dtd`), and `hostnames` and `hosthint` are other elements.
fn next_host(data: &str, from: usize) -> Option<usize> {
    let rest = data.get(from..)?;
    rest.match_indices("<host")
        .find(|(at, name)| {
            matches!(
                rest.as_bytes().get(at + name.len()),
                Some(b' ' | b'>' | b'\t' | b'\r' | b'\n')
            )
        })
        .map(|(at, _)| from + at)
}

fn lines_in(data: &str, from: usize, to: usize) -> u32 {
    let part = data.get(from..to).unwrap_or_default();
    u32::try_from(part.bytes().filter(|b| *b == b'\n').count()).unwrap_or(u32::MAX)
}

/// The text of the element with this key.
fn keyed<'a>(table: &xml::Element<'a>, key: &str) -> Option<&'a str> {
    table
        .children
        .iter()
        .find(|e| e.name == "elem" && e.attr("key") == Some(key))
        .map(|e| e.text)
}

fn table<'t, 'a>(from: &'t xml::Element<'a>, key: &str) -> Option<&'t xml::Element<'a>> {
    from.children
        .iter()
        .find(|e| e.name == "table" && e.attr("key") == Some(key))
}

/// The texts of these elements below another one, each once.
fn texts<'t>(from: &'t xml::Element<'_>, name: &str) -> Vec<&'t str> {
    let mut texts: Vec<&str> = Vec::new();
    for child in from.children.iter().filter(|e| e.name == name) {
        if texts.len() < 8 && !child.text.trim().is_empty() && !texts.contains(&child.text) {
            texts.push(child.text);
        }
    }
    texts
}

/// What nmap says about the machine and about the program behind a port:
/// `hostname`, `service` and `osmatch` of its document type
/// (<https://nmap.org/book/nmap-dtd.html>). The system is a guess of nmap,
/// with a number for how sure it is.
fn nmap_facts(host: &xml::Element<'_>, port: &xml::Element<'_>, to: &mut Service) {
    if let Some(names) = host.child("hostnames") {
        let mut known: Vec<&str> = Vec::new();
        for name in names.children.iter().filter_map(|e| e.attr("name")) {
            if known.len() < 8 && !known.contains(&name) {
                known.push(name);
            }
        }
        to.fact("server.hostName", &known.join(", "));
    }
    if let Some(service) = port.child("service") {
        to.fact(
            "server.product",
            service.attr("product").unwrap_or_default(),
        );
        to.fact(
            "server.version",
            service.attr("version").unwrap_or_default(),
        );
        to.fact("server.cpe", &texts(service, "cpe").join(", "));
    }
    let system = host.child("os").and_then(|os| os.child("osmatch"));
    if let Some(system) = system {
        to.fact("server.system", system.attr("name").unwrap_or_default());
        to.fact(
            "server.system.accuracy",
            system.attr("accuracy").unwrap_or_default(),
        );
        if let Some(class) = system.child("osclass") {
            to.fact("server.system.cpe", &texts(class, "cpe").join(", "));
        }
    }
}

fn nmap_host(host: &xml::Element<'_>, before: u32, services: &mut Vec<Service>) {
    let address = host
        .children
        .iter()
        .filter(|e| e.name == "address")
        .find(|e| e.attr("addrtype") != Some("mac"))
        .and_then(|e| e.attr("addr"))
        .unwrap_or_default();
    let Some(ports) = host.child("ports") else {
        return;
    };
    for port in ports.children.iter().filter(|e| e.name == "port") {
        let place = server(address, port.attr("portid").unwrap_or_default());
        let mut tls = Service::tls("nmap", place.clone(), before + port.line);
        let mut ssh = Service::ssh("nmap", place, before + port.line);
        for script in port.children.iter().filter(|e| e.name == "script") {
            // A script that failed says "ERROR: Script execution failed (use -d
            // to debug)" (`nse_main.lua`). Up to nmap 6.0 a script wrote its
            // answer as a text alone, which is read for `sslv2` only.
            let output = script.attr("output").unwrap_or_default().trim_start();
            let text = script.children.is_empty() && !output.is_empty();
            if output.starts_with("ERROR: ") || (text && script.attr("id") != Some("sslv2")) {
                match script.attr("id") {
                    Some("ssl-enum-ciphers") => tls.open(LATER_VERSIONS),
                    Some("sslv2" | "sslv2-drown") => tls.open_version("SSLv2"),
                    Some("ssh2-enum-algos") => ssh.open("the lists of algorithms"),
                    Some("ssh-hostkey") => ssh.open("the host keys"),
                    _ => {}
                }
                continue;
            }
            match script.attr("id") {
                Some("ssl-enum-ciphers") => {
                    for version in script.children.iter().filter(|e| e.name == "table") {
                        nmap_ciphers(version, before, &mut tls);
                    }
                }
                Some(id @ ("sslv2" | "sslv2-drown")) => {
                    let takes = match id {
                        "sslv2" => takes_ssl2(script),
                        _ => drown_takes_ssl2(script),
                    };
                    match takes {
                        Some(true) => tls.version("SSLv2"),
                        Some(false) => continue,
                        None => {
                            tls.open_version("SSLv2");
                            continue;
                        }
                    }
                    let list = |key| table(script, key).map_or(&[][..], |list| &list.children);
                    for (line, text) in list("ciphers")
                        .iter()
                        .chain(list("forced_ciphers"))
                        .map(|cipher| (cipher.line, cipher.text))
                        .chain([(script.line, output)])
                    {
                        // The list says `none` for a server without a cipher,
                        // and up to nmap 6.0 all of it stands in one text.
                        let word = |c: char| c == '_' || c.is_ascii_alphanumeric();
                        for name in text.split(|c| !word(c)).filter(|w| w.starts_with("SSL2_")) {
                            tls.suite(before + line, name);
                        }
                    }
                }
                Some("ssh2-enum-algos") => {
                    for (key, list) in [
                        ("kex_algorithms", List::KeyExchange),
                        ("server_host_key_algorithms", List::HostKey),
                        ("encryption_algorithms", List::Cipher),
                        ("mac_algorithms", List::Mac),
                    ] {
                        for name in table(script, key).iter().flat_map(|t| &t.children) {
                            ssh.ssh_name(before + name.line, list, name.text, None);
                        }
                    }
                }
                Some("ssh-hostkey") => {
                    for key in script.children.iter().filter(|e| e.name == "table") {
                        let bits = keyed(key, "bits").and_then(bits_in);
                        if let Some(name) = keyed(key, "type") {
                            ssh.ssh_name(before + key.line, List::HostKey, name, bits);
                        }
                    }
                }
                _ => {}
            }
        }
        for mut service in [tls, ssh] {
            // Most ports of a scan have neither of the two.
            if !service.is_empty() || !service.open.is_empty() {
                nmap_facts(host, port, &mut service);
                services.push(service);
            }
        }
    }
}

/// Whether the script `sslv2` found that the server takes SSL 2.0, and nothing
/// where its answer is not known. Only what it says counts, and not that it
/// ran: it writes `SSLv2 supported` as an element without a key, and up to
/// nmap 6.25 a sentence into `output`. No version of it has words for a server
/// that refuses: then it writes nothing. A file that says so in words is
/// believed, and one that says both leaves the answer open.
fn takes_ssl2(script: &xml::Element<'_>) -> Option<bool> {
    let said = script.attr("output").unwrap_or_default().trim_start();
    let mut elements = script
        .children
        .iter()
        .filter(|e| e.name == "elem" && e.attr("key").is_none());
    let yes = elements.clone().any(|e| e.text == "SSLv2 supported")
        || (script.children.is_empty()
            && [
                "server still supports SSLv2",
                "server supports SSLv2 protocol",
            ]
            .iter()
            .any(|sentence| said.starts_with(sentence)));
    let no = says_no(said) || elements.any(|e| says_no(e.text));
    (yes != no).then_some(yes)
}

/// The same for the script `sslv2-drown`. It lists the ciphers that the server
/// offers, and as `forced_ciphers` those that it takes without offering them.
/// With neither, its report on the weaknesses does not tell a server that
/// refuses SSL 2.0 from one that offers it without a cipher.
fn drown_takes_ssl2(script: &xml::Element<'_>) -> Option<bool> {
    ["ciphers", "forced_ciphers"]
        .iter()
        .filter_map(|key| table(script, key))
        .any(|list| !list.children.is_empty())
        .then_some(true)
}

/// A result of nmap without its command line, its comments and the scripts by
/// which a server refused something: what is left may name cryptography that
/// was not read. Nothing where a script of another name is about it, or where
/// the text is not whole. The answers of `sslv2` are all refusals here: one
/// that is not understood leaves the version open.
fn nmap_without_refusals(data: &str) -> Option<String> {
    let mut plain = String::with_capacity(data.len());
    let mut rest = data;
    while let Some((front, comment)) = rest.split_once("<!--") {
        plain.push_str(front);
        rest = comment.split_once("-->")?.1;
    }
    plain.push_str(rest);
    let mut others = String::with_capacity(plain.len());
    let mut rest = plain.as_str();
    while let Some(at) = rest
        .find("<nmaprun")
        .into_iter()
        .chain(rest.find("<script"))
        .min()
    {
        let (front, tag) = rest.split_at(at);
        others.push_str(front);
        let head = tag.get(..=tag.find('>')?)?;
        if head.starts_with("<nmaprun") {
            others.push_str("<nmaprun>");
            rest = tag.get(head.len()..)?;
            continue;
        }
        let end = "</script>";
        let length = if head.ends_with("/>") {
            head.len()
        } else {
            tag.find(end)? + end.len()
        };
        let (whole, after) = tag.split_at(length);
        let roots = xml::parse(whole)?;
        let script = roots.first()?;
        let id = script.attr("id")?;
        let refusal = match id {
            "sslv2" => true,
            "ssl-enum-ciphers" => script
                .children
                .iter()
                .filter(|e| e.name == "table")
                .all(|version| table(version, "ciphers").is_some()),
            _ => false,
        };
        if !refusal {
            if ["ssl", "tls", "ssh", "cipher", "crypt"]
                .iter()
                .any(|word| id.contains(word))
            {
                return None;
            }
            others.push_str(whole);
        }
        rest = after;
    }
    others.push_str(rest);
    Some(others)
}

/// The table of one version, which has the name of the version. In nmap 6.40
/// to 6.47 a version that the server refused has a table too, with an empty
/// list ("No supported ciphers found", `ssl-enum-ciphers.nse`).
fn nmap_ciphers(version: &xml::Element<'_>, before: u32, tls: &mut Service) {
    let Some(list) = table(version, "ciphers").filter(|list| !list.children.is_empty()) else {
        return;
    };
    tls.version(version.attr("key").unwrap_or_default());
    for cipher in &list.children {
        let line = before + cipher.line;
        if let Some(name) = keyed(cipher, "name") {
            tls.suite(line, name);
        }
        // `dh 2048`, `rsa 2048`, `secp256r1`, `ecdh_x25519`
        let exchange = keyed(cipher, "kex_info").unwrap_or_default();
        match exchange.split_once(' ') {
            Some(("dh", size)) => {
                if let Some(bits) = bits_in(size) {
                    tls.sized(line, "keyExchange", Family::Dh, bits);
                }
            }
            Some(("rsa", size)) => {
                if let Some(bits) = bits_in(size) {
                    tls.sized(line, "keyExchange", Family::Rsa, bits);
                }
            }
            _ => tls.group(line, exchange),
        }
    }
}

// sslscan.

fn sslscan(data: &str, out: &mut Found) -> Vec<Service> {
    let mut services = Vec::new();
    for document in xml::roots(data, out) {
        // An error between the tests belongs to a server that was not reached.
        out.partly_read |= document.name != "ssltest" && document.child("error").is_some();
        let tests = document.children.iter().chain([&document]);
        for test in tests.filter(|e| e.name == "ssltest") {
            let place = server(
                test.attr("host").unwrap_or_default(),
                test.attr("port").unwrap_or_default(),
            );
            let mut tls = Service::tls("sslscan", place, test.line);
            for item in &test.children {
                sslscan_item(item, &mut tls);
            }
            services.push(tls);
        }
    }
    services
}

/// Whether the tests of sslscan hold nothing but versions and cipher suites
/// that the server refused, and the switches of a connection.
fn sslscan_tests_alone(data: &str) -> bool {
    let known = |item: &xml::Element<'_>| match item.name {
        "protocol" => item.attr("enabled") == Some("0"),
        "cipher" => matches!(item.attr("status"), Some("rejected" | "failed")),
        name => matches!(
            name,
            "fallback" | "renegotiation" | "compression" | "heartbleed"
        ),
    };
    xml::roots(data, &mut Found::new()).iter().all(|document| {
        let tests = document.children.iter().chain([document]);
        tests
            .filter(|e| e.name == "ssltest")
            .all(|test| test.children.iter().all(known))
    })
}

fn sslscan_item(item: &xml::Element<'_>, tls: &mut Service) {
    let line = item.line;
    match item.name {
        // A test that fails has the answer of a server that refuses, so
        // `enabled="0"` behind an error proves nothing (`printf_error` in
        // `sslscan.c`). The two errors of the test for a renegotiation say
        // nothing about versions and ciphers.
        "error"
            if !matches!(
                item.text,
                "SSL_do_handshake() call failed" | "Failed to complete renegotiation"
            ) =>
        {
            tls.open(DOUBTFUL);
        }
        "protocol" if item.attr("enabled") == Some("1") => {
            let kind = item.attr("type").unwrap_or_default();
            tls.version(&format!(
                "{kind}v{}",
                item.attr("version").unwrap_or_default()
            ));
        }
        "cipher" if matches!(item.attr("status"), None | Some("accepted" | "preferred")) => {
            tls.suite(line, item.attr("cipher").unwrap_or_default());
            if let Some(curve) = item.attr("curve") {
                tls.group(line, curve);
            }
            if let Some(bits) = item.attr("dhebits").and_then(bits_in) {
                tls.sized(line, "keyExchange", Family::Dh, bits);
            }
        }
        "group" => {
            // The number is the one of the registry.
            let number = item
                .attr("id")
                .and_then(|id| id.strip_prefix("0x"))
                .and_then(|id| u16::from_str_radix(id, 16).ok());
            let name = iana::tls_groups()
                .find(|(n, ..)| Some(*n) == number)
                .map(|(_, name, _)| name);
            let written = item.attr("name").unwrap_or_default();
            tls.group(
                line,
                name.or_else(|| written.split(' ').next())
                    .unwrap_or_default(),
            );
        }
        // `--show-sigs`. A server that takes a number without a meaning too
        // has the name `ANY`, which is no algorithm.
        "connection-signature-algorithm" => {
            let name = item.attr("name").unwrap_or_default();
            if name != "ANY" {
                tls.signature(line, name);
            }
        }
        "certificates" => {
            for certificate in &item.children {
                if let Some(name) = certificate.child("signature-algorithm") {
                    tls.certificate_signature(name.line, name.text);
                }
                if let Some(key) = certificate.child("pk") {
                    // For an EC key the number is half the size of the key
                    // ("We divide by two to get the symmetric key strength
                    // equivalent", `sslscan.c`): only the curve counts.
                    match (key.attr("type").unwrap_or_default(), key.attr("curve_name")) {
                        ("EC", curve) => {
                            tls.certificate_curve(key.line, curve.unwrap_or_default());
                        }
                        (kind, _) => tls.certificate_key(
                            key.line,
                            kind,
                            key.attr("bits").unwrap_or_default(),
                        ),
                    }
                }
            }
        }
        _ => {}
    }
}

// testssl.sh.

/// What stands in the place of the time of a scan that was stopped.
const INTERRUPTED: &str = "Scan interrupted";

/// One line of the result: the server, the port, what was looked at, how the
/// scanner rates it, and what was found.
struct Row<'a> {
    line: u32,
    server: &'a str,
    port: &'a str,
    id: &'a str,
    severity: &'a str,
    finding: &'a str,
}

/// The rows of the form with commas. Each cell stands in quotes, and a finding
/// has neither quotes nor line ends in it (`fileout`). The line of headings
/// says how many cells a row has, so a row that is cut off shows. A file that
/// ends behind a whole row cannot show it: this form has no end of its own.
fn csv_rows<'a>(data: &'a str, out: &mut Found) -> Vec<Row<'a>> {
    let mut rows = Vec::new();
    let mut width = 0;
    for (index, line) in data.lines().enumerate() {
        let line = line.trim();
        let cells: Option<Vec<&str>> = line
            .strip_prefix('"')
            .and_then(|line| line.strip_suffix('"'))
            .map(|line| line.split("\",\"").collect());
        match cells.as_deref() {
            // Results that were joined have the headings more than once.
            Some(["id", "fqdn/ip", others @ ..]) => width = others.len() + 2,
            Some(cells @ [id, server, port, severity, finding, ..]) if cells.len() == width => {
                rows.push(Row {
                    line: u32::try_from(index + 1).unwrap_or(u32::MAX),
                    server,
                    port,
                    id,
                    severity,
                    finding,
                });
            }
            _ if line.is_empty() => {}
            _ => out.partly_read = true,
        }
    }
    // Headings alone say nothing about any server.
    out.partly_read |= rows.is_empty();
    rows
}

fn testssl(rows: Vec<Row<'_>>, out: &mut Found) -> Vec<Service> {
    let mut services: Vec<(&str, &str, Service)> = Vec::new();
    // How the rows of a server are rated: whether one is good or neutral, and
    // whether one is bad.
    let mut rated: Vec<(bool, bool)> = Vec::new();
    for row in rows {
        let known = services
            .iter()
            .rposition(|(server, port, _)| (*server, *port) == (row.server, row.port));
        let index = match known {
            Some(index) => index,
            None if services.len() < MOST_SERVICES => {
                // `name/address`
                let (name, address) = row.server.rsplit_once('/').unwrap_or(("", row.server));
                let mut service = Service::tls("testssl.sh", server(address, row.port), row.line);
                service.fact("server.hostName", name);
                services.push((row.server, row.port, service));
                rated.push((false, false));
                services.len() - 1
            }
            None => {
                out.partly_read = true;
                continue;
            }
        };
        if let (Some((_, _, service)), Some((good, bad))) =
            (services.get_mut(index), rated.get_mut(index))
        {
            *good |= matches!(row.severity, "OK" | "INFO");
            *bad |= matches!(row.severity, "LOW" | "MEDIUM" | "HIGH" | "CRITICAL");
            testssl_row(&row, service);
        }
    }
    services
        .into_iter()
        .zip(rated)
        .map(|((_, _, mut service), (good, bad))| {
            // `--severity` leaves out what is rated below a level, and at the
            // least all rows with OK and INFO (manual of testssl.sh). Every
            // other result has some.
            if bad && !good {
                service.open(GOOD_LEFT_OUT);
            }
            service
        })
        .collect()
}

fn testssl_row(row: &Row<'_>, tls: &mut Service) {
    let (line, finding) = (row.line, row.finding.trim());
    // "WARN is another level which translates to a client-side scanning error
    // or problem" (manual of testssl.sh).
    let failed = row.severity == "WARN";
    let vulnerable = finding.starts_with("VULNERABLE");
    // A server with two certificates has a number behind the name.
    let id = row.id.split(' ').next().unwrap_or_default();
    let (kind, _) = id.split_once('_').unwrap_or((id, ""));
    match id {
        "SSLv2" | "SSLv3" | "TLS1" | "TLS1_1" | "TLS1_2" | "TLS1_3" => {
            testssl_version(id, finding, tls);
        }
        // Results of a run that tests for known attacks alone.
        // A server that names no cipher of SSL 2.0 has `SSLv2 offered, but could
        // not detect a cipher` (`run_drown`).
        "DROWN" if finding.starts_with("VULNERABLE, SSLv2 offered") => tls.version("SSLv2"),
        "DROWN" if finding.starts_with("SSLv2 offered") => tls.version("SSLv2"),
        // `uses 64 bit block ciphers`, and behind it `for SSLv2 and above` or
        // `with SSLv2 only` (`run_sweet32`).
        "SWEET32" if finding.starts_with("uses 64 bit block ciphers") => {
            if finding.contains("SSLv2") {
                tls.version("SSLv2");
            }
            testssl_kind("cipherlist_3DES_IDEA", "offered", tls);
        }
        "POODLE_SSL" if vulnerable => tls.version("SSLv3"),
        "FREAK" | "LOGJAM" if vulnerable => tls.permits("tls.permits.export"),
        "cipherlist_NULL"
        | "cipherlist_aNULL"
        | "cipherlist_EXPORT"
        | "cipherlist_LOW"
        | "cipherlist_3DES_IDEA" => testssl_kind(id, finding, tls),
        "FS_KEMs" | "FS_ECDHE_curves" | "PFS_ECDHE_curves" if !finding.starts_with("No ") => {
            for word in finding.split_whitespace() {
                tls.group(line, word);
            }
        }
        "DH_groups" | "FS_DH_groups" => testssl_group(line, finding, tls),
        // `no DH EXPORT ciphers, no common prime but Unknown DH group (1024
        // bits) has only 1024 bits`, and the name of a common prime, `--` or
        // `no DH key detected with <= TLS 1.2` (`run_logjam`).
        "LOGJAM" if finding.contains(" has only ") => testssl_group(line, finding, tls),
        "LOGJAM-common_primes" if finding != "--" && !finding.starts_with("no DH key") => {
            testssl_group(line, finding, tls);
        }
        "FS_TLS12_sig_algs" | "FS_TLS13_sig_algs" => {
            for word in finding.split_whitespace() {
                tls.signature(line, word);
            }
        }
        "FS" | "PFS" if failed => tls.open(GROUPS),
        "RC4" if failed => tls.open("RC4"),
        "cert_keySize" => testssl_key(line, finding, tls),
        "cert_signatureAlgorithm" => {
            let words: Vec<&str> = finding.split_whitespace().collect();
            let name = match words.as_slice() {
                // `SHA256 with RSA`, `ECDSA with SHA256`
                [hash, "with", key] if hash.starts_with("SHA") => format!("{hash}with{key}"),
                [key, "with", hash] => format!("{hash}with{key}"),
                // Stands for each name that begins with it (`md5*`), and
                // OpenSSL has such names for RSA only.
                [hash @ ("MD2" | "MD4" | "MD5")] => format!("{hash}withRSA"),
                _ => finding.to_string(),
            };
            tls.certificate_signature(line, &name);
        }
        "host_certificate_Problem" if failed => tls.open(CERTIFICATE),
        "scanProblem" if row.severity == "FATAL" => tls.open(BROKEN_OFF),
        "scanProblem" if finding.contains("server defaults") => tls.open(CERTIFICATE),
        "scanTime" if finding.starts_with(INTERRUPTED) => tls.open(BROKEN_OFF),
        // "The results might look ok but they could be nonsense"
        // (`determine_optimal_proto`)
        "optimal_proto" if failed => tls.open(DOUBTFUL),
        // The line `Server` of an answer over HTTP.
        "banner_server" if !finding.starts_with("No ") => tls.fact("server.product", finding),
        _ if id.starts_with("cipher-") || id.starts_with("cipher_x") => {
            testssl_cipher(line, finding, tls);
        }
        // The same ciphers as one list, in results of single tests.
        _ if matches!(kind, "cipherorder" | "supportedciphers") => {
            let old = id.ends_with("_SSLv2");
            for word in finding.split_whitespace() {
                tls.suite(line, if old { name_of_ssl2(word) } else { word });
                tls.every_suite = true;
            }
        }
        // Lists of some ciphers, with other words between them.
        "FS_ciphers" | "PFS_ciphers" | "RC4" | "BEAST_CBC_TLS1" | "BEAST_CBC_SSL3" => {
            for word in finding.split_whitespace() {
                if tls_names::suite(word).is_some() {
                    tls.suite(line, word);
                }
            }
        }
        _ => {}
    }
}

/// The row of a version: a yes, a no, or neither. A no can hold more words
/// (`not offered, and downgraded to ...`, `TLSv1.1 is not offered, and ...`),
/// and a server that answers with another version refuses this one as well.
/// `vulnerable with 7 ciphers` is the answer of a server with SSL 2.0. Any
/// other text says why the test has no result (`not tested due to lack of
/// local support`, `unexpected results`, `strange, server 0305`).
fn testssl_version(id: &str, finding: &str, tls: &mut Service) {
    let begins = |texts: &[&str]| texts.iter().any(|text| finding.starts_with(text));
    if begins(&["offered", "supported but", "vulnerable with"]) {
        tls.version(id);
    } else if finding.contains("not offered")
        || begins(&["connection failed rather than", "server responded with"])
    {
        tls.refused_version(id);
    } else {
        tls.open_version(id);
    }
}

/// The row of a kind of cipher suite.
fn testssl_kind(id: &str, finding: &str, tls: &mut Service) {
    let (property, what) = match id {
        "cipherlist_NULL" => (Some("tls.permits.null"), "cipher suites without encryption"),
        "cipherlist_aNULL" => (
            Some("tls.permits.anonymous"),
            "cipher suites without authentication",
        ),
        "cipherlist_EXPORT" => (Some("tls.permits.export"), "export cipher suites"),
        _ => (None, "weak cipher suites"),
    };
    match property {
        _ if finding.starts_with("not offered") => {}
        Some(property) if finding.starts_with("offered") => tls.permits(property),
        None if finding.starts_with("offered") => {
            tls.open(WEAK_NAMES);
            tls.taken.insert("permits weak".to_string());
        }
        _ => tls.open(what),
    }
}

/// The row of the Diffie-Hellman groups: the names of RFC 7919 one behind
/// another, or one other group: `RFC3526/Oakley Group 14`, `nginx/1024-bit MODP
/// group with safe prime modulus`, `Unknown DH group (1024 bits)`. Some names
/// say no size, as `Postfix` (`get_common_prime`, `etc/common-primes.txt`).
fn testssl_group(line: u32, finding: &str, tls: &mut Service) {
    let mut named = false;
    for word in finding.split([' ', '/']) {
        if word.starts_with("ffdhe") {
            tls.group(line, word);
            named = true;
        }
    }
    if named {
        return;
    }
    let oakley = finding
        .split_once("Oakley Group ")
        .and_then(|(_, number)| names::parse(&format!("DH Group {number}")));
    if let Some(spec) = oakley {
        if tls.taken.insert(format!("keyExchange Dh {}", spec.name())) {
            tls.setting.algorithm(line, "keyExchange", spec);
        }
        return;
    }
    let size = finding
        .split_once("-bit ")
        .or_else(|| finding.split_once(" bits"))
        .and_then(|(front, _)| front.rsplit(|c: char| !c.is_ascii_digit()).next())
        .and_then(bits_in);
    match size {
        Some(bits) => tls.sized(line, "keyExchange", Family::Dh, bits),
        None => tls.open(GROUP_SIZE),
    }
}

/// The key of the certificate: `RSA 2048 bits`, `EC 256 bits`, in later
/// versions with the curve behind it (`EC 256 bits (curve P-256)`), `EdDSA
/// Ed25519`, `ML-DSA ML-DSA-65`, and `Server keys 256 bits, unknown public key
/// algorithm ...` for all others.
fn testssl_key(line: u32, finding: &str, tls: &mut Service) {
    let curve = finding
        .split_once("(curve ")
        .and_then(|(_, rest)| rest.split_once(')'));
    let other = finding.split_once("unknown public key algorithm ");
    match (finding.split_once(' '), curve, other) {
        (_, _, Some((_, name))) => tls.certificate_name(line, name),
        (Some(("EC", _)), Some((curve, _)), _) => tls.certificate_curve(line, curve),
        (Some(("EdDSA" | "ML-DSA", name)), ..) => tls.certificate_name(line, name),
        (Some((kind, size)), ..) => tls.certificate_key(line, kind, size),
        (None, ..) => tls.open(CERTIFICATE_KEY),
    }
}

/// The row of one cipher: `TLSv1.2  xc030  ECDHE-RSA-AES256-GCM-SHA384
/// ECDH 253  AESGCM  256  TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384` (`neat_list`
/// in `testssl.sh`). With `--show-each` every cipher that was tried has a row,
/// and its end says what came of it: `available`, or `not a/v` for a cipher
/// that the server refused.
fn testssl_cipher(line: u32, finding: &str, tls: &mut Service) {
    if says_no(finding) {
        return;
    }
    let row = finding.strip_suffix("available").unwrap_or(finding);
    let words: Vec<&str> = row.split_whitespace().collect();
    // The version in front is missing in the rows of `--each-cipher`, and the
    // registered name at the end with `--mapping no-iana`: the place of the
    // others follows from the number of the cipher.
    let number = |word: &&str| {
        word.strip_prefix('x')
            .is_some_and(|n| n.len() >= 2 && n.bytes().all(|b| b.is_ascii_hexdigit()))
    };
    let placed = words.iter().take(2).position(number);
    let at = placed.unwrap_or(1);
    let old = words
        .get(at)
        .and_then(|word| word.strip_prefix('x'))
        .filter(|number| number.len() == 6);
    // The number of a cipher of SSL 2.0 has three bytes, and its name can be
    // that of a suite of TLS as well.
    let name = match old {
        Some(number) => Some(name_of_ssl2(number).to_string()),
        None => {
            let known = |name: &&str| tls_names::suite(name).is_some();
            let second = placed.and_then(|at| words.get(at + 1).copied());
            // Any other order of the words, with or without brackets. A word
            // such as `NULL` alone is no name of a suite.
            let bare = |word: &&'_ str| {
                word.trim_matches(|c: char| !c.is_ascii_alphanumeric())
                    .to_string()
            };
            let somewhere = || {
                words
                    .iter()
                    .map(bare)
                    .find(|word| word.contains(['_', '-']) && known(&word.as_str()))
            };
            words
                .last()
                .copied()
                .filter(known)
                .or_else(|| second.filter(known))
                .map(str::to_string)
                .or_else(somewhere)
                .or_else(|| second.map(str::to_string))
        }
    };
    match name {
        Some(name) => {
            tls.suite(line, &name);
            tls.every_suite = true;
        }
        None => tls.open(CIPHER_NAME),
    }
    if let (Some(&"DH"), Some(size)) = (words.get(at + 2), words.get(at + 3)) {
        if let Some(bits) = bits_in(size) {
            tls.sized(line, "keyExchange", Family::Dh, bits);
        }
    }
}

// JSON of testssl.sh, SSLyze and ssh-audit.

/// A value of a result in JSON without the command line and without all that a
/// server refused: what is left may name cryptography that was not read. An
/// answer that is not understood is left open by the reader, so a row about a
/// version, a kind of cipher suite or one cipher is a refusal here.
fn without_refusals(value: &Value) -> Option<Value> {
    match value {
        Value::Array(values) => Some(Value::Array(
            values.iter().filter_map(without_refusals).collect(),
        )),
        Value::Object(object) => {
            if object.contains_key("finding") {
                let (id, finding) = (word(object, "id"), word(object, "finding").trim());
                let refused = matches!(
                    id,
                    "SSLv2" | "SSLv3" | "TLS1" | "TLS1_1" | "TLS1_2" | "TLS1_3"
                ) || ["cipher-", "cipher_x"]
                    .iter()
                    .any(|front| id.starts_with(front))
                    || [
                        "not offered",
                        "not supported",
                        "not vulnerable",
                        "no DH key",
                    ]
                    .iter()
                    .any(|front| finding.starts_with(front));
                if refused {
                    return None;
                }
            }
            // SSLyze: a test of one version that came to its end, and no
            // cipher suite that the server accepted.
            let refused = |name: &str, scan: &Value| {
                name.ends_with("_cipher_suites")
                    && scan
                        .get("result")
                        .and_then(|result| result.get("accepted_cipher_suites"))
                        .and_then(Value::as_array)
                        .is_some_and(Vec::is_empty)
            };
            let others = object
                .iter()
                .filter(|(name, value)| *name != "Invocation" && !refused(name, value))
                .filter_map(|(name, value)| Some((name.clone(), without_refusals(value)?)));
            Some(Value::Object(others.collect()))
        }
        value => Some(value.clone()),
    }
}

/// The line on which a text stands for the first time.
fn line_of(data: &str, text: &str) -> u32 {
    let at = if text.is_empty() {
        0
    } else {
        find(data.as_bytes(), text.as_bytes()).unwrap_or(0)
    };
    lines_in(data, 0, at).saturating_add(1)
}

/// The same for many texts, in one pass over the data. A text that stands
/// nowhere, or is empty, is not in the answer: its line is the first.
fn first_lines<'a>(data: &str, mut wanted: HashSet<&'a str>) -> HashMap<&'a str, u32> {
    let mut lines = HashMap::new();
    // The first bytes of the texts, and how long they are: a file has many
    // servers, and their names have few lengths.
    let begins: HashSet<u8> = wanted
        .iter()
        .filter_map(|text| text.bytes().next())
        .collect();
    let lengths: BTreeSet<usize> = wanted.iter().map(|text| text.len()).collect();
    wanted.remove("");
    let mut line = 1u32;
    for (at, byte) in data.bytes().enumerate() {
        if wanted.is_empty() {
            break;
        }
        if begins.contains(&byte) {
            for length in &lengths {
                let here = data.get(at..at.saturating_add(*length));
                if let Some(text) = here.and_then(|here| wanted.take(here)) {
                    lines.insert(text, line);
                }
            }
        }
        line = line.saturating_add(u32::from(byte == b'\n'));
    }
    lines
}

fn word<'a>(object: &'a Map<String, Value>, name: &str) -> &'a str {
    object.get(name).and_then(Value::as_str).unwrap_or_default()
}

fn list(value: Option<&Value>) -> &[Value] {
    value
        .and_then(Value::as_array)
        .map_or(&[], |values| values.as_slice())
}

/// How often something that is no value is passed over in a broken text.
const MOST_BROKEN: usize = 8;

/// The values of a text in JSON, and whether it is whole. It need not be one
/// document: with `--append` testssl.sh writes behind the end of an earlier
/// result, ssh-audit with `-T` leaves an empty place in its list, or a line of
/// words, for a target that did not answer, and any file can be cut. Then the
/// values of the outer lists are taken one by one, and behind something that
/// is no value it goes on with the next object.
fn json_values(data: &str) -> (Vec<Value>, bool) {
    if let Ok(document) = serde_json::from_str(data) {
        return (vec![document], true);
    }
    let mut values = Vec::new();
    let (mut broken, mut empty_place) = (0, false);
    let (mut opened, mut closed) = (0usize, 0usize);
    let mut last = b'[';
    let mut rest = data.trim_ascii_start();
    while let Some(&first) = rest.as_bytes().first() {
        let mut step = 1;
        match first {
            b'[' => opened += 1,
            b']' => {
                closed += 1;
                empty_place |= last == b',';
            }
            b',' => empty_place |= matches!(last, b'[' | b','),
            _ => {
                let mut stream = serde_json::Deserializer::from_str(rest).into_iter();
                if let Some(Ok(value)) = stream.next() {
                    values.push(value);
                    step = stream.byte_offset();
                } else {
                    broken += 1;
                    let next = rest.match_indices('{').find(|(at, _)| *at > 0);
                    step = match next {
                        Some((at, _)) if broken < MOST_BROKEN => at,
                        _ => rest.len(),
                    };
                }
            }
        }
        last = first;
        rest = rest.get(step..).unwrap_or_default().trim_ascii_start();
    }
    (values, broken == 0 && !empty_place && opened == closed)
}

fn json_row<'a>(row: &'a Map<String, Value>, server: &'a str, port: &'a str) -> Row<'a> {
    Row {
        line: 0,
        server,
        port,
        id: word(row, "id"),
        severity: word(row, "severity"),
        finding: word(row, "finding"),
    }
}

/// The form of testssl.sh with sections: one object for each server, with its
/// rows in lists. What went wrong before the first list stands as a row of its
/// own in front of the object, without an address. The other forms have the
/// kind of service in a row that is rated `INFO`, and here it is a word of the
/// object: `whole` says that the command line did not ask to leave rows out.
fn with_sections<'a>(
    values: &[&'a Map<String, Value>],
    whole: bool,
    out: &mut Found,
) -> Vec<Row<'a>> {
    let mut rows = Vec::new();
    let mut before = Vec::new();
    for value in values {
        if value.contains_key("targetHost") {
            let (server, port) = (word(value, "ip"), word(value, "port"));
            let had = rows.len();
            rows.extend(before.drain(..).map(|row| json_row(row, server, port)));
            let lists = value.values().filter_map(Value::as_array).flatten();
            let own = lists.filter_map(Value::as_object);
            rows.extend(
                own.filter(|row| row.contains_key("finding"))
                    .map(|row| json_row(row, server, port)),
            );
            // Nothing at all is known of a server that `--severity` left no
            // row, or whose scan ended before the first one.
            out.partly_read |= rows.len() == had;
            if whole {
                rows.push(Row {
                    line: 0,
                    server,
                    port,
                    id: "service",
                    severity: "INFO",
                    finding: word(value, "service"),
                });
            }
        } else if matches!(word(value, "id"), "optimal_proto" | "scanProblem") {
            before.push(*value);
        } else if word(value, "id") == "scanTime" {
            out.partly_read |= word(value, "finding").starts_with(INTERRUPTED);
        }
    }
    // The server behind them has no result.
    out.partly_read |= before
        .iter()
        .any(|row| matches!(word(row, "severity"), "WARN" | "FATAL"));
    rows
}

fn from_json(data: &str, values: &[Value], out: &mut Found) -> Vec<Service> {
    let mut services = Vec::new();
    let mut rows = Vec::new();
    let mut parts = Vec::new();
    // A list stands for the values in it.
    let values = values.iter().flat_map(|value| match value {
        Value::Array(values) => values.as_slice(),
        value => std::slice::from_ref(value),
    });
    for object in values.filter_map(Value::as_object) {
        if services.len() >= MOST_SERVICES {
            out.partly_read = true;
            break;
        }
        if object.contains_key("server_scan_results") {
            // Names that SSLyze could not look up.
            out.partly_read |= !list(object.get("invalid_server_strings")).is_empty();
            let results = list(object.get("server_scan_results"));
            out.partly_read |= results.len() > MOST_SERVICES;
            let results = results.iter().filter_map(Value::as_object);
            services.extend(results.take(MOST_SERVICES).map(|r| sslyze(data, r)));
        } else if object.contains_key("server_location") {
            // One server of a result that is cut off.
            services.push(sslyze(data, object));
        } else if object.contains_key("scanResult") {
            let results: Vec<_> = list(object.get("scanResult"))
                .iter()
                .filter_map(Value::as_object)
                .collect();
            let command = word(object, "Invocation");
            let whole = !command.is_empty() && !command.contains("--severity");
            let mut found = with_sections(&results, whole, out);
            if word(object, "scanTime").starts_with(INTERRUPTED) {
                out.partly_read = true;
                // With one server it is known whose scan that was.
                let servers = results.iter().filter(|r| r.contains_key("targetHost"));
                if let (Some(row), 1) = (found.first(), servers.count()) {
                    found.push(Row {
                        id: "scanTime",
                        severity: "WARN",
                        finding: INTERRUPTED,
                        ..*row
                    });
                }
            }
            rows.extend(found);
        } else if object.contains_key("finding") && !word(object, "ip").is_empty() {
            rows.push(json_row(object, word(object, "ip"), word(object, "port")));
        } else if let Some(ssh) = ssh_audit(data, object) {
            services.push(ssh);
        } else {
            parts.push(object);
        }
    }
    rows.extend(with_sections(&parts, false, out));
    services.extend(with_lines(data, rows, out));
    services
}

/// The services of these rows. Each stands on the line that names its server
/// first.
fn with_lines(data: &str, mut rows: Vec<Row<'_>>, out: &mut Found) -> Vec<Service> {
    let known = first_lines(data, rows.iter().map(|row| row.server).collect());
    for row in &mut rows {
        row.line = known.get(row.server).copied().unwrap_or(1);
    }
    testssl(rows, out)
}

fn sslyze(data: &str, result: &Map<String, Value>) -> Service {
    let location = result.get("server_location").and_then(Value::as_object);
    let (name, port) = location.map_or(("", 0), |location| {
        let address = match word(location, "ip_address") {
            "" => word(location, "hostname"),
            address => address,
        };
        let port = location.get("port").and_then(Value::as_u64).unwrap_or(0);
        (address, port)
    });
    let line = line_of(data, name);
    let mut tls = Service::tls("SSLyze", server(name, &port.to_string()), line);
    if let Some(host) = location.map(|location| word(location, "hostname")) {
        if host != name {
            tls.fact("server.hostName", host);
        }
    }
    // `scan_status` is `COMPLETED` or `ERROR_NO_CONNECTIVITY`, and only the
    // first comes with a result (`models.py` of SSLyze).
    let Some(scans) = result.get("scan_result").and_then(Value::as_object) else {
        tls.open(NOT_SCANNED);
        return tls;
    };
    let answer = |name: &str| {
        scans
            .get(name)
            .and_then(|scan| scan.get("result"))
            .and_then(Value::as_object)
    };
    // A test ends as `COMPLETED` or `ERROR`, and one that nobody asked for is
    // `NOT_SCHEDULED` (`scan_command_attempt.py`). Results of older versions
    // do not say it. Another word of a later version says of no test that it
    // is complete.
    let failed = |name: &str| {
        scans
            .get(name)
            .and_then(|scan| scan.get("status"))
            .and_then(Value::as_str)
            .is_some_and(|status| !["COMPLETED", "NOT_SCHEDULED"].contains(&status))
    };
    for (scan, version) in [
        ("ssl_2_0_cipher_suites", "SSLv2"),
        ("ssl_3_0_cipher_suites", "SSLv3"),
        ("tls_1_0_cipher_suites", "TLSv1.0"),
        ("tls_1_1_cipher_suites", "TLSv1.1"),
        ("tls_1_2_cipher_suites", "TLSv1.2"),
        ("tls_1_3_cipher_suites", "TLSv1.3"),
    ] {
        if failed(scan) {
            tls.open_version(version);
        }
        let accepted = list(answer(scan).and_then(|r| r.get("accepted_cipher_suites")));
        if accepted.is_empty() {
            continue;
        }
        tls.version(version);
        for suite in accepted {
            if let Some(name) = suite
                .get("cipher_suite")
                .and_then(|s| s.get("name"))
                .and_then(Value::as_str)
            {
                tls.suite(line, name);
            }
            let Some(key) = suite.get("ephemeral_key").and_then(Value::as_object) else {
                continue;
            };
            let size = key.get("size").and_then(Value::as_u64);
            if let Some(curve) = key.get("curve_name").and_then(Value::as_str) {
                tls.group(line, curve);
            } else if let (true, Some(bits)) = (
                word(key, "type_name").starts_with("DH"),
                size.and_then(|bits| u32::try_from(bits).ok()),
            ) {
                tls.sized(line, "keyExchange", Family::Dh, bits);
            }
        }
    }
    if failed("supported_groups") || failed("elliptic_curves") {
        tls.open(GROUPS);
    }
    if let Some(groups) = answer("supported_groups") {
        for (_, names) in groups.iter().filter(|(k, _)| k.starts_with("supported_")) {
            for name in list(Some(names)).iter().filter_map(Value::as_str) {
                tls.group(line, name);
            }
        }
    } else if let Some(curves) = answer("elliptic_curves") {
        // The form up to version 6.3, with an object for each curve.
        for curve in list(curves.get("supported_curves")) {
            if let Some(name) = curve.get("name").and_then(Value::as_str) {
                tls.group(line, name);
            }
        }
    }
    tls
}

fn ssh_audit(data: &str, object: &Map<String, Value>) -> Option<Service> {
    if !(object.contains_key("kex") && object.contains_key("enc") && object.contains_key("mac")) {
        return None;
    }
    // `host:port`, and an IPv6 address stands in brackets.
    let target = word(object, "target");
    let (address, port) = target.rsplit_once(':').unwrap_or((target, ""));
    let line = line_of(data, target);
    let mut ssh = Service::ssh("ssh-audit", server(address, port), line);
    for (key, kind) in [
        ("kex", List::KeyExchange),
        ("key", List::HostKey),
        ("enc", List::Cipher),
        ("mac", List::Mac),
    ] {
        for entry in list(object.get(key)).iter().filter_map(Value::as_object) {
            let bits = entry
                .get("keysize")
                .and_then(Value::as_u64)
                .and_then(|bits| u32::try_from(bits).ok());
            ssh.ssh_name(line, kind, word(entry, "algorithm"), bits);
        }
    }
    let software = object
        .get("banner")
        .and_then(|banner| banner.get("software"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-');
    if !software.is_empty() && software.len() <= 64 && software.chars().all(plain) {
        ssh.setting.note("ssh.software", software);
    }
    Some(ssh)
}

#[cfg(test)]
mod tests {
    use crate::fsio::FileView;
    use crate::limits::Limits;
    use crate::model::{Asset, AssetKind, Basis, Found};
    use crate::readers::{read_file, Ctx};

    fn scan(name: &str, text: &str) -> Found {
        let limits = Limits::default();
        let mut view = FileView::from_bytes(name, text.as_bytes().to_vec(), &limits);
        let cx = Ctx {
            limits: &limits,
            now_unix: 1_800_000_000,
        };
        let (out, error) = read_file(&mut view, &cx);
        assert!(error.is_none());
        for asset in &out.assets {
            crate::ingest::must_read_back(asset);
        }
        out
    }

    fn services(found: &Found) -> Vec<&Asset> {
        found
            .assets
            .iter()
            .filter(|asset| {
                asset
                    .properties
                    .get("kind")
                    .is_some_and(|k| k == "observed-server")
            })
            .collect()
    }

    fn service<'a>(found: &'a Found, name: &str) -> &'a Asset {
        let all = services(found);
        all.iter()
            .find(|asset| asset.name == name)
            .unwrap_or_else(|| {
                panic!(
                    "{name}: {:?}",
                    all.iter().map(|a| &a.name).collect::<Vec<_>>()
                )
            })
    }

    fn suites(asset: &Asset) -> Vec<&str> {
        let AssetKind::Protocol(protocol) = &asset.kind else {
            panic!("a protocol");
        };
        protocol
            .cipher_suites
            .iter()
            .filter_map(|suite| suite.name.as_deref())
            .collect()
    }

    fn algorithms(found: &Found) -> Vec<&str> {
        found
            .assets
            .iter()
            .filter(|asset| asset.spec().is_some())
            .map(|asset| asset.name.as_str())
            .collect()
    }

    fn note<'a>(asset: &'a Asset, name: &str) -> Option<&'a str> {
        asset.properties.get(name).map(String::as_str)
    }

    const NMAP: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" version="7.92">
<host starttime="1"><status state="up"/>
<address addr="192.0.2.7" addrtype="ipv4"/>
<address addr="02:00:00:00:00:01" addrtype="mac"/>
<ports><port protocol="tcp" portid="443"><state state="open"/><script id="ssl-enum-ciphers" output="&#xa;  TLSv1.0: "><table key="TLSv1.0">
<table key="ciphers">
<table>
<elem key="strength">D</elem>
<elem key="name">TLS_RSA_WITH_RC4_128_MD5</elem>
<elem key="kex_info">rsa 1024</elem>
</table>
<table>
<elem key="name">TLS_DHE_RSA_WITH_AES_128_CBC_SHA</elem>
<elem key="kex_info">dh 1024</elem>
</table>
</table>
<elem key="cipher preference">server</elem>
</table>
<table key="TLSv1.3">
<table key="ciphers">
<table>
<elem key="name">TLS_AKE_WITH_AES_256_GCM_SHA384</elem>
<elem key="kex_info">ecdh_x25519</elem>
</table>
</table>
</table>
</script><script id="sslv2"><elem>SSLv2 supported</elem><table key="ciphers">
<elem>SSL2_RC4_128_EXPORT40_WITH_MD5</elem>
</table></script></port>
<port protocol="tcp" portid="22"><script id="ssh2-enum-algos"><table key="kex_algorithms">
<elem>diffie-hellman-group1-sha1</elem>
<elem>kex-strict-s-v00@openssh.com</elem>
</table>
<table key="server_host_key_algorithms">
<elem>ssh-rsa</elem>
</table>
<table key="encryption_algorithms">
<elem>3des-cbc</elem>
<elem>none</elem>
</table>
<table key="mac_algorithms">
<elem>hmac-md5</elem>
</table>
</script><script id="ssh-hostkey"><table>
<elem key="type">ssh-rsa</elem>
<elem key="bits">1024</elem>
</table></script></port>
<port protocol="tcp" portid="80"><state state="open"/></port>
</ports></host>
"#;
    /// How nmap 7.92 ends a scan that was not broken off.
    const END: &str = "<runstats><finished time=\"1\" timestr=\"x\" summary=\"Nmap done\" \
         elapsed=\"0.19\" exit=\"success\"/><hosts up=\"1\" down=\"0\" total=\"1\"/>\n\
         </runstats>\n</nmaprun>\n";

    /// Whether the tool says of a file that it did not read all of it.
    fn said(found: &Found) -> bool {
        found.partly_read || found.not_understood.is_some()
    }

    /// A row of testssl.sh: id, rating and finding.
    type Row<'a> = (&'a str, &'a str, &'a str);

    const HEADINGS: &str = "\"id\",\"fqdn/ip\",\"port\",\"severity\",\"finding\",\"cve\",\"cwe\"\n";

    /// These rows for one server in the three forms of testssl.sh.
    fn testssl_forms(rows: &[Row<'_>]) -> [(&'static str, String); 3] {
        let object = |(id, severity, finding): &Row<'_>, place: &str| {
            format!(
                "{{\"id\": \"{id}\", {place}\"severity\": \"{severity}\", \"finding\": \
                 \"{finding}\"}}"
            )
        };
        let list = |place: &str| {
            let rows: Vec<String> = rows.iter().map(|row| object(row, place)).collect();
            rows.join(",\n")
        };
        let csv: Vec<String> = rows
            .iter()
            .map(|(id, severity, finding)| {
                format!("\"{id}\",\"a.test/192.0.2.9\",\"443\",\"{severity}\",\"{finding}\",\"\",\"\"\n")
            })
            .collect();
        [
            (
                "flat.json",
                format!(
                    "[\n{}\n]\n",
                    list("\"ip\": \"a.test/192.0.2.9\", \"port\": \"443\", ")
                ),
            ),
            (
                "sections.json",
                format!(
                    "{{\n\"Invocation\": \"testssl.sh a.test\",\n\"scanResult\": [\n{{\n\
                     \"targetHost\": \"a.test\",\n\"ip\": \"192.0.2.9\",\n\"port\": \"443\",\n\
                     \"protocols\": [\n{}\n]\n}}\n],\n\"scanTime\": 75\n}}\n",
                    list("")
                ),
            ),
            ("result.csv", format!("{HEADINGS}{}", csv.concat())),
        ]
    }

    /// What the entry for the server of [`testssl_forms`] says, the same in
    /// all three forms: this property, and whether the file was read in part.
    fn testssl_says(rows: &[Row<'_>], property: &str) -> (Option<String>, bool) {
        let mut answers: Vec<_> = testssl_forms(rows)
            .iter()
            .map(|(name, text)| {
                let found = scan(name, text);
                let value = services(&found)
                    .first()
                    .and_then(|tls| note(tls, property).map(str::to_string));
                (value, found.partly_read)
            })
            .collect();
        answers.dedup();
        assert_eq!(answers.len(), 1, "{rows:?}: {answers:?}");
        answers.remove(0)
    }

    #[test]
    fn the_first_line_of_many_texts_is_that_of_each_alone() {
        use super::{first_lines, line_of};
        let data = "a/1.1.1.11\n1.1.1.1 \u{e9}x\nb\n\n1.1.1.1\nx\u{e9}\nab a";
        let texts = [
            "1.1.1.1",
            "a/1.1.1.11",
            "b",
            "\u{e9}",
            "x\u{e9}",
            "ab",
            "a",
            "no",
            "",
        ];
        let all = first_lines(data, texts.into_iter().collect());
        for text in texts {
            let line = all.get(text).copied().unwrap_or(1);
            assert_eq!(line, line_of(data, text), "{text}");
        }
    }

    #[test]
    fn more_servers_than_are_read_are_said() {
        let list = |count: usize| {
            let mut text = String::from(HEADINGS);
            for n in 0..count {
                text.push_str(&format!(
                    "\"service\",\"a{n}.test/192.0.2.1\",\"443\",\"INFO\",\"HTTP\",\"\",\"\"\n\
                     \"TLS1\",\"a{n}.test/192.0.2.1\",\"443\",\"LOW\",\"offered (deprecated)\",\"\",\"\"\n"
                ));
            }
            text
        };
        assert!(!scan("a.csv", &list(100)).partly_read);
        assert!(scan("a.csv", &list(super::MOST_SERVICES + 1)).partly_read);
        // The same of each other form.
        let forms: [(&str, &str, &str, &str); 6] = [
            (
                "a.json",
                "[",
                r#"{"id": "service", "ip": "a/192.0.2.1", "port": "@", "severity": "INFO", "finding": "HTTP"},
                {"id": "TLS1", "ip": "a/192.0.2.1", "port": "@", "severity": "LOW", "finding": "offered"}"#,
                "]",
            ),
            (
                "b.json",
                "{\"scanResult\": [",
                r#"{"targetHost": "a", "ip": "192.0.2.1", "port": "@", "protocols": [{"id": "TLS1", "finding": "offered"}]}"#,
                "]}",
            ),
            (
                "c.json",
                "[",
                r#"{"target": "192.0.2.1:@", "kex": [{"algorithm": "curve25519-sha256"}], "key": [], "enc": [], "mac": []}"#,
                "]",
            ),
            (
                "d.json",
                "{\"server_scan_results\": [",
                r#"{"server_location": {"ip_address": "192.0.2.1", "port": @}, "scan_result": {"tls_1_0_cipher_suites": {"result": {"accepted_cipher_suites": [{"cipher_suite": {"name": "TLS_RSA_WITH_RC4_128_MD5"}}]}}}}"#,
                "]}",
            ),
            (
                "e.xml",
                "<document>",
                r#"<ssltest host="192.0.2.1" port="@"><protocol type="tls" version="1.0" enabled="1"/></ssltest>"#,
                "</document>",
            ),
            (
                "f.xml",
                "<nmaprun>",
                r#"<host><address addr="192.0.2.1"/><ports><port portid="@"><script id="ssl-enum-ciphers"><table key="TLSv1.0"><table key="ciphers"><table><elem key="name">TLS_RSA_WITH_RC4_128_MD5</elem></table></table></table></script></port></ports></host>"#,
                END,
            ),
        ];
        for (name, before, server, after) in forms {
            let text = |count: usize| {
                let one = |n: usize| server.replace('@', &(1_000 + n).to_string());
                let split = if name.ends_with(".json") { ",\n" } else { "\n" };
                let all: Vec<String> = (0..count).map(one).collect();
                format!("{before}{}{after}", all.join(split))
            };
            let few = scan(name, &text(3));
            assert_eq!(services(&few).len(), 3, "{name}");
            assert!(!few.partly_read, "{name}");
            assert!(
                scan(name, &text(super::MOST_SERVICES + 1)).partly_read,
                "{name}"
            );
        }
    }

    #[test]
    fn nmap_names_a_suite_with_a_short_tag_and_one_with_the_full_tag() {
        let suites = [
            "TLS_AKE_WITH_AES_128_CCM_8_SHA256",
            "TLS_AKE_WITH_AES_128_CCM_SHA256",
        ]
        .map(|name| format!("<table><elem key=\"name\">{name}</elem></table>"))
        .concat();
        let found = scan(
            "scan.xml",
            &format!(
                "<nmaprun><host><address addr=\"192.0.2.1\"/><ports><port portid=\"443\">\
                 <script id=\"ssl-enum-ciphers\"><table key=\"TLSv1.3\"><table key=\"ciphers\">\
                 {suites}</table></table></script></port></ports></host></nmaprun>"
            ),
        );
        let mut ciphers: Vec<&str> = found
            .assets
            .iter()
            .filter(|asset| asset.spec().is_some_and(|spec| spec.mode.is_some()))
            .map(|asset| asset.name.as_str())
            .collect();
        ciphers.sort_unstable();
        assert_eq!(ciphers, ["AES-128-CCM", "AES-128-CCM-64"]);
    }

    #[test]
    fn the_older_form_of_sslyze_and_a_server_of_ssh_without_a_mac() {
        // Up to version 6.3 each curve is an object, and the list has another
        // name than in version 7.
        let text = |answer: &str| {
            format!(
                "{{\"server_scan_results\": [{{\"server_location\": {{\"port\": 443, \
                 \"ip_address\": \"192.0.2.1\"}}, \"scan_result\": {{{answer}}}}}]}}"
            )
        };
        let old = r#""elliptic_curves": {"result": {"supports_ecdh_key_exchange": true,
            "supported_curves": [{"name": "prime192v1", "openssl_nid": 409}, {"name": "X25519"}],
            "rejected_curves": [{"name": "secp521r1"}]}}"#;
        let new = r#""supported_groups": {"result": {
            "supported_elliptic_curve_groups": ["prime192v1", "X25519"]}}"#;
        let groups = |answer: &str| {
            let suites =
                r#""tls_1_0_cipher_suites": {"result": {"accepted_cipher_suites": [{}]}},"#;
            let found = scan("sslyze.json", &text(&format!("{suites}{answer}")));
            let all = services(&found);
            note(all[0], "tls.groups").map(str::to_string)
        };
        assert_eq!(groups(old).as_deref(), Some("prime192v1, X25519"));
        assert_eq!(groups(old), groups(new));

        let audit = |cipher: &str| {
            let text = format!(
                r#"{{"target": "192.0.2.9:22", "kex": [{{"algorithm": "curve25519-sha256"}}],
                "key": [], "enc": [{{"algorithm": "{cipher}"}}],
                "mac": [{{"algorithm": "none"}}, {{"algorithm": "hmac-sha2-256"}}]}}"#
            );
            let found = scan("audit.json", &text);
            let all = services(&found);
            note(all[0], "protocol.noIntegrity").is_some()
        };
        assert!(audit("aes256-ctr"));
        assert!(!audit("aes256-gcm@openssh.com"));
    }

    #[test]
    fn nmap_says_what_each_server_takes() {
        let found = scan("scan.xml", &format!("{NMAP}{END}"));
        assert!(!found.partly_read);
        assert_eq!(services(&found).len(), 2);
        let tls = service(&found, "TLS at 192.0.2.7, port 443, as nmap saw it");
        assert_eq!(tls.basis, Basis::Reported);
        assert_eq!(crate::plan::evidence(tls), "observed");
        assert_eq!(tls.occurrences[0].line, Some(7));
        assert_eq!(
            tls.occurrences[0].context.as_deref(),
            Some("server 192.0.2.7, port 443")
        );
        assert_eq!(
            suites(tls),
            [
                "TLS_RSA_WITH_RC4_128_MD5",
                "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
                "TLS_AES_256_GCM_SHA384",
                "SSL_CK_RC4_128_EXPORT40_WITH_MD5"
            ]
        );
        assert_eq!(note(tls, "server.notKnown"), None);
        assert_eq!(note(tls, "tls.groups"), Some("x25519"));
        assert_eq!(note(tls, "tls.versions"), Some("TLS 1.0, TLS 1.3, SSL 2.0"));
        assert!(note(tls, "protocol.weakVersion").is_some());
        assert!(note(tls, "tls.permits.export").is_some());
        let ssh = service(&found, "SSH at 192.0.2.7, port 22, as nmap saw it");
        assert_eq!(note(ssh, "ssh.kex"), Some("diffie-hellman-group1-sha1"));
        assert_eq!(note(ssh, "ssh.ciphers"), Some("3des-cbc"));
        assert!(note(ssh, "protocol.noEncryption").is_some());
        assert_eq!(note(ssh, "ssh.kex.notRecognised"), None);
        for name in ["FFDH-1024", "RSA-1024", "3DES-168-CBC", "SHA-1"] {
            let known = algorithms(&found);
            assert!(
                known.iter().any(|a| a.starts_with(name)),
                "{name}: {known:?}"
            );
        }
        // A scan that was broken off has the hosts before that.
        let cut = scan("scan.xml", &format!("{NMAP}<host starttime=\"2\"><address"));
        assert_eq!(services(&cut).len(), 2);
        assert!(cut.partly_read);
    }

    #[test]
    fn repair_formats_rejected_sslscan_suites_and_groups_are_not_offered() {
        let text = r#"<?xml version="1.0"?><document title="SSLScan Results" version="1.10.2"><ssltest host="scan.interop.test" port="8443">
        <cipher status="rejected" cipher="NULL-SHA" curve="25519" />
        <cipher status="failed" cipher="EXP-RC4-MD5" dhebits="512" />
        <cipher status="other" cipher="RC4-SHA" />
        <cipher cipher="AES128-SHA" />
        <cipher status="accepted" cipher="AES256-SHA" />
        </ssltest></document>"#;
        let found = scan("result.xml", text);
        let tls = service(
            &found,
            "TLS at scan.interop.test, port 8443, as sslscan saw it",
        );
        assert_eq!(suites(tls).len(), 2);
        assert!(note(tls, "tls.groups").is_none());
        assert!(!algorithms(&found)
            .iter()
            .any(|s| s.contains("RC4") || s.contains("FFDH")));
    }

    #[test]
    fn sslscan_says_what_a_server_takes() {
        let text = r#"<?xml version="1.0" encoding="UTF-8"?>
<document title="SSLScan Results" version="2.1.3" web="http://github.com/rbsec/sslscan">
 <ssltest host="scan.interop.test" sniname="scan.interop.test" port="8443">
  <protocol type="ssl" version="2" enabled="0" />
  <protocol type="ssl" version="3" enabled="1" />
  <protocol type="tls" version="1.2" enabled="1" />
  <cipher status="preferred" sslversion="TLSv1.2" bits="256" cipher="ECDHE-RSA-AES256-GCM-SHA384" id="0xC030" strength="strong" curve="25519" ecdhebits="253" />
  <cipher status="accepted" sslversion="TLSv1.2" bits="128" cipher="DHE-RSA-AES128-SHA" id="0x0033" strength="acceptable" dhebits="1024" />
  <group sslversion="TLSv1.2" bits="192" name="secp384r1 (NIST P-384)" id="0x0018" strength="strong" />
  <certificates>
   <certificate type="short">
    <signature-algorithm>sha1WithRSAEncryption</signature-algorithm>
    <pk error="false" type="RSA" bits="1024" />
   </certificate>
  </certificates>
 </ssltest>
</document>
"#;
        let found = scan("result.xml", text);
        let tls = service(
            &found,
            "TLS at scan.interop.test, port 8443, as sslscan saw it",
        );
        assert_eq!(note(tls, "tls.versions"), Some("SSL 3.0, TLS 1.2"));
        assert_eq!(note(tls, "tls.groups"), Some("x25519, secp384r1"));
        assert_eq!(suites(tls).len(), 2);
        let known = algorithms(&found);
        for name in ["FFDH-1024", "RSA-1024", "RSA-PKCS1-1.5-SHA-1"] {
            assert!(known.contains(&name), "{name}: {known:?}");
        }
    }

    /// One port of a result of nmap with these scripts, without its end.
    fn nmap_open(scripts: &str) -> String {
        format!(
            "<nmaprun scanner=\"nmap\" version=\"7.92\">\n<host><address addr=\"192.0.2.7\" \
             addrtype=\"ipv4\"/><ports><port protocol=\"tcp\" portid=\"443\"><state \
             state=\"open\"/>{scripts}</port></ports></host>\n"
        )
    }

    /// The same as a whole result.
    fn nmap_port(scripts: &str) -> String {
        format!("{}{END}", nmap_open(scripts))
    }

    #[test]
    fn ssl_2_counts_only_where_the_script_of_nmap_says_so() {
        let versions = |script: &str| {
            let found = scan("scan.xml", &nmap_port(script));
            let version = services(&found)
                .first()
                .and_then(|tls| note(tls, "tls.versions").map(str::to_string));
            assert_eq!(found.assets.is_empty(), version.is_none(), "{script}");
            version
        };
        for script in [
            // What nmap 7.92 writes for a script that failed.
            r#"<script id="sslv2" output="ERROR: Script execution failed (use -d to debug)"/>"#,
            r#"<script id="sslv2" output="SSLv2 not supported"><elem>SSLv2 not supported</elem></script>"#,
            r#"<script id="sslv2" output="SSLv2 supported"><elem key="a">SSLv2 supported</elem></script>"#,
            r#"<script id="sslv2" output=""/>"#,
            r#"<script id="sslv2"/>"#,
            // A server that refused every cipher of a version (nmap 6.47).
            r#"<script id="ssl-enum-ciphers" output="&#xa;  SSLv3: No supported ciphers found"><table key="SSLv3"><table key="ciphers">
</table><table key="compressors">
</table></table></script>"#,
        ] {
            assert_eq!(versions(script), None, "{script}");
        }
        for script in [
            // nmap 7.92 against a server that takes it, and one with no cipher.
            "<script id=\"sslv2\" output=\"&#xa;  SSLv2 supported&#xa;  ciphers: &#xa;    \
             SSL2_RC4_128_WITH_MD5\"><elem>SSLv2 supported</elem>\n<table key=\"ciphers\">\n\
             <elem>SSL2_RC4_128_WITH_MD5</elem>\n</table>\n</script>",
            "<script id=\"sslv2\"><elem>SSLv2 supported</elem>\n<elem key=\"ciphers\">none</elem></script>",
            // nmap 6.00
            "<script id=\"sslv2\" output=\"server still supports SSLv2&#xa;\"/>",
            "<script id=\"sslv2\" output=\"server supports SSLv2 protocol, but no SSLv2 cyphers&#xa;\"/>",
        ] {
            assert_eq!(versions(script).as_deref(), Some("SSL 2.0"), "{script}");
        }
        // The refused version is left out, and the others are kept.
        let two = r#"<script id="ssl-enum-ciphers"><table key="SSLv3"><table key="ciphers">
</table></table><table key="TLSv1.2"><table key="ciphers"><table><elem key="name">TLS_RSA_WITH_AES_128_CBC_SHA</elem></table></table></table></script>"#;
        assert_eq!(versions(two).as_deref(), Some("TLS 1.2"));
    }

    /// The rows of ciphers as `neat_list` of testssl.sh 3.2 writes them: with
    /// a version in front or without, with the registered name, without it or
    /// with that name first, and with the answer of the server at the end.
    #[test]
    fn a_cipher_that_a_server_refused_in_testssl_is_not_taken() {
        let read = |rows: &[(&str, &str)]| {
            let rows: Vec<String> = rows
                .iter()
                .map(|(id, finding)| {
                    format!(
                        "{{\"id\": \"{id}\", \"ip\": \"a.test/192.0.2.9\", \"port\": \"443\", \
                         \"severity\": \"INFO\", \"finding\": \"{finding}\"}}"
                    )
                })
                .collect();
            let json = scan("result.json", &format!("[\n{}\n]\n", rows.join(",\n")));
            let names: Vec<String> = services(&json)
                .iter()
                .flat_map(|tls| suites(tls))
                .map(str::to_string)
                .collect();
            (names, algorithms(&json).join(" "))
        };
        let good = (
            "cipher-tls1_2_xc030",
            "TLSv1.2   xc030   ECDHE-RSA-AES256-GCM-SHA384       ECDH 253   AESGCM      256      \
             TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384               available",
        );
        let refused = [
            (
                "cipher-tls1_2_x0a",
                "TLSv1.2   x0a     DES-CBC3-SHA                      RSA        3DES        168      \
                 TLS_RSA_WITH_3DES_EDE_CBC_SHA                       not a/v",
            ),
            (
                "cipher_x04",
                "x04     RC4-MD5                           RSA        RC4         128      \
                 TLS_RSA_WITH_RC4_128_MD5                            not a/v",
            ),
            ("cipher-tls1_2_x000a", "not offered: TLS_RSA_WITH_3DES_EDE_CBC_SHA"),
        ];
        let strong = "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384";
        let (names, known) = read(&[good, refused[0], refused[1], refused[2]]);
        assert_eq!(names, [strong]);
        assert!(!known.contains("3DES") && !known.contains("RC4"), "{known}");
        // The opposite: the same cipher where the server took it.
        for row in [
            (
                "cipher-tls1_2_x0a",
                "TLSv1.2   x0a     DES-CBC3-SHA   RSA   3DES   168   TLS_RSA_WITH_3DES_EDE_CBC_SHA   available",
            ),
            (
                "cipher-tls1_2_x0a",
                "TLSv1.2   x0a     DES-CBC3-SHA   RSA   3DES   168   TLS_RSA_WITH_3DES_EDE_CBC_SHA",
            ),
            ("cipher_x0a", "x0a     DES-CBC3-SHA   RSA   3DES   168"),
            ("cipher_x0a", "x0a     DES-CBC3-SHA   RSA   3DES   168   available"),
            (
                "cipher_x0a",
                "x0a     TLS_RSA_WITH_3DES_EDE_CBC_SHA   RSA   3DES   168   DES-CBC3-SHA",
            ),
            ("cipher_x0a", "x0a     TLS_RSA_WITH_3DES_EDE_CBC_SHA   RSA   3DES   168"),
        ] {
            let (names, known) = read(&[row]);
            assert_eq!(names, ["TLS_RSA_WITH_3DES_EDE_CBC_SHA"], "{row:?}");
            assert!(known.contains("3DES-168-CBC"), "{row:?} {known}");
        }
        // The size of the group stands behind the name, wherever that is.
        for finding in [
            "x9f     DHE-RSA-AES256-GCM-SHA384         DH 1024    AESGCM      256      \
             TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
            "x9f     DHE-RSA-AES256-GCM-SHA384         DH 1024    AESGCM      256",
            "TLSv1.2   x9f     DHE-RSA-AES256-GCM-SHA384         DH 1024    AESGCM      256      \
             TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
        ] {
            let (names, known) = read(&[("cipher_x9f", finding)]);
            assert_eq!(names, ["TLS_DHE_RSA_WITH_AES_256_GCM_SHA384"], "{finding}");
            assert!(known.contains("FFDH-1024"), "{finding} {known}");
        }
    }

    /// The file of a server that refused all it was asked for was read. What
    /// was not understood, or is cut off, is still said.
    #[test]
    fn a_result_with_refusals_alone_is_understood() {
        let comment = "<!-- Nmap 7.92 scan initiated as: nmap --script sslv2 a.test -->\n";
        let nmap = |scripts: &str| {
            let run = "<nmaprun args=\"nmap --script sslv2 a.test\"";
            format!("{comment}{}", nmap_port(scripts).replace("<nmaprun", run))
        };
        let no = "<script id=\"sslv2\" output=\"SSLv2 not supported\">\
                  <elem>SSLv2 not supported</elem></script>";
        let none = r#"<script id="ssl-enum-ciphers" output="&#xa;  SSLv3: No supported ciphers found"><table key="SSLv3"><table key="ciphers">
</table></table></script>"#;
        let title = "<script id=\"http-title\" output=\"Welcome\"/>";
        // What nmap writes for a server that refuses SSL 2.0 is no script.
        for scripts in [
            "",
            no,
            none,
            title,
            &format!("{no}{none}{title}"),
            &no.to_ascii_uppercase()
                .replace("SCRIPT ID=\"SSLV2\" OUTPUT", "script id=\"sslv2\" output")
                .replace("SCRIPT>", "script>")
                .replace("ELEM>", "elem>"),
            &no.replace("not supported", "not\n\t supported"),
            // A comment is no answer.
            "<!-- <script id=\"sslv2\"><elem>SSLv2 supported</elem></script> -->",
        ] {
            let found = scan("scan.xml", &nmap(scripts));
            assert!(found.assets.is_empty(), "{scripts}");
            assert!(!said(&found), "{scripts}: {:?}", found.not_understood);
        }
        for scripts in [
            "<script id=\"sslv2\" output=\"ERROR: Script execution failed (use -d to debug)\"/>",
            "<script id=\"sslv2\" output=\"&#xa;  SSLv2 supported\"/>",
            "<script id=\"sslv2\" output=\"SSLV2 SUPPORTED\"><elem>SSLV2 SUPPORTED</elem></script>",
            "<script id=\"sslv2\" output=\"SSLv2 not supported\"><elem>SSLv2 supported</elem></script>",
            "<script id=\"sslv2\" output=\"server still supports SSLv2? No, SSLv2 not supported\"/>",
            &format!("{no}<script id=\"ssl-dh-params\" output=\"VULNERABLE\"/>"),
        ] {
            let found = scan("scan.xml", &nmap(scripts));
            assert!(found.assets.is_empty(), "{scripts}");
            assert!(found.not_understood.is_some(), "{scripts}");
        }
        // An odd answer beside a good one is said too.
        let odd = format!("<script id=\"sslv2\" output=\"SSLv2 perhaps\"/>{CIPHERS}");
        let found = scan("scan.xml", &nmap(&odd));
        assert_eq!(
            note(services(&found)[0], "server.notKnown"),
            Some("SSL 2.0")
        );
        assert!(found.partly_read);
        // Cut off at each place.
        let whole = nmap(no);
        let last = whole.find("</runstats>").expect("an end");
        for end in whole.find("<host>").expect("a host")..last {
            assert!(said(&scan("scan.xml", &whole[..end])), "{end}");
        }

        let refused = [
            ("SSLv2", "OK", "not offered"),
            ("cipherlist_NULL", "OK", "not offered"),
            (
                "cipher_x04",
                "INFO",
                " x04     RC4-MD5      RSA   RC4   128   TLS_RSA_WITH_RC4_128_MD5    not a/v",
            ),
            ("RC4", "OK", "not offered"),
        ];
        for (name, text) in testssl_forms(&refused) {
            let found = scan(name, &text);
            assert!(found.assets.is_empty() && !said(&found), "{name}");
        }
        for row in [
            ("cipher_x04", "INFO", "x04 strange"),
            ("cipher_x04", "INFO", "offered: TLS_RSA_WITH_NOTHING"),
            ("cipher_x04", "INFO", ""),
            ("SSLv3", "WARN", "unexpected results"),
        ] {
            let rows = [refused[0], refused[2], row];
            for (name, text) in testssl_forms(&rows) {
                let found = scan(name, &text);
                let entry = services(&found);
                let told = entry
                    .first()
                    .is_some_and(|tls| note(tls, "tls.cipherSuites.notRecognised").is_some());
                assert!(found.partly_read || told, "{name} {row:?}");
                assert!(algorithms(&found).is_empty(), "{name} {row:?}");
            }
        }
        // A row that no reader takes and that names a suite.
        let rows = [
            refused[0],
            ("cipher_other", "INFO", "TLS_RSA_WITH_RC4_128_MD5"),
        ];
        let [(name, text), ..] = testssl_forms(&rows);
        assert!(scan(name, &text).not_understood.is_some());
        let [(name, text), ..] = testssl_forms(&refused);
        let cut = text.trim_end().trim_end_matches(']');
        assert!(said(&scan(name, cut)));

        // SSLyze, asked for SSL 2.0 alone, and sslscan.
        let sslyze = |accepted: &str, more: &str| {
            format!(
                "{{\"server_scan_results\": [{{\"server_location\": {{\"hostname\": \"a.test\", \
                 \"port\": 443}}, {more}\"scan_result\": {{\"ssl_2_0_cipher_suites\": {{\"status\": \
                 \"COMPLETED\", \"result\": {{{accepted}\"rejected_cipher_suites\": [\
                 {{\"cipher_suite\": {{\"name\": \"TLS_RSA_WITH_RC4_128_MD5\"}}}}]}}}}}}}}]}}"
            )
        };
        let empty = "\"accepted_cipher_suites\": [], ";
        let found = scan("sslyze.json", &sslyze(empty, ""));
        assert!(found.assets.is_empty() && !said(&found));
        let first = "\"connectivity_result\": {\"cipher_suite_supported\": \
                     \"TLS_RSA_WITH_AES_128_CBC_SHA\"}, ";
        // How the test of a version ended (`scan_command_attempt.py`): one that
        // failed, or a word that is not known, leaves the version open.
        let ended = |word: &str| {
            let text = sslyze(empty, "").replace("COMPLETED", word);
            said(&scan("sslyze.json", &text))
        };
        assert!(!ended("NOT_SCHEDULED"));
        assert!(ended("ERROR") && ended("FILLER"));
        for text in [sslyze("", ""), sslyze(empty, first)] {
            assert!(
                scan("sslyze.json", &text).not_understood.is_some(),
                "{text}"
            );
        }
        let found = scan(
            "sslscan.xml",
            "<document><ssltest host=\"a.test\" port=\"443\"><protocol type=\"ssl\" version=\"2\" \
             enabled=\"0\"/><cipher status=\"rejected\" sslversion=\"TLSv1.0\" \
             cipher=\"RC4-MD5\"/></ssltest></document>",
        );
        assert!(found.assets.is_empty() && !said(&found));
    }

    /// A refusal is one in whichever letters and at whichever place, and a
    /// suite that is offered is read in whichever order of the words.
    #[test]
    fn a_refusal_of_testssl_counts_wherever_it_stands() {
        let suites_of = |findings: &[&str]| {
            let mut rows = vec![("TLS1_2", "OK", "offered")];
            rows.extend(findings.iter().map(|f| ("cipher-tls1_2_x0a", "OK", *f)));
            let [flat, sections, csv] = testssl_forms(&rows).map(|(name, text)| {
                let found = scan(name, &text);
                assert!(!said(&found), "{name} {findings:?}");
                suites(services(&found)[0]).join(" ")
            });
            assert!(flat == sections && flat == csv, "{findings:?}");
            flat
        };
        let good = "TLSv1.2   xc030   ECDHE-RSA-AES256-GCM-SHA384   ECDH 253   AESGCM   256   \
                    TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384";
        let strong = "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384";
        for no in [
            "NOT offered: TLS_RSA_WITH_3DES_EDE_CBC_SHA",
            "x003c  not offered  TLS_RSA_WITH_AES_128_CBC_SHA256",
            "TLSv1.2 xc030 ECDHE-RSA-AES256-GCM-SHA384 NOT A/V",
            "TLSv1.2 xc030 not a/v TLS_RSA_WITH_3DES_EDE_CBC_SHA",
            "not   offered: TLS_RSA_WITH_3DES_EDE_CBC_SHA",
            "not supported: TLS_RSA_WITH_RC4_128_SHA",
            "unavailable: TLS_RSA_WITH_RC4_128_MD5",
        ] {
            assert_eq!(suites_of(&[no]), "", "{no}");
            assert_eq!(suites_of(&[no, good]), strong, "{no}");
            assert_eq!(suites_of(&[good, no]), strong, "{no}");
        }
        let weak = "TLS_RSA_WITH_3DES_EDE_CBC_SHA";
        for yes in [
            format!("{weak} (DES-CBC3-SHA)"),
            format!("{weak} offered (deprecated)"),
            format!("offered: {weak}"),
            format!("offered ({weak}) by the server"),
        ] {
            assert_eq!(suites_of(&[&yes]), weak, "{yes}");
            assert_eq!(suites_of(&[&yes, &format!("not offered: {weak}")]), weak);
        }
        // Offered, and by no name that is known.
        let open = Some("the name of a cipher suite that the server takes".to_string());
        let rows = [
            ("TLS1_2", "OK", "offered"),
            ("cipher-tls1_2_x0a", "OK", "strange answer"),
        ];
        assert_eq!(testssl_says(&rows, "server.notKnown"), (open, true));
    }

    #[test]
    fn testssl_is_read_in_its_three_forms() {
        let rows = [
            ("SSLv3", "not offered"),
            ("TLS1", "offered (deprecated)"),
            ("TLS1_2", "offered"),
            ("TLS1_3", "offered with final"),
            ("cipherlist_NULL", "not offered"),
            ("cipherlist_EXPORT", "offered"),
            (
                "cipher-tls1_2_xc030",
                "TLSv1.2   xc030   ECDHE-RSA-AES256-GCM-SHA384   ECDH 253   AESGCM   256   \
                 TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            ),
            (
                "cipher-tls1_2_x33",
                "TLSv1.2   x33   DHE-RSA-AES128-SHA   DH 1024   AES   128   \
                 TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
            ),
            ("FS_KEMs", "X25519MLKEM768"),
            ("FS_ECDHE_curves", "prime256v1 X25519"),
            ("cert_keySize <hostCert#1>", "EC 256 bits (curve P-256)"),
            ("cert_signatureAlgorithm <hostCert#1>", "ECDSA with SHA256"),
        ];
        let (host, port) = ("scan.interop.test/192.0.2.9", "443");
        let object = |id: &str, finding: &str, place: bool| {
            let place = if place {
                format!("\"ip\": \"{host}\", \"port\": \"{port}\", ")
            } else {
                String::new()
            };
            format!(
                "{{\"id\": \"{id}\", {place}\"severity\": \"INFO\", \"finding\": \"{finding}\"}}"
            )
        };
        let flat: Vec<String> = rows.iter().map(|(i, f)| object(i, f, true)).collect();
        let pretty: Vec<String> = rows.iter().map(|(i, f)| object(i, f, false)).collect();
        let csv: Vec<String> = rows
            .iter()
            .map(|(i, f)| format!("\"{i}\",\"{host}\",\"{port}\",\"INFO\",\"{f}\",\"\",\"\""))
            .collect();
        for (name, text) in [
            ("flat.json", format!("[\n{}\n]\n", flat.join(",\n"))),
            (
                "pretty.json",
                format!(
                    "{{\"Invocation\": \"testssl.sh\", \"scanResult\": [{{\n\"targetHost\": \"a\", \
                     \"ip\": \"192.0.2.9\", \"port\": \"443\", \"protocols\": [{}], \
                     \"ciphers\": [{}]}}]}}\n",
                    pretty[..4].join(","),
                    pretty[4..].join(",")
                ),
            ),
            (
                "result.csv",
                format!(
                    "\"id\",\"fqdn/ip\",\"port\",\"severity\",\"finding\",\"cve\",\"cwe\"\n{}\n",
                    csv.join("\n")
                ),
            ),
        ] {
            let found = scan(name, &text);
            let tls = service(&found, "TLS at 192.0.2.9, port 443, as testssl.sh saw it");
            assert_eq!(
                note(tls, "tls.versions"),
                Some("TLS 1.0, TLS 1.2, TLS 1.3"),
                "{name}"
            );
            assert_eq!(
                note(tls, "tls.groups"),
                Some("X25519MLKEM768, prime256v1, X25519")
            );
            assert!(note(tls, "tls.permits.export").is_some());
            assert_eq!(note(tls, "tls.permits.null"), None);
            assert_eq!(suites(tls).len(), 2, "{name}");
            let known = algorithms(&found);
            for algorithm in ["FFDH-1024", "ECDSA-P-256", "ECDSA-SHA-256"] {
                assert!(known.contains(&algorithm), "{name} {algorithm}: {known:?}");
            }
        }
    }

    /// A run that tests for one attack alone has no other row that says what the
    /// server offers.
    #[test]
    fn what_a_test_for_an_attack_says_to_be_offered_is_reported() {
        let service = ("service", "INFO", "HTTP");
        let says = |rows: &[Row<'_>], property: &str| {
            let mut rows = rows.to_vec();
            rows.insert(0, service);
            testssl_says(&rows, property)
        };
        let old = Some("SSL 2.0".to_string());
        let advice = "Make sure you don't use this certificate elsewhere, see https://a.test";
        for (rest, severity) in [
            ("SSLv2 offered, but could not detect a cipher.", "HIGH"),
            ("VULNERABLE, SSLv2 offered with 5 ciphers.", "CRITICAL"),
        ] {
            let finding = format!("{rest} {advice}");
            assert_eq!(
                says(&[("DROWN", severity, &finding)], "tls.versions"),
                (old.clone(), false),
                "{rest}"
            );
        }
        for (finding, version) in [
            ("uses 64 bit block ciphers", None),
            ("uses 64 bit block ciphers for SSLv2 and above", old.clone()),
            ("uses 64 bit block ciphers with SSLv2 only", old),
        ] {
            let row = ("SWEET32", "LOW", finding);
            assert_eq!(says(&[row], "tls.versions"), (version, true), "{finding}");
            assert_eq!(
                says(&[row], "server.notKnown").0.as_deref(),
                Some("the names of the weak cipher suites that the scanner found")
            );
            // The names stand in another row.
            let named = ("RC4", "HIGH", "VULNERABLE, Detected ciphers: RC4-SHA");
            assert!(says(&[row, named], "server.notKnown").1);
            let list = ("cipherorder_TLSv1_2", "INFO", "DES-CBC3-SHA");
            assert_eq!(says(&[row, list], "server.notKnown"), (None, false));
        }

        let groups = |rows: &[Row<'_>]| {
            let mut rows = rows.to_vec();
            rows.insert(0, service);
            testssl_forms(&rows).map(|(name, text)| {
                let found = scan(name, &text);
                assert!(!said(&found), "{name} {rows:?}");
                algorithms(&found).join(" ")
            })
        };
        let not = (
            "LOGJAM",
            "OK",
            "not vulnerable, no DH EXPORT ciphers, no DH key detected with <= TLS 1.2",
        );
        let few = "no DH EXPORT ciphers, no common prime but Unknown DH group (768 bits) has only \
                   768 bits, ";
        for (row, group) in [
            (("LOGJAM", "CRITICAL", few), "FFDH-768"),
            (
                ("LOGJAM-common_primes", "HIGH", "RFC2409/Oakley Group 2"),
                "FFDH-modp1024",
            ),
            (("LOGJAM-common_primes", "OK", "--"), ""),
            (
                (
                    "LOGJAM-common_primes",
                    "OK",
                    "no DH key detected with <= TLS 1.2",
                ),
                "",
            ),
            (
                ("LOGJAM-common_primes", "OK", "no DH key with <= TLS 1.2"),
                "",
            ),
        ] {
            assert_eq!(groups(&[not, row]), [group; 3], "{row:?}");
        }
        // A server that has none of it, and a row that has no answer.
        for (id, finding) in [
            ("DROWN", "not vulnerable on this host and port"),
            ("SWEET32", "not vulnerable"),
        ] {
            for (name, text) in testssl_forms(&[service, (id, "OK", finding)]) {
                let found = scan(name, &text);
                assert!(found.assets.is_empty() && !said(&found), "{name} {id}");
            }
        }
        // Cut off in the row.
        let finding = format!("SSLv2 offered, but could not detect a cipher. {advice}");
        for (name, text) in testssl_forms(&[service, ("DROWN", "HIGH", &finding)]) {
            let end = text.find("detect").expect("the finding");
            assert!(said(&scan(name, &text[..end])), "{name}");
        }
    }

    /// `sslv2-drown` of nmap lists the ciphers of SSL 2.0 as `sslv2` does.
    #[test]
    fn the_script_for_drown_says_that_ssl_2_is_offered() {
        let script = |tables: &str| {
            format!(
                "<script id=\"sslv2-drown\" output=\"&#xa;  vulns: \">{tables}<table \
                 key=\"vulns\"><table key=\"CVE-2016-0800\"><elem key=\"title\">OpenSSL: \
                 Cross-protocol attack on TLS using SSLv2 (DROWN)</elem></table></table></script>"
            )
        };
        let list = |key: &str| {
            format!("<table key=\"{key}\">\n<elem>SSL2_RC4_128_WITH_MD5</elem>\n</table>\n")
        };
        for key in ["ciphers", "forced_ciphers"] {
            let both = format!("{}{CIPHERS}", script(&list(key)));
            let found = scan("scan.xml", &nmap_port(&both));
            let tls = services(&found)[0];
            assert_eq!(note(tls, "tls.versions"), Some("SSL 2.0, TLS 1.2"));
            assert!(suites(tls).contains(&"SSL_CK_RC4_128_WITH_MD5"), "{key}");
            assert!(!found.partly_read);
        }
        // Without a cipher it does not tell whether the server offers it.
        let odd = format!("{}{CIPHERS}", script(""));
        let found = scan("scan.xml", &nmap_port(&odd));
        let tls = services(&found)[0];
        assert_eq!(note(tls, "tls.versions"), Some("TLS 1.2"));
        assert_eq!(note(tls, "server.notKnown"), Some("SSL 2.0"));
        assert!(found.partly_read);
        let commented = format!("<!-- {} -->{CIPHERS}", script(&list("ciphers")));
        let found = scan("scan.xml", &nmap_port(&commented));
        assert_eq!(note(services(&found)[0], "tls.versions"), Some("TLS 1.2"));
        assert!(!found.partly_read);
    }

    /// A size of 256 bits belongs to more than one curve. testssl.sh 3.2
    /// writes only the size, and sslscan writes half of it beside the name.
    #[test]
    fn a_curve_of_a_certificate_is_named_only_where_it_is_stated() {
        let row = |finding: &str| {
            format!(
                "[{{\"id\": \"TLS1_2\", \"ip\": \"a.test/192.0.2.9\", \"port\": \"443\", \
                 \"finding\": \"offered\"}}, {{\"id\": \"cert_keySize\", \"ip\": \
                 \"a.test/192.0.2.9\", \"port\": \"443\", \"finding\": \"{finding}\"}}]"
            )
        };
        for (finding, name, bits) in [
            ("EC 256 bits", "ECDSA", Some(256)),
            ("EC 521 bits", "ECDSA", Some(521)),
            ("EC 256 bits (curve P-256)", "ECDSA-P-256", None),
            (
                "EC 256 bits (curve brainpoolP256r1)",
                "ECDSA-brainpoolP256r1",
                None,
            ),
            ("EdDSA Ed25519", "Ed25519", None),
            ("ML-DSA ML-DSA-65", "ML-DSA-65", None),
            ("RSA 2048 bits", "RSA-2048", Some(2048)),
        ] {
            let found = scan("result.json", &row(finding));
            let key = found
                .assets
                .iter()
                .find_map(|asset| asset.spec().filter(|spec| spec.name() == name));
            let key = key.unwrap_or_else(|| panic!("{finding}: {:?}", algorithms(&found)));
            assert_eq!(key.key_bits, bits, "{finding}");
            assert_eq!(algorithms(&found).len(), 1, "{finding}");
        }
        for (key, name) in [
            (
                r#"type="EC" curve_name="brainpoolP512r1" bits="256""#,
                "ECDSA-brainpoolP512r1",
            ),
            (
                r#"type="EC" curve_name="prime256v1" bits="128""#,
                "ECDSA-P-256",
            ),
            (
                r#"type="EC" curve_name="secp521r1" bits="260""#,
                "ECDSA-P-521",
            ),
            // No name of a curve: nothing is said of it.
            (r#"type="EC" bits="128""#, "ECDSA"),
        ] {
            let text = format!(
                "<document><ssltest host=\"a.test\" port=\"443\">\
                 <protocol type=\"tls\" version=\"1.2\" enabled=\"1\" />\
                 <certificates><certificate><pk error=\"false\" {key} /></certificate>\
                 </certificates></ssltest></document>"
            );
            assert_eq!(algorithms(&scan("result.xml", &text)), [name], "{key}");
        }
    }

    #[test]
    fn a_scanner_says_which_program_and_which_system_answered() {
        let text = r#"<nmaprun scanner="nmap" version="7.95">
<host><address addr="192.0.2.10" addrtype="ipv4"/><hostnames><hostname name="shop.example" type="user"/><hostname name="web.example" type="PTR"/></hostnames>
<ports><port protocol="tcp" portid="443"><state state="open"/><service name="http" product="nginx" version="1.24.0" tunnel="ssl" method="probed" conf="10"><cpe>cpe:/a:igor_sysoev:nginx:1.24.0</cpe></service>
<script id="ssl-enum-ciphers"><table key="TLSv1.2"><table key="ciphers"><table><elem key="name">TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256</elem><elem key="kex_info">secp256r1</elem></table></table></table></script></port></ports>
<os><osmatch name="Linux 5.15" accuracy="98" line="1"><osclass type="general purpose" vendor="Linux" osfamily="Linux" accuracy="98"><cpe>cpe:/o:linux:linux_kernel:5.15</cpe></osclass></osmatch><osmatch name="Linux 6.1" accuracy="90" line="2"/></os></host></nmaprun>
"#;
        let found = scan("scan.xml", text);
        let tls = service(&found, "TLS at 192.0.2.10, port 443, as nmap saw it");
        for (name, value) in [
            ("server.hostName", "shop.example, web.example"),
            ("server.product", "nginx"),
            ("server.version", "1.24.0"),
            ("server.cpe", "cpe:/a:igor_sysoev:nginx:1.24.0"),
            ("server.system", "Linux 5.15"),
            ("server.system.accuracy", "98"),
            ("server.system.cpe", "cpe:/o:linux:linux_kernel:5.15"),
        ] {
            assert_eq!(note(tls, name), Some(value), "{name}");
        }
        assert!(algorithms(&found).contains(&"ECDHE-P-256"));
        // Text with other signs in it is not repeated, and that is said.
        let odd = text.replace("product=\"nginx\"", "product=\"a &lt;b&gt; filler\"");
        let found = scan("scan.xml", &odd);
        let tls = service(&found, "TLS at 192.0.2.10, port 443, as nmap saw it");
        assert_eq!(
            note(tls, "server.product"),
            Some("stated in a form that is not repeated here")
        );
        assert!(!format!("{:?}", found.assets).contains("filler"));
    }

    #[test]
    fn sslyze_and_ssh_audit_are_read() {
        let suite = |name: &str, key: &str| {
            format!("{{\"cipher_suite\": {{\"name\": \"{name}\"}}, \"ephemeral_key\": {key}}}")
        };
        let accepted = |suites: &[String]| {
            format!(
                "{{\"status\": \"COMPLETED\", \"result\": {{\"accepted_cipher_suites\": [{}], \
                 \"rejected_cipher_suites\": [{}]}}}}",
                suites.join(","),
                suite("TLS_RSA_WITH_NULL_MD5", "null")
            )
        };
        let text = format!(
            "{{\"server_scan_results\": [{{\"server_location\": {{\"hostname\": \"a\", \"port\": 443, \
             \"ip_address\": \"2001:db8::1\"}}, \"scan_result\": {{\
             \"tls_1_0_cipher_suites\": {}, \"tls_1_1_cipher_suites\": {}, \
             \"tls_1_2_cipher_suites\": {}, \"supported_groups\": {{\"result\": {{\
             \"supported_elliptic_curve_groups\": [\"x25519\"], \
             \"rejected_elliptic_curve_groups\": [\"secp521r1\"], \
             \"supported_post_quantum_groups\": [\"X25519MLKEM768\"]}}}}}}}}]}}",
            accepted(&[suite("TLS_RSA_WITH_3DES_EDE_CBC_SHA", "null")]),
            accepted(&[]),
            accepted(&[
                suite(
                    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
                    "{\"type_name\": \"ECDH\", \"size\": 256, \"curve_name\": \"secp256r1\"}"
                ),
                suite(
                    "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
                    "{\"type_name\": \"DH\", \"size\": 1024}"
                )
            ]),
        );
        let found = scan("sslyze.json", &text);
        let tls = service(&found, "TLS at 2001:db8::1, port 443, as SSLyze saw it");
        assert_eq!(note(tls, "tls.versions"), Some("TLS 1.0, TLS 1.2"));
        assert_eq!(
            note(tls, "tls.groups"),
            Some("secp256r1, x25519, X25519MLKEM768")
        );
        assert_eq!(suites(tls).len(), 3);
        assert!(algorithms(&found).contains(&"FFDH-1024"));

        let one = r#"{"banner": {"software": "OpenSSH_5.6"}, "target": "[2001:db8::2]:22",
            "kex": [{"algorithm": "diffie-hellman-group14-sha1"}],
            "key": [{"algorithm": "ssh-rsa", "keysize": 1024}],
            "enc": [{"algorithm": "arcfour"}], "mac": [{"algorithm": "hmac-md5"}]}"#;
        for text in [one.to_string(), format!("[{one}, {one}]")] {
            let found = scan("audit.json", &text);
            let ssh = service(&found, "SSH at 2001:db8::2, port 22, as ssh-audit saw it");
            assert_eq!(note(ssh, "ssh.software"), Some("OpenSSH_5.6"));
            assert_eq!(note(ssh, "ssh.ciphers"), Some("arcfour"));
            assert!(algorithms(&found)
                .iter()
                .any(|name| name.starts_with("RSA-") && name.ends_with("-1024")));
        }
    }

    const CIPHERS: &str = r#"<script id="ssl-enum-ciphers"><table key="TLSv1.2"><table key="ciphers"><table><elem key="name">TLS_RSA_WITH_AES_128_CBC_SHA</elem></table></table></table></script>"#;

    /// nmap writes `runstats` behind the last host (`nmap.dtd`), and a scan
    /// that was stopped with Ctrl-C has none.
    #[test]
    fn a_scan_of_nmap_that_did_not_come_to_its_end_is_said() {
        let open = nmap_open(CIPHERS);
        let whole = format!("{open}{END}");
        // Whether the server is listed, and whether something is missing.
        let read = |text: &str| {
            let found = scan("scan.xml", text);
            let versions = services(&found)
                .first()
                .and_then(|tls| note(tls, "tls.versions").map(str::to_string));
            (versions.as_deref() == Some("TLS 1.2"), found.partly_read)
        };
        for text in [
            whole.clone(),
            // `exit` can be missing, and results can stand in one file.
            format!("{open}<runstats><finished time=\"1\"/><hosts/></runstats></nmaprun>"),
            format!(
                "{open}<runstats >\n<finished\n time='1' exit='success' />\n</runstats></nmaprun>"
            ),
            format!("{whole}{whole}"),
            whole.replacen("<host>", "<host timedout=\"false\">", 1),
        ] {
            assert_eq!(read(&text), (true, false), "{text}");
        }
        for text in [
            open.clone(),
            format!("{open}</nmaprun>\n"),
            format!("{open}<!-- <runstats><finished time=\"1\"/> --></nmaprun>\n"),
            format!("{open}<runstats><finished time=\"1\" exit=\"error\" errormsg=\"x\"/><hosts/></runstats></nmaprun>"),
            format!("{open}<runstats><hosts total=\"1\"/></runstats></nmaprun>"),
            format!("{open}<runstats><finished time=\"1\" exit=\"success\"/>"),
            // One of two results.
            format!("{open}{whole}"),
            format!("{whole}{open}"),
            // A host that nmap gave up (`--host-timeout`).
            whole.replacen("<host>", "<host timedout=\"true\">", 1),
        ] {
            assert_eq!(read(&text), (true, true), "{text}");
        }
    }

    /// nmap itself writes a comment in front of the scan.
    #[test]
    fn what_stands_in_a_comment_of_nmap_does_not_count() {
        let whole = format!("{}{END}", nmap_open(CIPHERS));
        let start = whole.find("<host>").unwrap();
        let end = whole.find("</host>").unwrap() + "</host>".len();
        let (before, rest) = whole.split_at(start);
        let (host, behind) = rest.split_at(end - start);
        let read = |text: &str| {
            let found = scan("scan.xml", text);
            let lines: Vec<Option<u32>> = services(&found)
                .iter()
                .map(|server| server.occurrences[0].line)
                .collect();
            (lines, found.partly_read)
        };
        let (line, said) = read(&whole);
        assert_eq!((line.len(), said), (1, false));
        // A comment in front moves the server down by its lines only.
        let text = format!("{before}<!-- Nmap 7.92 scan\n initiated -->{host}{behind}");
        assert_eq!(read(&text), (vec![line[0].map(|line| line + 1)], false));
        // The server alone, and the end of the scan alone.
        let text = format!("{before}<!-- {host} -->{behind}");
        assert_eq!(read(&text), (vec![], false));
        let text = format!("{before}{host}<!-- {behind} -->");
        assert_eq!(read(&text), (line.clone(), true));
        // A comment that does not end takes what is behind it with it.
        let text = format!("{before}{host}<!-- {behind}");
        assert_eq!(read(&text), (line, true));
    }

    #[test]
    fn a_script_of_nmap_without_an_answer_is_said() {
        let failed = |id: &str| {
            format!(
                "<script id=\"{id}\" output=\"ERROR: Script execution failed (use -d to debug)\"/>"
            )
        };
        let old = "<script id=\"sslv2\"><elem>SSLv2 supported</elem></script>";
        let lists = "<script id=\"ssh2-enum-algos\"><table key=\"encryption_algorithms\">\
                     <elem>aes128-ctr</elem></table></script>";
        let key = "<script id=\"ssh-hostkey\"><table><elem key=\"type\">ssh-rsa</elem>\
                   <elem key=\"bits\">2048</elem></table></script>";
        let later = "SSL 3.0 and all later versions, and their cipher suites";
        // The answer of nmap 6.00 is a text alone, which is not read.
        let text = "<script id=\"ssl-enum-ciphers\" output=\"&#xa;  SSLv3&#xa;    Ciphers (1)&#xa;\
                    \u{20}     TLS_RSA_WITH_RC4_128_MD5 - unknown strength\"/>";
        for (bad, good, open) in [
            (failed("ssl-enum-ciphers"), old, later),
            (text.to_string(), old, later),
            (failed("sslv2"), CIPHERS, "SSL 2.0"),
            (failed("ssh-hostkey"), lists, "the host keys"),
            (failed("ssh2-enum-algos"), key, "the lists of algorithms"),
        ] {
            for scripts in [format!("{bad}{good}"), format!("{good}{bad}")] {
                let found = scan("scan.xml", &nmap_port(&scripts));
                assert_eq!(services(&found).len(), 1, "{scripts}");
                let note = note(services(&found)[0], "server.notKnown");
                assert_eq!(note, Some(open), "{scripts}");
                assert!(found.partly_read, "{scripts}");
            }
            // Alone it gives no entry, and the file is said.
            let found = scan("scan.xml", &nmap_port(&bad));
            assert!(services(&found).is_empty() && found.partly_read, "{bad}");
        }
        // The opposite: good answers, and a script that this tool never reads.
        let scripts = format!("{old}{CIPHERS}{lists}{key}{}", failed("http-title"));
        let found = scan("scan.xml", &nmap_port(&scripts));
        assert_eq!(services(&found).len(), 2);
        assert!(!found.partly_read);
        for asset in services(&found) {
            assert_eq!(note(asset, "server.notKnown"), None);
        }
    }

    /// The names of the draft of SSL 2.0, whichever way a scanner gives them.
    #[test]
    fn a_cipher_of_ssl_2_is_no_suite_of_tls() {
        for (number, openssl, name, cipher, hash) in [
            ("010080", "RC4-MD5", "RC4_128_WITH_MD5", "RC4-128", "MD5"),
            (
                "020080",
                "EXP-RC4-MD5",
                "RC4_128_EXPORT40_WITH_MD5",
                "RC4-40",
                "MD5",
            ),
            (
                "030080",
                "RC2-CBC-MD5",
                "RC2_128_CBC_WITH_MD5",
                "RC2-128-CBC",
                "MD5",
            ),
            (
                "040080",
                "EXP-RC2-CBC-MD5",
                "RC2_128_CBC_EXPORT40_WITH_MD5",
                "RC2-40-CBC",
                "MD5",
            ),
            (
                "050080",
                "IDEA-CBC-MD5",
                "IDEA_128_CBC_WITH_MD5",
                "IDEA-CBC",
                "MD5",
            ),
            (
                "060040",
                "DES-CBC-MD5",
                "DES_64_CBC_WITH_MD5",
                "DES-CBC",
                "MD5",
            ),
            (
                "060140",
                "DES-CBC-SHA",
                "DES_64_CBC_WITH_SHA",
                "DES-CBC",
                "SHA-1",
            ),
            (
                "0700c0",
                "DES-CBC3-MD5",
                "DES_192_EDE3_CBC_WITH_MD5",
                "3DES-168-CBC",
                "MD5",
            ),
            (
                "0701c0",
                "DES-CBC3-SHA",
                "DES_192_EDE3_CBC_WITH_SHA",
                "3DES-168-CBC",
                "SHA-1",
            ),
            ("080080", "RC4-64-MD5", "RC4_64_WITH_MD5", "RC4-64", "MD5"),
        ] {
            let draft = format!("SSL_CK_{name}");
            let row = format!("SSLv2     x{number} {openssl}       RSA    X    128 ");
            let flat = |id: &str, finding: &str| {
                let [(_, text), ..] = testssl_forms(&[(id, "INFO", finding)]);
                text
            };
            let id = format!("cipher-ssl2_x{number}");
            for (file, text) in [
                (
                    "nmap.xml",
                    nmap_port(&format!(
                        "<script id=\"sslv2\"><elem>SSLv2 supported</elem><table key=\"ciphers\">\
                         <elem>SSL2_{name}</elem></table></script>"
                    )),
                ),
                ("named.json", flat(&id, &format!("{row} {draft}"))),
                ("number.json", flat(&id, &row)),
                (
                    "list.json",
                    flat("supportedciphers_SSLv2", &format!("{openssl} ")),
                ),
                (
                    "sslyze.json",
                    format!(
                        "{{\"server_scan_results\": [{{\"server_location\": {{\"port\": 443, \
                         \"ip_address\": \"192.0.2.1\"}}, \"scan_result\": {{\
                         \"ssl_2_0_cipher_suites\": {{\"result\": {{\"accepted_cipher_suites\": \
                         [{{\"cipher_suite\": {{\"name\": \"{draft}\"}}}}]}}}}}}}}]}}"
                    ),
                ),
            ] {
                let found = scan(file, &text);
                let tls = services(&found);
                assert_eq!(suites(tls[0]), [draft.as_str()], "{file} {openssl}");
                let mut known = algorithms(&found);
                known.sort_unstable();
                // The same two entries for RSA as for a suite of TLS that sends
                // its key under the RSA key of the server.
                let mut right = [cipher, hash, "RSA", "RSA-PKCS1-1.5"];
                right.sort_unstable();
                assert_eq!(known, right, "{file} {openssl}");
                assert_eq!(
                    note(tls[0], "tls.permits.export").is_some(),
                    name.contains("EXPORT40"),
                    "{file} {openssl}"
                );
            }
        }
        // Up to nmap 6.47 one name stands for both kinds of RC2.
        let script = "<script id=\"sslv2\"><elem>SSLv2 supported</elem><table key=\"ciphers\">\
                      <elem>SSL2_RC2_CBC_128_CBC_WITH_MD5</elem></table></script>";
        let found = scan("scan.xml", &nmap_port(script));
        assert_eq!(suites(services(&found)[0]), ["SSL_CK_RC2_128_CBC_WITH_MD5"]);
        // The suite of TLS with the same name of OpenSSL stays one of TLS, and
        // a number that nobody knows is said.
        let rows = [
            (
                "cipher-ssl2_x010080",
                "HIGH",
                "SSLv2   x010080 RC4-MD5   RSA   RC4   128   SSL_CK_RC4_128_WITH_MD5",
            ),
            (
                "cipher-tls1_x04",
                "HIGH",
                "TLSv1   x04     RC4-MD5   RSA   RC4   128   TLS_RSA_WITH_RC4_128_MD5",
            ),
            (
                "cipher-ssl2_xff8000",
                "INFO",
                "SSLv2   xff8000 DES-CFB-M1 RSA  DES   64    SSL_CK_DES_64_CFB64_WITH_MD5_1",
            ),
        ];
        for (name, text) in testssl_forms(&rows) {
            let found = scan(name, &text);
            let tls = services(&found)[0];
            assert_eq!(
                suites(tls),
                ["SSL_CK_RC4_128_WITH_MD5", "TLS_RSA_WITH_RC4_128_MD5"]
            );
            assert!(note(tls, "tls.cipherSuites.notRecognised").is_some());
        }
    }

    /// The texts of `run_protocols` in testssl.sh 3.0.10 and 3.2.5.
    #[test]
    fn a_version_that_testssl_could_not_test_is_said() {
        let (yes, no, neither) = (Some(true), Some(false), None);
        for (id, rating, finding, answer) in [
            ("SSLv2", "CRITICAL", "vulnerable with 7 ciphers", yes),
            ("SSLv2", "HIGH", "offered, no cipher", yes),
            ("SSLv2", "CRITICAL", "offered", yes),
            (
                "SSLv3",
                "HIGH",
                "supported but couldn't detect a cipher (may need debugging)",
                yes,
            ),
            ("TLS1", "LOW", "offered (deprecated)", yes),
            ("TLS1_3", "OK", "offered with draft 28, draft 27", yes),
            ("SSLv2", "OK", "not offered", no),
            ("SSLv2", "OK", "likely not offered", no),
            ("SSLv3", "OK", "not offered", no),
            (
                "TLS1",
                "CRITICAL",
                "not offered, and downgraded to SSLv3 rather than TLSv1.0",
                no,
            ),
            (
                "TLS1_1",
                "CRITICAL",
                "TLSv1.1 is not offered, and downgraded to a weaker protocol",
                no,
            ),
            (
                "TLS1_2",
                "CRITICAL",
                "connection failed rather than downgrading to TLSv1.1",
                no,
            ),
            (
                "SSLv3",
                "CRITICAL",
                "server responded with higher version number (TLSv1.2) than requested by client",
                no,
            ),
            (
                "TLS1_2",
                "CRITICAL",
                "server responded with version number 03.01",
                no,
            ),
            (
                "SSLv2",
                "WARN",
                "couldn't be tested, socket problem",
                neither,
            ),
            (
                "SSLv2",
                "WARN",
                "received a strange SSLv2 reply (rerun with DEBUG>=2)",
                neither,
            ),
            (
                "SSLv3",
                "WARN",
                "not tested due to lack of local support",
                neither,
            ),
            (
                "SSLv3",
                "WARN",
                "SSL downgraded to STARTTLS plaintext",
                neither,
            ),
            (
                "TLS1",
                "WARN",
                "TLS downgraded to STARTTLS plaintext",
                neither,
            ),
            (
                "TLS1_1",
                "WARN",
                "received 4xx/5xx after STARTTLS handshake, rerun with DEBUG>=2 or --ssl-native",
                neither,
            ),
            ("TLS1_2", "MEDIUM", "strange, server 0305", neither),
            ("TLS1_3", "WARN", "unexpected results", neither),
        ] {
            let label = match id {
                "SSLv2" => "SSL 2.0",
                "SSLv3" => "SSL 3.0",
                "TLS1" => "TLS 1.0",
                "TLS1_1" => "TLS 1.1",
                "TLS1_2" => "TLS 1.2",
                _ => "TLS 1.3",
            };
            // Another version beside it, which the server takes.
            let (other, sure) = match id {
                "TLS1_3" => ("TLS1_2", "TLS 1.2"),
                _ => ("TLS1_3", "TLS 1.3"),
            };
            let rows = [(other, "OK", "offered with final"), (id, rating, finding)];
            let (versions, partly) = testssl_says(&rows, "tls.versions");
            let right = if answer == yes {
                format!("{sure}, {label}")
            } else {
                sure.to_string()
            };
            let mut found: Vec<&str> = versions.as_deref().unwrap_or("").split(", ").collect();
            found.sort_unstable();
            let mut wanted: Vec<&str> = right.split(", ").collect();
            wanted.sort_unstable();
            assert_eq!(found, wanted, "{id} {finding}");
            assert_eq!(partly, answer == neither, "{id} {finding}");
            let (open, _) = testssl_says(&rows, "server.notKnown");
            assert_eq!(
                open.as_deref(),
                (answer == neither).then_some(label),
                "{id} {finding}"
            );
        }
        // A second scan in the same file answers what the first left open.
        let untested = ("SSLv3", "WARN", "not tested due to lack of local support");
        for answer in [("SSLv3", "OK", "not offered"), ("SSLv3", "HIGH", "offered")] {
            let rows = [("TLS1_2", "OK", "offered"), untested, answer];
            assert_eq!(testssl_says(&rows, "server.notKnown"), (None, false));
        }
    }

    #[test]
    fn what_testssl_could_not_find_out_is_said() {
        let good = ("TLS1_2", "OK", "offered");
        for (row, open) in [
            (
                (
                    "FS",
                    "WARN",
                    "tests skipped as you only have 3 FS ciphers on the client site. (5 are required)",
                ),
                "the groups of the key exchange",
            ),
            (
                (
                    "PFS",
                    "WARN",
                    "openssl does not support the pkey utility.",
                ),
                "the groups of the key exchange",
            ),
            (
                (
                    "cipherlist_NULL",
                    "WARN",
                    "SERVER_ERROR, test inconclusive.",
                ),
                "cipher suites without encryption",
            ),
            (
                (
                    "cipherlist_aNULL",
                    "WARN",
                    "Cipher  Anonymous NULL Ciphers (no authentication) (aNULL) not supported by local OpenSSL (openssl)",
                ),
                "cipher suites without authentication",
            ),
            (
                (
                    "cipherlist_EXPORT",
                    "WARN",
                    "SERVER_ERROR, test inconclusive due to MySQL Community Edition (yaSSL) bug.",
                ),
                "export cipher suites",
            ),
            (
                (
                    "cipherlist_LOW",
                    "WARN",
                    "SERVER_ERROR, test inconclusive.",
                ),
                "weak cipher suites",
            ),
            (
                (
                    "RC4",
                    "WARN",
                    "RC4 ciphers not supported by local OpenSSL (openssl)",
                ),
                "RC4",
            ),
            (
                (
                    "host_certificate_Problem",
                    "WARN",
                    "Could not retrieve host certificate!",
                ),
                "the certificate",
            ),
            (
                (
                    "scanProblem",
                    "WARN",
                    "Client problem: No server certificate could be retrieved. Thus we can't continue with server defaults.",
                ),
                "the certificate",
            ),
            (
                (
                    "scanProblem",
                    "FATAL",
                    "Couldn't connect to 192.0.2.9:443, proceeding with next IP (if any)",
                ),
                "the rest of the scan, which was broken off",
            ),
            (
                ("scanTime", "WARN", "Scan interrupted"),
                "the rest of the scan, which was broken off",
            ),
            (
                (
                    "optimal_proto",
                    "WARN",
                    "Your OpenSSL cannot connect to 192.0.2.9:443.",
                ),
                "whether each answer is right, since the scanner had trouble to connect",
            ),
            (
                ("cert_keySize", "WARN", "8192 bits (Odd)"),
                "the key of the certificate",
            ),
        ] {
            let (note, partly) = testssl_says(&[good, row], "server.notKnown");
            assert_eq!(note.as_deref(), Some(open), "{row:?}");
            assert!(partly, "{row:?}");
            // Alone it is no server that takes TLS, and the file is said.
            let answer = testssl_says(&[row], "server.notKnown");
            assert_eq!(answer, (None, true), "{row:?}");
        }
        // The opposite: the same rows with an answer, and warnings about
        // something that this tool does not list.
        for row in [
            ("FS", "OK", "offered"),
            ("FS", "MEDIUM", "not offered"),
            ("cipherlist_NULL", "OK", "not offered"),
            ("cipherlist_LOW", "OK", "not offered"),
            ("RC4", "OK", "not vulnerable"),
            ("scanTime", "INFO", "75"),
            (
                "scanProblem",
                "WARN",
                "HTTP header was repeatedly zero due to missing X448 curve.",
            ),
            (
                "optimal_proto",
                "INFO",
                "a.test:443 appears to support TLS 1.3 ONLY, switching from a to b automagically",
            ),
            ("ALPN", "WARN", "not tested as openssl does not support it"),
            ("HTTP_status_code", "WARN", "HTTP header request failed"),
        ] {
            assert_eq!(
                testssl_says(&[good, row], "server.notKnown"),
                (None, false),
                "{row:?}"
            );
        }
    }

    /// "This will only add findings to the output file if a severity is equal
    /// or higher" (manual of testssl.sh, `--severity`).
    #[test]
    fn rows_that_testssl_was_told_to_leave_out_are_said() {
        let open = "what the scanner rates as good, which the file leaves out";
        let bad = [
            ("SSLv3", "HIGH", "offered"),
            ("TLS1", "LOW", "offered (deprecated)"),
        ];
        let [(flat, one), (sections, two), (csv, three)] = testssl_forms(&bad);
        let asked = two.replace("testssl.sh a.test", "testssl.sh --severity LOW a.test");
        for (name, text) in [(flat, &one), (sections, &asked), (csv, &three)] {
            let found = scan(name, text);
            let tls = services(&found)[0];
            assert_eq!(note(tls, "tls.versions"), Some("SSL 3.0, TLS 1.0"));
            assert_eq!(note(tls, "server.notKnown"), Some(open), "{name}");
            assert!(found.partly_read, "{name}");
        }
        // The opposite: one test alone, whose command line stands there, and
        // rows that are good or neutral beside the bad ones.
        let found = scan(sections, &two);
        assert_eq!(note(services(&found)[0], "server.notKnown"), None);
        assert!(!found.partly_read);
        for row in [
            ("service", "INFO", "HTTP"),
            ("TLS1_3", "OK", "offered with final"),
        ] {
            let rows = [bad[0], bad[1], row];
            assert_eq!(testssl_says(&rows, "server.notKnown"), (None, false));
        }
        // A server without a single row, and headings without any.
        let nothing = "{\"Invocation\": \"testssl.sh --severity HIGH a.test\", \"scanResult\": \
             [{\"targetHost\": \"a.test\", \"ip\": \"192.0.2.9\", \"port\": \"443\", \
             \"protocols\": [], \"vulnerabilities\": []}], \"scanTime\": 60}";
        for (name, text) in [(sections, nothing), (csv, HEADINGS)] {
            let found = scan(name, text);
            assert!(services(&found).is_empty() && said(&found), "{name}");
        }
    }

    #[test]
    fn other_documents_and_odd_values_give_nothing() {
        for (name, text) in [
            ("a.json", "{\"kex\": [], \"enc\": []}".to_string()),
            ("a.json", "[{\"finding\": \"offered\"}]".to_string()),
            ("a.json", "{\"server_scan_results\": 7}".to_string()),
            ("a.json", "{\"kex\": [".to_string()),
            (
                "a.xml",
                "<document><ssltest port=\"1\"/></document>".to_string(),
            ),
            ("a.xml", "<nmaprun></nmaprun>".to_string()),
            (
                "a.csv",
                "\"id\",\"fqdn/ip\",\"port\",\"severity\",\"finding\",\"cve\",\"cwe\"\n\"x\"\n"
                    .to_string(),
            ),
        ] {
            assert!(services(&scan(name, &text)).is_empty(), "{text}");
        }
        // What stands in the place of an address is not repeated.
        let odd = NMAP.replace("192.0.2.7", "not an address, filler");
        let found = scan("scan.xml", &odd);
        assert_eq!(services(&found).len(), 2);
        assert!(!format!("{:?}", found.assets).contains("filler"));
    }
}
