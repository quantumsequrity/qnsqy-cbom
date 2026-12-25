//! The data channel of OpenVPN: which ciphers count, what a tunnel with one
//! static key uses, and what `auth none` leaves without protection.
//!
//! The facts are from openvpn(8) and `options.c` of the versions 2.4 to 2.7.

use std::borrow::Cow;
use std::collections::BTreeSet;

use super::super::conftext::{Line, Sep};
use super::super::keys;
use super::{clip, data_cipher, data_digest, join_clipped, Report, Settings, OPENVPN};
use crate::model::{
    AlgorithmSpec, Asset, AssetKind, Found, Occurrence, ProtocolAsset, ProtocolType, Related,
};

/// The options that OpenVPN takes only together with TLS. With `secret` it
/// does not start when one of them is there
/// (`options_postprocess_verify_ce`).
const OF_TLS: &[&str] = &[
    "client",
    "tls-client",
    "tls-server",
    "server",
    "server-bridge",
    "ca",
    "capath",
    "cert",
    "key",
    "dh",
    "pkcs12",
    "tls-auth",
    "tls-crypt",
    "tls-crypt-v2",
    "tls-cipher",
    "tls-ciphersuites",
];

/// The options that only OpenVPN has, of those that stand in most of its files.
const ONLY_HERE: &[&str] = &[
    "tls-client",
    "tls-server",
    "tls-auth",
    "tls-crypt",
    "tls-crypt-v2",
    "tls-cipher",
    "tls-groups",
    "tls-version-min",
    "tls-version-max",
    "data-ciphers",
    "data-ciphers-fallback",
    "ncp-ciphers",
    "remote-cert-tls",
    "verify-x509-name",
];

/// Whether a file is one of OpenVPN: by its ending, by the kind of its device
/// or by an option that no other program has. `tls-ciphersuites` is a setting
/// of Redis too.
pub(super) fn is_one_of_it(lines: &[Line], extension: &str) -> bool {
    let is_device = |value: &str| value.starts_with("tun") || value.starts_with("tap");
    extension == "ovpn"
        || lines.iter().any(|line| {
            line.sep == Sep::Space
                && (ONLY_HERE.contains(&line.key.as_str())
                    || (matches!(line.key.as_str(), "dev" | "dev-type") && is_device(&line.value)))
        })
}

/// The word of `data-ciphers` for the list that the program itself has (since
/// 2.7).
pub(super) const DEFAULT_LIST: &str = "DEFAULT";

/// What is said of the ciphers where a file of OpenVPN names none.
pub(crate) const NOT_SET: &str = "not set: the list is that of the installed version";

/// The cipher without protection of its own that such a file can lead to:
/// "OpenVPN 2.4 allows AES-256-GCM,AES-128-GCM and BF-CBC when no --cipher and
/// --ncp-ciphers options are present", and 2.5 took it out (`Changes.rst` of
/// 2.5).
const OLD_CIPHER: &str = "BF-CBC, which releases before 2.5 accept where no cipher is set,";

/// The lines without the words `setenv opt` in front of an option: with them
/// an older version passes over an option that it does not know, and every
/// other one takes it as it stands (`add_option`).
pub(super) fn without_setenv_opt(lines: &[Line]) -> Cow<'_, [Line]> {
    let option = |line: &Line| {
        let rest = (line.key == "setenv" && line.sep == Sep::Space)
            .then(|| line.value.strip_prefix("opt"))
            .flatten()
            .filter(|rest| rest.starts_with(char::is_whitespace))?
            .trim_start();
        let (key, value) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
        Some(Line {
            key: key.to_string(),
            value: value.trim_start().to_string(),
            raw: rest.to_string(),
            ..line.clone()
        })
    };
    if !lines.iter().any(|line| option(line).is_some()) {
        return Cow::Borrowed(lines);
    }
    let own = |line: &Line| option(line).unwrap_or_else(|| line.clone());
    Cow::Owned(lines.iter().map(own).collect())
}

/// The words of a value. A quote holds blanks together, and a `#` or `;`
/// where a word starts begins a comment (`parse_line`).
fn words(value: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word: Option<String> = None;
    let mut quote: Option<char> = None;
    for c in value.chars() {
        match quote {
            Some(open) if c == open => quote = None,
            Some(_) => word.get_or_insert_default().push(c),
            None if c.is_whitespace() => words.extend(word.take()),
            None if word.is_none() && matches!(c, '#' | ';') => break,
            None if matches!(c, '"' | '\'') => {
                word.get_or_insert_default();
                quote = Some(c);
            }
            None => word.get_or_insert_default().push(c),
        }
    }
    words.extend(word);
    words
}

/// Whether a cipher protects the data against changes itself (AEAD), so that
/// the setting for the HMAC says nothing of it.
pub(in crate::readers) fn protects_itself(cipher: &str) -> bool {
    let name = cipher.to_ascii_uppercase();
    name.ends_with("GCM") || name.ends_with("POLY1305")
}

/// What the options without a list say of the tunnel of a file.
#[derive(Debug, Default)]
pub(super) struct Tunnel {
    /// `secret`: one static key for both sides, and no TLS
    static_key: Option<u32>,
    /// `ncp-disable`: the ciphers are not negotiated
    no_negotiation: Option<u32>,
    /// The first option for TLS
    tls: Option<u32>,
    /// The last cipher that the file names for a tunnel without negotiation
    cipher: Option<(u32, String)>,
    /// The key in the file has no end
    unclosed: Option<u32>,
    /// `auth` is there: a word of many programs too
    names_a_hash: bool,
    /// `tls-auth` is there, which takes the hash of `auth`, or can be: the file
    /// has another one read (`config`)
    tls_auth: bool,
}

impl Tunnel {
    /// `None` when nothing says that the file is one of OpenVPN: `secret` is
    /// a word of many programs.
    pub(super) fn of(lines: &[Line], extension: &str) -> Option<Self> {
        let mut tunnel = Self::default();
        let mut certain = extension == "ovpn";
        // What stands in the file in place of a file of its own.
        let mut inside: Option<String> = None;
        for line in lines {
            let raw = line.raw.as_str();
            if let Some(end) = &inside {
                certain |= raw.contains("BEGIN OpenVPN Static key");
                if raw.starts_with(end.as_str()) {
                    inside = None;
                    tunnel.unclosed = None;
                }
                continue;
            }
            let block = raw.strip_prefix('<').and_then(|r| r.strip_suffix('>'));
            if let Some(name) = block.filter(|name| !name.starts_with('/')) {
                tunnel.tls_auth |= name == "tls-auth";
                if name == "secret" {
                    tunnel.static_key = Some(line.number);
                    tunnel.unclosed = Some(line.number);
                } else if OF_TLS.contains(&name) {
                    tunnel.tls.get_or_insert(line.number);
                }
                if name != "connection" {
                    inside = Some(format!("</{name}>"));
                }
                continue;
            }
            if line.sep != Sep::Space || raw.ends_with(';') {
                continue;
            }
            let words = words(&line.value);
            let first = words.first().map_or("", String::as_str);
            match line.key.as_str() {
                "secret" => {
                    let direction = words.get(1).is_none_or(|word| word == "0" || word == "1");
                    if !first.is_empty() && direction && words.len() <= 2 {
                        tunnel.static_key = Some(line.number);
                    }
                }
                "ncp-disable" if words.is_empty() => {
                    certain = true;
                    tunnel.no_negotiation = Some(line.number);
                }
                "cipher" | "data-ciphers-fallback" if words.len() == 1 => {
                    certain |= data_cipher(first).is_some();
                    tunnel.cipher = Some((line.number, first.to_string()));
                }
                "data-ciphers" | "ncp-ciphers" => certain = true,
                "allow-deprecated-insecure-static-crypto" => certain = true,
                "dev" | "dev-type" => {
                    certain |= first.starts_with("tun") || first.starts_with("tap");
                }
                "ifconfig" => certain |= words.len() == 2,
                "auth" => tunnel.names_a_hash |= words.len() == 1,
                "config" => tunnel.tls_auth |= words.len() == 1,
                key if OF_TLS.contains(&key) => {
                    tunnel.tls_auth |= key == "tls-auth";
                    tunnel.tls.get_or_insert(line.number);
                }
                _ => {}
            }
        }
        let says =
            tunnel.static_key.is_some() || tunnel.no_negotiation.is_some() || tunnel.names_a_hash;
        (certain && says).then_some(tunnel)
    }

    /// Put it into the settings. `at` is the place of those at the top of the
    /// file. In a document and in a program several examples can stand in one
    /// text, so nothing is taken out there and no default is added. Returns
    /// whether a part of the file could not be read.
    pub(super) fn put_into(
        self,
        all: &mut Vec<Settings>,
        around: &mut Vec<Vec<usize>>,
        at: Option<usize>,
        configuration: bool,
    ) -> bool {
        let (line, is_static) = match (self.static_key, self.no_negotiation) {
            (Some(line), _) if self.tls.is_none() => (line, true),
            (Some(line), _) if configuration => {
                if let (Some(s), Some(tls)) = (at.and_then(|at| all.get_mut(at)), self.tls) {
                    s.void.push(format!(
                        "line {line} (secret): line {tls} is for TLS, and OpenVPN does not start \
                         with both"
                    ));
                }
                let Some(line) = self.no_negotiation else {
                    return self.unclosed.is_some();
                };
                (line, false)
            }
            (None, Some(line)) if configuration => (line, false),
            // The file is one of OpenVPN, so its `auth` counts, also where it
            // names no cipher.
            (None, None) if configuration => {
                if let Some(s) = at.and_then(|at| all.get_mut(at)) {
                    s.anchored |= !s.data_auth.is_empty();
                    self.leave_out_the_hash(s);
                    if s.data_ciphers.is_empty() {
                        s.notes
                            .insert("openvpn.dataCiphers".to_string(), NOT_SET.to_string());
                    }
                }
                return self.unclosed.is_some();
            }
            _ => return false,
        };
        if let Some(from) = self.unclosed {
            // Behind a key without its end everything is a part of the key.
            for s in all.iter_mut() {
                s.anchored &= s.product != OPENVPN || s.line < from;
            }
        }
        let at = at.unwrap_or_else(|| {
            all.push(Settings {
                product: OPENVPN,
                line,
                ..Settings::default()
            });
            around.push(Vec::new());
            all.len() - 1
        });
        let Some(s) = all.get_mut(at) else {
            return false;
        };
        s.anchored = true;
        if is_static {
            s.line = s.line.min(line);
            s.static_key = Some(line);
        }
        if !configuration {
            return self.unclosed.is_some();
        }
        if let Some(list) = s.set.remove("data-ciphers") {
            let had = s.data_ciphers.len();
            s.forget(list);
            if s.data_ciphers.len() < had {
                let why = if is_static {
                    format!("with one static key (line {line}) no cipher is negotiated")
                } else {
                    format!("ncp-disable in line {line} switches the negotiation off")
                };
                s.void
                    .push(format!("line {} (data-ciphers): {why}", list.line));
            }
        }
        if self.unclosed.is_some() {
            return true;
        }
        if s.data_ciphers.is_empty() {
            match &self.cipher {
                Some((line, name)) => s.data_ciphers.push((*line, clip(name))),
                None => {
                    s.more.extend(
                        data_cipher("BF-CBC").map(|blowfish| (line, "encryption", blowfish)),
                    );
                    s.notes.insert(
                        "openvpn.dataCiphers".to_string(),
                        "not set, and the default of OpenVPN is BF-CBC".to_string(),
                    );
                }
            }
        }
        if !is_static {
            self.leave_out_the_hash(s);
        }
        if is_static && s.data_auth.is_empty() {
            s.more
                .extend(data_digest("SHA1").map(|sha1| (line, "mac", sha1)));
            s.notes.insert(
                "openvpn.auth".to_string(),
                "not set, and the default of OpenVPN is SHA1".to_string(),
            );
        }
        false
    }
}

impl Tunnel {
    /// With a cipher that protects the data itself "the specified --auth
    /// algorithm is ignored for the data channel", and it "still specifies the
    /// digest used for tls-auth" (openvpn(8)). So nothing uses it where all
    /// ciphers of the file are of that kind and `tls-auth` is not there.
    fn leave_out_the_hash(&self, s: &mut Settings) {
        let itself = |(_, name): &(u32, String)| protects_itself(name.trim_start_matches('?'));
        if self.tls_auth || s.data_ciphers.is_empty() || !s.data_ciphers.iter().all(itself) {
            return;
        }
        for (line, name) in std::mem::take(&mut s.data_auth) {
            s.void.push(format!(
                "line {line} (auth {name}): the ciphers of the data channel protect the data \
                 themselves, and there is no tls-auth that uses it"
            ));
        }
    }
}

/// The algorithms of the data channel, and what is said of it.
#[derive(Debug, Default)]
pub(super) struct DataChannel {
    /// Each with its line and what it is for
    pub(super) uses: Vec<(u32, &'static str, AlgorithmSpec)>,
    facts: Vec<(&'static str, String)>,
}

impl DataChannel {
    pub(super) fn of(s: &Settings) -> Self {
        let mut channel = Self::default();
        let mut unknown: Vec<&str> = Vec::new();
        for (line, name) in &s.data_ciphers {
            match data_cipher(name) {
                Some(spec) => channel.uses.push((*line, "encryption", spec)),
                None if name.eq_ignore_ascii_case("none") => channel.fact(
                    "protocol.noEncryption",
                    "the data channel cipher list has none",
                ),
                None if name == DEFAULT_LIST => channel.fact(
                    "openvpn.ciphers",
                    "DEFAULT is the list that the installed version has",
                ),
                None => unknown.push(name),
            }
        }
        for (line, name) in &s.data_auth {
            let spec = data_digest(name);
            channel
                .uses
                .extend(spec.map(|digest| (*line, "mac", digest)));
        }
        if !s.data_ciphers.is_empty() {
            channel.fact("openvpn.dataCiphers", join_clipped(&s.data_ciphers, ":"));
        }
        if !unknown.is_empty() {
            channel.fact(
                "openvpn.dataCiphers.notRecognised",
                clip(&unknown.join(" ")),
            );
        }
        if !s.data_auth.is_empty() {
            channel.fact("openvpn.auth", join_clipped(&s.data_auth, " "));
        }
        if let Some(cipher) = Self::open_to_changes(s) {
            channel.fact(
                "protocol.noIntegrity",
                format!("auth is none, and {cipher} does not protect the data itself"),
            );
        }
        channel
    }

    fn fact(&mut self, name: &'static str, value: impl Into<String>) {
        self.facts.push((name, value.into()));
    }

    /// The first cipher that needs the HMAC which `auth none` switches off.
    fn open_to_changes(s: &Settings) -> Option<String> {
        let off = !s.data_auth.is_empty()
            && s.data_auth
                .iter()
                .all(|(_, name)| name.eq_ignore_ascii_case("none"));
        if !off {
            return None;
        }
        let by_default = s
            .more
            .iter()
            .any(|(_, role, _)| s.product == OPENVPN && *role == "encryption");
        s.data_ciphers
            .iter()
            .map(|(_, name)| name.trim_start_matches('?'))
            .find(|name| {
                name.eq_ignore_ascii_case("none")
                    || (data_cipher(name).is_some() && !protects_itself(name))
            })
            .map(|name| {
                if name.eq_ignore_ascii_case("none") {
                    "a tunnel without a cipher".to_string()
                } else {
                    name.to_ascii_uppercase()
                }
            })
            .or_else(|| by_default.then(|| "BF-CBC".to_string()))
            .or_else(|| {
                let said = s.notes.get("openvpn.dataCiphers");
                said.is_some_and(|said| said == NOT_SET)
                    .then(|| OLD_CIPHER.to_string())
            })
    }

    pub(super) fn describe(self, mut asset: Asset) -> Asset {
        for (name, value) in self.facts {
            asset = asset.with(name, value);
        }
        asset
    }
}

/// Report a tunnel with one static key for both sides. It has no TLS.
pub(super) fn emit_static(s: &Settings, line: u32, report: &mut Report<'_>, out: &mut Found) {
    let (rel, basis) = (report.rel, report.basis);
    let place = |line| Occurrence::at(rel).line(line).symbol(s.product.to_string());
    let channel = DataChannel::of(s);
    let mut protocol = ProtocolAsset::new(ProtocolType::Other, None);
    let mut references: BTreeSet<String> = BTreeSet::new();
    for (line, role, spec) in channel.uses.iter().chain(&s.more) {
        let reference = report.algorithm(out, spec, basis, &place(*line));
        let related = Related::new(role, &reference);
        if !protocol.related.contains(&related) {
            protocol.related.push(related);
        }
        references.insert(reference);
    }
    report.added += 1 + references.len();
    let id = keys::public_id(format!("openvpn static key\0{rel}\0{line}").as_bytes());
    let bom_ref = format!("crypto/protocol/settings/{id}");
    let mut asset = Asset::new(
        bom_ref.clone(),
        format!("OpenVPN tunnel with one static key, {}", report.file_name),
        AssetKind::Protocol(Box::new(protocol)),
        basis,
        place(line),
    )
    .with("kind", "protocol-settings")
    .with("openvpn.mode", "one static key for both sides")
    .described(
        "An OpenVPN tunnel without TLS: both sides hold the same key, and no key exchange takes \
         place. Who gets the key can read all traffic that was recorded.",
    );
    asset = channel.describe(asset);
    for (name, value) in &s.notes {
        asset = asset.with(name, value.clone());
    }
    if !s.void.is_empty() {
        asset = asset.with("tls.setting.notInEffect", clip(&s.void.join(" | ")));
    }
    out.add(asset);
    for reference in references {
        out.uses(&bom_ref, &reference);
    }
}

#[cfg(test)]
mod tests;
