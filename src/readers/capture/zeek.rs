//! Logs of Zeek: what two programs agreed on, as Zeek wrote it down.
//!
//! `ssl.log` and `ssh.log` have one line for each connection, `x509.log` has
//! one for each certificate, `kerberos.log` one for each request. Zeek writes
//! them as columns between tabs, with the names of the columns in front, or as
//! one JSON object on each line.
//!
//! The names of the fields are those of the Zeek documentation
//! (`base/protocols/ssl/main.zeek`, `base/protocols/krb/main.zeek`).
//! `established` is false when a handshake "was aborted": then nothing was
//! agreed on.

use super::super::{kerberos, keys, Ctx};
use super::{ssh, tls, Talk, Traffic, MOST_BYTES, ZEEK_LOG};
use crate::error::Result;
use crate::fsio::FileView;
use crate::knowledge::{iana, names};
use crate::model::{AlgorithmSpec, Basis, Curve, Family, Found, Occurrence};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::net::IpAddr;

/// How much is read at once. A longer line is not one of a log.
const PIECE: usize = 1024 * 1024;
/// The most different keys and signatures of certificates.
const MOST_KINDS: usize = 1_000;

/// The two forms of a log.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Form {
    Columns,
    Json,
}

/// Which form a file has, by its first bytes.
pub(super) fn form(head: &[u8]) -> Option<Form> {
    if head.starts_with(b"#separator ") {
        return Some(Form::Columns);
    }
    let first = head.split(|byte| *byte == b'\n').next()?;
    let has = |name: &[u8]| first.windows(name.len()).any(|part| part == name);
    let connection = has(b"\"id.resp_h\":") && has(b"\"id.resp_p\":");
    (first.starts_with(b"{") && (connection || has(b"\"certificate.key_alg\":")))
        .then_some(Form::Json)
}

/// One line of a log.
enum Line<'a> {
    Columns(&'a [String], Vec<&'a str>),
    Json(Map<String, Value>),
}

impl Line<'_> {
    /// A field. What Zeek does not know it writes as `-`, or leaves out.
    fn get(&self, name: &str) -> Option<String> {
        let value = match self {
            Self::Columns(names, cells) => {
                let index = names.iter().position(|known| known == name)?;
                (*cells.get(index)?).to_string()
            }
            Self::Json(object) => match object.get(name)? {
                Value::String(text) => text.clone(),
                Value::Number(number) => number.to_string(),
                Value::Bool(true) => "T".to_string(),
                Value::Bool(false) => "F".to_string(),
                _ => return None,
            },
        };
        (!value.is_empty() && value != "-" && value != "(empty)").then_some(value)
    }

    fn server(&self) -> Option<(IpAddr, u16)> {
        Some((
            self.get("id.resp_h")?.parse().ok()?,
            self.get("id.resp_p")?.parse().ok()?,
        ))
    }
}

/// Kinds of keys and signatures of certificates: how many, and on which line
/// the first stands.
type Kinds = BTreeMap<(String, String, String, String), (u32, u64)>;

/// Read a log.
///
/// # Errors
///
/// When the file cannot be read.
pub(super) fn read(view: &mut FileView, form: Form, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    let mut seen = Traffic::new(view.rel().to_string());
    seen.log = Some(ZEEK_LOG);
    let mut kinds = Kinds::new();
    let mut fields: Vec<String> = Vec::new();
    let size = view.size();
    let (mut at, mut number) = (0u64, 0u32);
    let mut whole = true;
    while at < size {
        let piece = view.read_at(at, PIECE)?;
        let last = at + piece.len() as u64 >= size;
        let end = match piece.iter().rposition(|byte| *byte == b'\n') {
            Some(end) => end + 1,
            None if last => piece.len(),
            None => 0,
        };
        let end = if last { piece.len() } else { end };
        if end == 0 || at > MOST_BYTES {
            whole = false;
            break;
        }
        for line in piece
            .get(..end)
            .unwrap_or_default()
            .split_inclusive(|b| *b == b'\n')
        {
            number = number.saturating_add(1);
            let Ok(line) = std::str::from_utf8(line.trim_ascii_end()) else {
                whole = false;
                continue;
            };
            if form == Form::Columns {
                if let Some(names) = line.strip_prefix("#fields\t") {
                    fields = names.split('\t').map(str::to_string).collect();
                    continue;
                }
                if line.starts_with('#') || line.is_empty() {
                    continue;
                }
                let cells = line.split('\t').collect();
                one(
                    &Line::Columns(&fields, cells),
                    number,
                    &mut seen,
                    &mut kinds,
                );
            } else if let Ok(object) = serde_json::from_str(line) {
                one(&Line::Json(object), number, &mut seen, &mut kinds);
            } else {
                whole &= line.is_empty();
            }
        }
        at += end as u64;
    }
    out.partly_read |= !whole || seen.cut;
    certificates(view.rel(), &kinds, out);
    seen.report(cx, out);
    Ok(())
}

fn one(line: &Line<'_>, number: u32, seen: &mut Traffic, kinds: &mut Kinds) {
    if let (Some(version), Some(server)) = (line.get("version"), line.server()) {
        if line.get("cipher").is_some() || line.get("curve").is_some() {
            connection(line, &version, number, server, seen);
        } else if line.get("kex_alg").is_some() || line.get("server").is_some() {
            shell(line, Some(&version), number, server, seen);
        }
        return;
    }
    if let (Some(name), Some(server)) = (line.get("server"), line.server()) {
        if name.starts_with("SSH-") {
            shell(line, None, number, server, seen);
            return;
        }
    }
    if let (Some(name), Some(server), true) = (
        line.get("cipher"),
        line.server(),
        line.get("request_type").is_some(),
    ) {
        // The cipher is that of the ticket.
        if let Some(ticket) = kerberos::number_of(&name) {
            let talk = Talk::Ticket {
                answer: None,
                ticket: Some(ticket),
            };
            seen.saw(talk, u64::from(number), server, None);
        } else {
            seen.cut = true;
        }
        return;
    }
    let Some(kind) = line.get("certificate.key_type") else {
        return;
    };
    let field = |name: &str| line.get(name).unwrap_or_default();
    let key = (
        kind,
        field("certificate.key_length"),
        field("certificate.curve"),
        field("certificate.sig_alg"),
    );
    if kinds.contains_key(&key) || kinds.len() < MOST_KINDS {
        kinds.entry(key).or_insert((number, 0)).1 += 1;
    } else {
        seen.cut = true;
    }
}

/// The number of a version by the name that Zeek gives it.
fn version_number(name: &str) -> Option<u16> {
    Some(match name {
        "SSLv2" => tls::SSL2,
        "SSLv3" => 0x0300,
        "TLSv10" => 0x0301,
        "TLSv11" => 0x0302,
        "TLSv12" => 0x0303,
        "TLSv13" => tls::TLS13,
        "DTLSv10" => 0xfeff,
        "DTLSv12" => 0xfefd,
        "DTLSv13" => 0xfefc,
        _ => return None,
    })
}

fn connection(
    line: &Line<'_>,
    version: &str,
    number: u32,
    server: (IpAddr, u16),
    seen: &mut Traffic,
) {
    let Some(version_number) = version_number(version) else {
        seen.cut = true;
        return;
    };
    let suite = line
        .get("cipher")
        .and_then(|name| iana::tls_suite_by_name(&name))
        .map(|suite| u16::from_be_bytes([suite.id.0, suite.id.1]));
    if line.get("established").as_deref() == Some("F") {
        let talk = Talk::TlsAborted {
            datagrams: version.starts_with('D'),
            version: version_number,
            suite,
        };
        seen.saw(talk, u64::from(number), server, None);
        return;
    }
    let group = line.get("curve").and_then(|name| {
        iana::tls_groups()
            .find(|(_, known, _)| known.eq_ignore_ascii_case(&name))
            .map(|(number, ..)| number)
    });
    let talk = Talk::Tls {
        datagrams: version.starts_with('D'),
        version: version_number,
        suite,
        group,
        modulus: None,
        scheme: None,
        resumed: line.get("resumed").as_deref() == Some("T"),
        whole: line.get("established").is_some(),
    };
    seen.saw(talk, u64::from(number), server, None);
}

/// A connection of SSH. Zeek leaves the version out, or writes 0, where it saw
/// one side only or the two have no version in common. Up to version 3 it
/// wrote the first digit of what the client names, which is 1 for 1.99 too.
fn shell(
    line: &Line<'_>,
    version: Option<&str>,
    number: u32,
    server: (IpAddr, u16),
    seen: &mut Traffic,
) {
    let lines = [line.get("client"), line.get("server")];
    let [client, answer] = lines
        .each_ref()
        .map(|line| line.as_deref().and_then(ssh::version_of));
    let (named, both) = ssh::spoken(client, answer);
    let one_side = client.is_none() || answer.is_none();
    let talk = if let Some(exchange) = line.get("kex_alg") {
        let cipher = line.get("cipher_alg");
        let mac = line
            .get("mac_alg")
            .filter(|_| !cipher.as_deref().is_some_and(ssh::authenticates));
        // Only version 2 has such a list.
        Talk::Ssh {
            old_too: both,
            agreed: [
                Some(exchange),
                line.get("host_key_alg"),
                cipher.clone(),
                cipher,
                mac.clone(),
                mac,
            ],
        }
    } else if version == Some("1") && (one_side || ssh::is_old(&named)) {
        Talk::SshOther {
            version: "1.5".to_string(),
            one_side: false,
            old_too: false,
        }
    } else if matches!(version, None | Some("0")) {
        if answer.is_none() {
            // The line of the server names no version that is known here.
            seen.cut = true;
            return;
        }
        if client.is_some() && !both {
            // The two sides have no version in common.
            return;
        }
        Talk::SshOther {
            version: named,
            one_side,
            old_too: both,
        }
    } else {
        Talk::SshOther {
            version: "2.0".to_string(),
            one_side,
            old_too: both,
        }
    };
    let software = line.get("server").and_then(|name| {
        let name = name.splitn(3, '-').nth(2)?.split(' ').next()?.to_string();
        let plain = name.len() <= 64 && name.bytes().all(|b| b.is_ascii_graphic());
        (plain && !name.is_empty()).then_some(name)
    });
    if let Some(entry) = seen.saw(talk, u64::from(number), server, None) {
        if let Some(software) = software.filter(|_| entry.software.len() < 8) {
            entry.software.insert(software);
        }
    }
}

/// The keys and signatures of the certificates that Zeek saw, as algorithms.
fn certificates(rel: &str, kinds: &Kinds, out: &mut Found) {
    for ((kind, bits, curve, signature), (line, count)) in kinds {
        let place = Occurrence::at(rel).line(*line).context(match count {
            1 => "1 certificate".to_string(),
            count => format!("{count} certificates"),
        });
        let bits = bits.parse::<u32>().ok();
        let key = match kind.as_str() {
            "rsa" => Some(AlgorithmSpec::new(Family::Rsa).maybe_bits(bits)),
            "dsa" => Some(AlgorithmSpec::new(Family::Dsa).maybe_bits(bits)),
            "ecdsa" => Some(match curve.as_str() {
                "prime256v1" | "secp256r1" => AlgorithmSpec::new(Family::Ecdsa).on(Curve::P256),
                "secp384r1" => AlgorithmSpec::new(Family::Ecdsa).on(Curve::P384),
                "secp521r1" => AlgorithmSpec::new(Family::Ecdsa).on(Curve::P521),
                _ => AlgorithmSpec::new(Family::Ecdsa).maybe_bits(bits),
            }),
            _ => None,
        };
        for spec in key.into_iter().chain(names::parse(signature)) {
            keys::emit_algorithm(out, &spec, Basis::Reported, &place, &[], None);
        }
    }
}
