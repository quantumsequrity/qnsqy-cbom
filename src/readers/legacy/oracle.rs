//! Oracle Net client and server settings are independent.
use super::{cipher, lines, network, AlgorithmSpec, Family, Found, ProtocolType, Setting, DEFAULT};
use crate::readers::tlsconf::Version;
use std::collections::BTreeMap;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Encryption,
    Checksum,
    Tls,
}

fn field(key: &str) -> Option<(Kind, &'static str, bool)> {
    let key = key.trim().to_ascii_lowercase();
    Some(match key.as_str() {
        "ssl_version" => (Kind::Tls, "TLS", false),
        "ssl_cipher_suites" => (Kind::Tls, "TLS", true),
        _ => {
            let (prefix, end) = key.rsplit_once('_')?;
            let endpoint = match end {
                "client" => "client",
                "server" => "server",
                _ => return None,
            };
            let kind = match prefix {
                "sqlnet.encryption" | "sqlnet.encryption_types" => Kind::Encryption,
                "sqlnet.crypto_checksum" | "sqlnet.crypto_checksum_types" => Kind::Checksum,
                _ => return None,
            };
            (kind, endpoint, prefix.ends_with("_types"))
        }
    })
}

/// The names of `SQLNET.ENCRYPTION_TYPES_SERVER` that only Oracle has. The
/// number is the size of the key (Database Net Services Reference).
fn old_cipher(name: &str) -> Option<AlgorithmSpec> {
    let sized = |family, bits| Some(AlgorithmSpec::new(family).bits(bits));
    match name {
        "rc4_40" => sized(Family::Rc4, 40),
        "rc4_56" => sized(Family::Rc4, 56),
        "rc4_128" => sized(Family::Rc4, 128),
        "rc4_256" => sized(Family::Rc4, 256),
        "des40" => sized(Family::Des, 40),
        "3des112" => sized(Family::TripleDes, 112),
        "3des168" => sized(Family::TripleDes, 168),
        _ => None,
    }
}

/// Whether a file is one of Oracle Net by its name, or a copy of one.
pub(in crate::readers) fn named(name: &str) -> bool {
    ["sqlnet.ora", "listener.ora", "cman.ora"]
        .iter()
        .any(|own| {
            name.strip_prefix(own)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with(['.', '-', '_', '~']))
        })
}

/// The versions of `SSL_VERSION`: one (`3.0` is SSL 3.0), several with `or`
/// between them, or names in brackets. `undetermined` and `0` leave them open
/// (Database Net Services Reference, on sqlnet.ora and listener.ora).
fn versions(s: &mut Setting, value: &str) {
    let mut named = Vec::new();
    for word in value.split(|c: char| c.is_whitespace() || matches!(c, '(' | ')' | ',')) {
        let version = match word {
            "" | "or" => continue,
            "undetermined" | "0" => {
                s.note("oracle.version", DEFAULT);
                continue;
            }
            "2" | "2.0" => Some(Version::Ssl2),
            "3" | "3.0" => Some(Version::Ssl3),
            "1" => Some(Version::Tls10),
            word => Version::parse(word),
        };
        match version {
            Some(version) if !named.contains(&version) => named.push(version),
            Some(_) => {}
            None => s.unknown("oracle.version.notRecognised"),
        }
    }
    named.sort_unstable();
    if let [version] = named.as_slice() {
        s.version(version.number());
    }
    if let Some(why) = named.iter().find_map(|v| v.weak()) {
        s.note("protocol.weakVersion", why);
    }
    if !named.is_empty() {
        let labels: Vec<&str> = named.iter().map(|v| v.label()).collect();
        s.note("tls.versions", labels.join(", "));
    }
}

pub(super) fn read(data: &str, rel: &str, out: &mut Found) {
    let mut options = BTreeMap::new();
    let mut input = lines(data).peekable();
    while let Some((line, raw)) = input.next() {
        let Some((name, value)) = raw.split('#').next().and_then(|l| l.split_once('=')) else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case("ifile") {
            out.partly_read = true;
            continue;
        }
        let Some((kind, endpoint, list)) = field(name) else {
            continue;
        };
        let option = options.entry((kind, endpoint)).or_insert((None, None));
        if list {
            let mut values = Vec::new();
            let mut part = (line, value.trim());
            let bracketed = part.1.starts_with('(') || part.1.is_empty();
            loop {
                let (n, v) = part;
                let trimmed = v.trim_start_matches('(').trim_end_matches(')');
                for item in trimmed.split(',').map(str::trim).filter(|v| !v.is_empty()) {
                    if values.len() >= 512 {
                        out.partly_read = true;
                        break;
                    }
                    values.push((n, item));
                }
                if !bracketed || v.ends_with(')') {
                    break;
                }
                // Leave an assignment for the outer loop when a list is
                // empty or missing its closing parenthesis.
                let Some((next, raw)) = input
                    .next_if(|(_, raw)| !raw.split('#').next().unwrap_or_default().contains('='))
                else {
                    out.partly_read = true;
                    values.clear();
                    break;
                };
                part = (next, raw.split('#').next().unwrap_or_default().trim());
            }
            out.partly_read |= values.is_empty();
            option.1 = Some((line, values));
        } else {
            option.0 = Some((line, value.trim().trim_matches('"')));
        }
    }

    for ((kind, endpoint), (policy, list)) in options {
        let Some(line) = policy.map(|p| p.0).or_else(|| list.as_ref().map(|l| l.0)) else {
            continue;
        };
        let (label, protocol) = match kind {
            Kind::Tls => ("Oracle Net TLS", ProtocolType::Tls),
            Kind::Checksum => ("Oracle Net checksums", ProtocolType::Other),
            Kind::Encryption => ("Oracle Net encryption", ProtocolType::Other),
        };
        let mut s = Setting::new(label, protocol, line);
        s.note("oracle.endpoint", endpoint);
        if let Some((_, v)) = policy {
            let value = v.to_ascii_lowercase();
            match (kind, value.as_str()) {
                (Kind::Tls, _) => versions(&mut s, &value),
                (_, "rejected") => {
                    s.note("oracle.policy", "rejected");
                    s.emit(rel, out);
                    continue;
                }
                (_, "required" | "accepted" | "requested") => s.note("oracle.policy", value),
                _ => s.unknown("oracle.policy.notRecognised"),
            }
        } else {
            s.note("oracle.policy", DEFAULT);
        }
        if let Some((_, values)) = list {
            if values.is_empty() {
                s.unknown("oracle.algorithms.notRecognised");
            }
            for (n, word) in values {
                let (role, spec) = match kind {
                    Kind::Tls => {
                        s.suite(n, word);
                        continue;
                    }
                    Kind::Checksum => (
                        "digest",
                        network::digest(&word.to_ascii_lowercase()).map(|h| h.spec()),
                    ),
                    Kind::Encryption => {
                        let word = word.to_ascii_lowercase();
                        ("encryption", old_cipher(&word).or_else(|| cipher(&word)))
                    }
                };
                if let Some(spec) = spec {
                    s.algorithm(n, role, spec);
                } else {
                    s.unknown("oracle.algorithms.notRecognised");
                }
            }
        } else {
            s.note("oracle.algorithms", DEFAULT);
        }
        s.emit(rel, out);
    }
}

#[cfg(test)]
#[test]
fn audit_device_19() {
    use crate::readers::{device_checks::note, network::scan};
    let f = scan(
        "sqlnet.ora",
        "SQLNET.ENCRYPTION_TYPES_SERVER =\nSQLNET.ENCRYPTION_SERVER = REQUIRED\n",
    );
    assert!(note(&f, "oracle.policy", "required"));
    assert!(f.partly_read);
    let f = scan(
        "sqlnet.ora",
        "SQLNET.ENCRYPTION_SERVER = REJECTED\nSQLNET.ENCRYPTION_TYPES_SERVER = (DES, RC4_40)\n",
    );
    assert!(
        !f.partly_read && f.not_understood.is_none() && f.assets.iter().all(|a| a.spec().is_none())
    );
    assert!(note(&f, "oracle.policy", "rejected"));
    let f = scan(
        "sqlnet.ora",
        "SQLNET.ENCRYPTION_TYPES_CLIENT=(DES,\nSQLNET.ENCRYPTION_CLIENT = REQUESTED\n",
    );
    assert!(note(&f, "oracle.policy", "requested") && f.partly_read);
    assert!(f.assets.iter().all(|a| a.spec().is_none()));
}
