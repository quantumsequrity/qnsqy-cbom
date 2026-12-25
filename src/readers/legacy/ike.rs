//! Junos IKE and IPsec proposals and racoon remote and sainfo blocks.
use super::{
    cipher, ipsec, lines, network, AlgorithmSpec, Family, Found, ProtocolType, Setting, DEFAULT,
};
use std::collections::BTreeMap;

fn proposal(line: u32, label: &'static str, kind: ProtocolType) -> Setting {
    let mut s = Setting::new(label, kind, line);
    s.note("ike.encryption", DEFAULT);
    s.note("ike.group", DEFAULT);
    s.note("ike.authentication", DEFAULT);
    if kind == ProtocolType::Ike {
        s.note("ike.hash", DEFAULT);
    }
    s
}

const NON_AUTH: &str = "non_auth is allowed";

fn member(s: &mut Setting, line: u32, words: &[&str], racoon: bool, phase2: bool) {
    let Some((field, values)) = words.split_first() else {
        return;
    };
    let (property, role) = match (racoon, phase2, *field) {
        (false, _, "encryption-algorithm") | (true, _, "encryption_algorithm") => {
            ("ike.encryption", "encryption")
        }
        (false, true, "authentication-algorithm") => ("ike.authentication", "mac"),
        (false, false, "authentication-algorithm") | (true, false, "hash_algorithm") => {
            ("ike.hash", "digest")
        }
        (false, _, "dh-group") | (true, false, "dh_group") | (true, true, "pfs_group") => {
            ("ike.group", "keyExchange")
        }
        (false, _, "authentication-method") | (true, false, "authentication_method") => {
            ("ike.authentication", "authentication")
        }
        (true, true, "authentication_algorithm") => ("ike.authentication", "mac"),
        (true, _, "lifetime" | "compression_algorithm")
        | (false, _, "lifetime-seconds" | "description")
        | (false, true, "lifetime-kilobytes" | "extended-sequence-number") => return,
        (false, true, "protocol") => {
            match values {
                ["esp"] => {}
                ["ah"] => s.integrity_only(ipsec::AH_ONLY, network::AH_ALONE),
                ["bundle"] => s.note("ipsec.protocol", "AH and ESP"),
                _ => s.unknown("ike.field.notRecognised"),
            }
            return;
        }
        _ => {
            s.unknown("ike.field.notRecognised");
            return;
        }
    };
    s.note(property, "configured");
    if values.is_empty() {
        s.unknown("ike.transform.notRecognised");
        return;
    }
    let mut tokens = values
        .iter()
        .flat_map(|word| word.split(','))
        .filter(|w| !w.is_empty())
        .peekable();
    while let Some(word) = tokens.next() {
        // ESP without authentication (racoon.conf(5)).
        if racoon && role == "mac" && word == "non_auth" {
            s.note(property, NON_AUTH);
            continue;
        }
        if racoon && role == "encryption" && word == "null_enc" {
            s.note(
                "protocol.noEncryption",
                "encryption_algorithm allows null_enc",
            );
            continue;
        }
        let spec = match role {
            "encryption" if racoon && matches!(word, "aes" | "rijndael") => {
                let bits = tokens
                    .peek()
                    .and_then(|v| v.parse::<u32>().ok())
                    .filter(|v| matches!(v, 128 | 192 | 256));
                if bits.is_some() {
                    tokens.next();
                }
                Some(network::in_cbc(
                    AlgorithmSpec::new(Family::Aes).maybe_bits(bits),
                ))
            }
            "encryption" => cipher(word).map(network::in_cbc),
            "digest" => network::digest(word).map(|h| h.spec()),
            "mac" if !racoon => match word {
                "hmac-md5-96" => network::digest("md5"),
                "hmac-sha1-96" => network::digest("sha1"),
                "hmac-sha-256-128" => network::digest("sha256"),
                "hmac-sha-384-192" => network::digest("sha384"),
                "hmac-sha-512-256" => network::digest("sha512"),
                _ => None,
            }
            .map(|h| AlgorithmSpec::new(Family::Hmac).with_digest(h)),
            "mac" => word
                .strip_prefix("hmac_")
                .and_then(network::digest)
                .map(|h| AlgorithmSpec::new(Family::Hmac).with_digest(h)),
            "keyExchange"
                if racoon
                    && matches!(
                        word,
                        "modp768"
                            | "modp1024"
                            | "modp1536"
                            | "modp2048"
                            | "modp3072"
                            | "modp4096"
                            | "modp6144"
                            | "modp8192"
                    ) =>
            {
                ipsec::key_exchange(word)
            }
            "keyExchange" => {
                let n = if racoon {
                    Some(word)
                } else {
                    word.strip_prefix("group")
                };
                n.and_then(|n| n.parse().ok())
                    .and_then(ipsec::numbered_group)
            }
            "authentication" => match word {
                "pre-shared-keys" | "pre_shared_key" => {
                    s.note(property, "pre-shared");
                    continue;
                }
                "rsa-signatures" | "rsasig" => Some(AlgorithmSpec::new(Family::Rsa)),
                _ => None,
            },
            _ => None,
        };
        if let Some(spec) = spec {
            s.algorithm(line, role, spec);
        } else {
            s.unknown("ike.transform.notRecognised");
        }
    }
}

// Configured names only join related lines in memory. Neither a name nor
// a derivative of a name is used in an output identifier.
fn set_lines(data: &str, rel: &str, out: &mut Found) {
    // Deleting an ancestor resets every child, including its inactive
    // flag. Compare line numbers along the path instead of rescanning
    // the whole table on each command.
    let mut deleted = BTreeMap::new();
    let mut inactive = BTreeMap::new();
    let mut fields = BTreeMap::new();
    for (line, raw) in lines(data) {
        let words: Vec<_> = raw
            .split('#')
            .next()
            .unwrap_or_default()
            .split_ascii_whitespace()
            .take(9)
            .collect();
        let [op, path @ ..] = words.as_slice() else {
            continue;
        };
        if !matches!(
            path,
            ["security"]
                | ["security", "ike" | "ipsec"]
                | ["security", "ike" | "ipsec", "proposal", ..]
        ) {
            continue;
        }
        if fields.len() + deleted.len() + inactive.len() >= 8_000
            || path.len() > 6
            || path.iter().any(|w| w.contains('"'))
        {
            out.partly_read = true;
            return;
        }
        match *op {
            "delete" => {
                out.off_lines.push((line, line));
                deleted.insert(path.to_vec(), line);
            }
            "deactivate" => {
                out.off_lines.push((line, line));
                inactive.insert(path.to_vec(), line);
            }
            "activate" => {
                inactive.remove(path);
            }
            "set" => {
                if let ["security", kind, "proposal", name, field, value] = path {
                    let before = fields.insert((*kind, *name, *field), (line, *value));
                    // Of two values the last one counts.
                    out.off_lines.extend(before.map(|(line, _)| (line, line)));
                } else {
                    out.partly_read = true;
                }
            }
            _ => out.partly_read = true,
        }
    }
    let mut settings = BTreeMap::new();
    for ((kind, name, field), (line, value)) in fields {
        let path = ["security", kind, "proposal", name, field, value];
        let mut removed = 0;
        let mut off = false;
        for prefix in (1..=path.len()).filter_map(|n| path.get(..n)) {
            if let Some(&at) = deleted.get(prefix) {
                removed = removed.max(at);
            }
            off |= inactive.get(prefix).is_some_and(|&at| at > removed);
        }
        if off || removed >= line {
            out.off_lines.push((line, line));
            continue;
        }
        let (first, members) = settings
            .entry((kind, name))
            .or_insert_with(|| (line, Vec::new()));
        *first = (*first).min(line);
        members.push((line, field, value));
    }
    for ((kind, _), (first, members)) in settings {
        let mut s = if kind == "ipsec" {
            proposal(first, "Junos IPsec proposal", ProtocolType::Ipsec)
        } else {
            proposal(first, "Junos IKE proposal", ProtocolType::Ike)
        };
        for (line, field, value) in members {
            member(&mut s, line, &[field, value], false, kind == "ipsec");
        }
        s.emit(rel, out);
    }
}

enum Scope {
    Security,
    Ike,
    Ipsec,
    Remote,
    Proposal(Box<Setting>, bool),
    /// Settings for IKE or IPsec that are marked as inactive, from this line on
    Off(u32),
    Skip,
}

fn open(parent: Option<&Scope>, words: &[&str], line: u32, racoon: bool) -> Scope {
    match (racoon, parent, words) {
        (false, None, ["inactive:", "security"])
        | (false, Some(Scope::Security), ["inactive:", "ike" | "ipsec"])
        | (false, Some(Scope::Ike | Scope::Ipsec), ["inactive:", "proposal", _]) => {
            Scope::Off(line)
        }
        (false, None, ["security"]) => Scope::Security,
        (false, Some(Scope::Security), ["ike"]) => Scope::Ike,
        (false, Some(Scope::Security), ["ipsec"]) => Scope::Ipsec,
        (false, Some(Scope::Ipsec), ["proposal", _]) => Scope::Proposal(
            Box::new(proposal(line, "Junos IPsec proposal", ProtocolType::Ipsec)),
            true,
        ),
        (false, Some(Scope::Ike), ["proposal", _]) => Scope::Proposal(
            Box::new(proposal(line, "Junos IKE proposal", ProtocolType::Ike)),
            false,
        ),
        (true, None, ["remote", _, ..]) => Scope::Remote,
        (true, Some(Scope::Remote), ["proposal"]) => Scope::Proposal(
            Box::new(proposal(line, "racoon IKE proposal", ProtocolType::Ike)),
            false,
        ),
        (true, None, ["sainfo", _, ..]) => Scope::Proposal(
            Box::new(proposal(line, "racoon IPsec settings", ProtocolType::Ipsec)),
            true,
        ),
        _ => Scope::Skip,
    }
}

// Lex only outside quotes and comments. A nested, inactive or unrelated
// parent cannot start a proposal. A proposal needs its closing brace.
fn blocks(data: &str, rel: &str, out: &mut Found, racoon: bool) {
    let mut stack = Vec::new();
    let mut words = Vec::new();
    let mut comment = false;
    let mut first = 0;
    for (line, raw) in lines(data) {
        let mut chars = raw.char_indices().peekable();
        while let Some((offset, c)) = chars.next() {
            let next = chars.peek().map(|(_, c)| *c);
            if comment {
                if c == '*' && next == Some('/') {
                    chars.next();
                    comment = false;
                }
                continue;
            }
            if c == '#' || (c == '/' && next == Some('/')) {
                break;
            }
            if c == '/' && next == Some('*') {
                chars.next();
                comment = true;
                continue;
            }
            if c.is_ascii_whitespace() {
                continue;
            }
            if words.is_empty() {
                first = line;
            }
            match c {
                '{' => {
                    if stack.len() >= 64 {
                        out.partly_read = true;
                        return;
                    }
                    stack.push(open(stack.last(), &words, first, racoon));
                }
                ';' => {
                    if let Some(Scope::Proposal(s, phase2)) = stack.last_mut() {
                        if words.first() == Some(&"inactive:") {
                            out.off_lines.push((first, line));
                        } else {
                            member(s, first, &words, racoon, *phase2);
                        }
                    }
                }
                '}' => {
                    if !words.is_empty() {
                        out.partly_read = true;
                    }
                    match stack.pop() {
                        Some(Scope::Proposal(mut s, _)) => {
                            if s.says("ike.authentication", NON_AUTH) {
                                s.without_integrity("authentication_algorithm allows non_auth");
                            }
                            s.emit(rel, out);
                        }
                        Some(Scope::Off(first)) => out.off_lines.push((first, line)),
                        None => {
                            out.partly_read = true;
                            return;
                        }
                        _ => {}
                    }
                }
                _ => {
                    if words.len() >= 256 {
                        out.partly_read = true;
                        return;
                    }
                    if c == '"' {
                        let mut closed = false;
                        while let Some((_, ch)) = chars.next() {
                            if ch == '\\' {
                                chars.next();
                            }
                            if ch == '"' {
                                closed = true;
                                break;
                            }
                        }
                        if !closed {
                            out.partly_read = true;
                            return;
                        }
                    } else {
                        while chars.peek().is_some_and(|(_, ch)| {
                            !ch.is_ascii_whitespace()
                                && !matches!(ch, '{' | '}' | ';' | '#' | '"' | '/')
                        }) {
                            chars.next();
                        }
                    }
                    let end = chars.peek().map_or(raw.len(), |(i, _)| *i);
                    if let Some(token) = raw.get(offset..end) {
                        words.push(token);
                    }
                    continue;
                }
            }
            words.clear();
        }
    }
    if !stack.is_empty() || comment || !words.is_empty() {
        out.partly_read = true;
    }
}

pub(super) fn candidate(data: &str, rel: &str, out: &mut Found) {
    if data.contains("security")
        && (data.contains("ike") || data.contains("ipsec"))
        && data.contains("proposal")
        && lines(data).any(|(_, l)| {
            matches!(
                l.split_ascii_whitespace()
                    .take(4)
                    .collect::<Vec<_>>()
                    .as_slice(),
                ["set", "security", "ike" | "ipsec", "proposal"]
            ) || l.starts_with("security {")
                || l == "security"
        })
    {
        junos(data, rel, out);
    }
}

pub(super) fn junos(data: &str, rel: &str, out: &mut Found) {
    if data.contains('{') || data.contains("/*") {
        blocks(data, rel, out, false);
    } else {
        set_lines(data, rel, out);
    }
}

pub(super) fn racoon(data: &str, rel: &str, out: &mut Found) {
    blocks(data, rel, out, true);
}

#[cfg(test)]
#[test]
fn audit_device_15() {
    use crate::readers::{device_checks::has, network::scan};
    let f=scan("racoon.conf","remote anonymous {\nproposal {\nencryption_algorithm rijndael 128;\ndh_group modp1024;\n}\n}\nsainfo anonymous {\npfs_group modp2048;\n}\n");
    assert!(has(&f, "AES-128-CBC", 3));
    assert!(has(&f, "FFDHE-modp1024", 4) && has(&f, "FFDHE-modp2048", 8));
    assert!(
        scan(
            "racoon.conf",
            "remote anonymous { proposal { dh_group modp1024;"
        )
        .partly_read
    );
}

#[cfg(test)]
#[test]
fn audit_device_20() {
    use crate::readers::{device_checks::has, network::scan};
    let f=scan("juniper.conf","set security ike proposal FILLER encryption-algorithm 3des-cbc\ndelete security ike proposal FILLER encryption-algorithm\nset security ike proposal FILLER encryption-algorithm aes-256-cbc\ndeactivate security ike proposal FILLER\nactivate security ike proposal FILLER\nset security ipsec proposal FILLER authentication-algorithm hmac-md5-96\n");
    assert!(has(&f, "AES-256-CBC", 3) && !has(&f, "3DES-168-CBC", 1));
    assert!(f
        .assets
        .iter()
        .any(|a| a.name.starts_with("HMAC-MD5") && a.occurrences[0].line == Some(6)));
    assert!(scan(
        "junos.conf",
        "set security ike proposal FILLER encryption-algorithm des-cbc\ndeactivate security ike\n"
    )
    .assets
    .iter()
    .all(|a| a.spec().is_none()));
    let f = scan("side.set","set security ipsec proposal FILLER encryption-algorithm des-cbc\nset security ipsec proposal FILLER encryption-algorithm aes-128-cbc\n");
    assert!(has(&f, "AES-128-CBC", 2) && !has(&f, "DES-CBC", 1));
    let f = scan(
        "junos.conf",
        "security { ipsec { proposal FILLER { authentication-algorithm hmac-sha1-96; } } }\n",
    );
    assert!(has(&f, "HMAC-SHA-1", 1));
}
