//! Settings of firewalls and routers, as they are exported or kept: FortiGate
//! (FortiOS), Palo Alto Networks (PAN-OS), F5 BIG-IP, pfSense and OPNsense,
//! and MikroTik (RouterOS).
//!
//! The names and their meaning are those of the public manuals of the makers,
//! which each file here names.
//!
//! What such a file calls a tunnel, a profile or a user goes into no entry:
//! an entry says which kind of place it is, and the line.
use super::{
    braces::{self, Ends, Statement},
    document, lines,
    network::{self, Setting, DEFAULT},
    own_name, xml, Ctx,
};
use crate::error::Result;
use crate::fsio::FileView;
use crate::knowledge::ssh_names;
use crate::model::{AlgorithmSpec, Family, Found, ProtocolType};
use crate::parse::pem::find;
use crate::readers::ipsec::Tunnel;
use crate::readers::pwhash::Hashes;
use crate::readers::snmp;
use crate::readers::tlsconf::{Policy, Version};

mod f5;
mod fortigate;
mod mikrotik;
mod paloalto;
mod pfsense;

pub(in crate::readers) const ABOUT: &str = "Exported or stored settings of firewalls and routers: FortiGate, Palo Alto Networks (XML, set commands and braces), F5 BIG-IP (bigip.conf), pfSense and OPNsense (config.xml), MikroTik (.rsc): IPsec proposals, TLS, SSH, SNMPv3 and stored password hashes";

const UNKNOWN: &str = "unrecognised or incomplete setting";

type Reader = fn(&str, &str, &mut Found);

pub(in crate::readers) fn read(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    if (document(view.ext()) && view.ext() != "txt") || !crate::parse::looks_like_text(view.head())
    {
        return Ok(());
    }
    let rel = view.rel().to_string();
    let name = own_name(view.name());
    // The first lines of a whole export say what it is, whatever its name.
    let head = view.head().get(..4_096).unwrap_or(view.head());
    let says = |word: &str| find(head, word.as_bytes()).is_some();
    let whole: Option<Reader> = if says("#config-version=") {
        Some(fortigate::read)
    } else if says("#TMSH-VERSION:") || (name.starts_with("bigip") && name.ends_with(".conf")) {
        Some(f5::read)
    } else if says(" by RouterOS ") || name.ends_with(".rsc") {
        Some(mikrotik::read)
    } else if says("<pfsense>") || says("<opnsense>") {
        Some(pfsense::read)
    } else if says("urldb=\"paloaltonetworks\"") {
        Some(paloalto::read)
    } else {
        None
    };
    if let Some(reader) = whole {
        if let Some(text) = network::text(view, cx, &[], out)? {
            reader(text, &rel, out);
        }
        return Ok(());
    }
    // A part of one, by its own commands. In a text file they may be an
    // example.
    let ext = name.rsplit_once('.').map_or("", |(_, ext)| ext);
    if !matches!(
        ext,
        "" | "conf" | "cfg" | "config" | "xml" | "set" | "scf" | "export" | "backup"
    ) {
        return Ok(());
    }
    let words = [
        "config vpn ",
        "config system ",
        "crypto-profiles",
        "ssl-tls-service-profile",
        "ssl-protocol-settings",
        "ike gateway",
        "gateway {",
        "deviceconfig system ssh",
        "deviceconfig {",
        "mgt-config {",
        "mgt-config users ",
        "ltm profile ",
        "net ipsec ",
        "/ip ipsec",
        "/interface ovpn-server",
    ];
    let Some(text) = super::text(view, cx, &words, out)? else {
        return Ok(());
    };
    let starts = |words: &[&str]| {
        lines(text).any(|(_, line)| words.iter().any(|word| line.starts_with(word)))
    };
    // OpenWrt has the word `config` too, and none of these commands behind it.
    if starts(&["config vpn ", "config system "])
        && starts(&["set ", "append ", "select ", "unselect "])
    {
        fortigate::read(text, &rel, out);
    } else if starts(&["/ip ipsec", "/interface ovpn-server"]) {
        mikrotik::read(text, &rel, out);
    } else if starts(&["ltm profile ", "net ipsec "]) {
        f5::read(text, &rel, out);
    } else if [
        "ike-crypto-profiles",
        "ipsec-crypto-profiles",
        "ssl-tls-service-profile",
        "ssl-protocol-settings",
        "ike gateway",
        "deviceconfig system ssh",
        "mgt-config users ",
    ]
    .iter()
    .any(|word| text.contains(word))
        // The same in braces. A gateway of Junos has its name in front of them.
        || (opens(text, "ike") && opens(text, "gateway"))
        || (opens(text, "deviceconfig") && opens(text, "ssh"))
        || (opens(text, "mgt-config") && opens(text, "users"))
    {
        paloalto::read(text, &rel, out);
    }
    Ok(())
}

/// Whether a block with this name begins in a text: `ike {`
fn opens(text: &str, name: &str) -> bool {
    text.match_indices(name).any(|(at, _)| {
        let before = text.get(..at).and_then(|before| before.chars().next_back());
        let behind = text.get(at + name.len()..).unwrap_or("");
        before.is_none_or(|c| c.is_whitespace() || matches!(c, '{' | '}' | ';'))
            && behind.trim_start().starts_with('{')
    })
}

/// The name of a cipher for IPsec in the word that strongSwan has for it:
/// `aes-256-cbc`, `aes-gcm256` and `aes256gcm` are written in many ways.
fn cipher_word(name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    let lower = lower.strip_suffix("-cbc").unwrap_or(&lower);
    let word: String = lower.chars().filter(|c| !matches!(c, '-' | '_')).collect();
    for mode in ["gcm", "gmac", "ctr", "ccm"] {
        if let Some(size) = word.strip_prefix("aes").and_then(|w| w.strip_prefix(mode)) {
            if !size.is_empty() {
                return format!("aes{size}{mode}");
            }
        }
    }
    match word.as_str() {
        "cast" | "cast5" => "cast128".to_string(),
        "seed" => "seed128".to_string(),
        _ => word,
    }
}

/// The word for a group of IKE that is given by its number.
fn group_word(number: &str) -> String {
    format!("dh{}", number.trim())
}

/// A version of TLS or SSL as these products write it: `tls1-0`, `tlsv1-1`,
/// `TLSv1-2`, `ssl-3.0`, `SSLv3`.
fn version(word: &str) -> Option<Version> {
    let word: String = word
        .chars()
        .map(|c| if c == '-' { '.' } else { c })
        .collect();
    Version::parse(&word.replace("ssl.", "ssl").replace("tls.", "tls"))
}

/// The settings for one user of SNMPv3.
#[derive(Default)]
struct SnmpUser<'a> {
    line: u32,
    auth: Option<(u32, &'a str)>,
    privacy: Option<(u32, &'a str)>,
    /// `authPriv`, `authNoPriv` or `noAuthNoPriv`, where the file says it
    level: Option<&'static str>,
}

impl SnmpUser<'_> {
    fn emit(&self, label: &'static str, rel: &str, out: &mut Found) {
        let mut s = Setting::new(label, ProtocolType::Other, self.line);
        s.version("3");
        s.note("snmp.versions", "3");
        s.note("snmp.securityLevel", self.level.unwrap_or(DEFAULT));
        match self.level {
            Some("authNoPriv") => snmp::signed_only(&mut s),
            Some(level @ "noAuthNoPriv") => snmp::no_auth(&mut s, level),
            _ => {}
        }
        if self.level != Some("noAuthNoPriv") {
            match self.auth {
                None => s.note("snmp.auth", DEFAULT),
                Some((line, name)) => match network::digest(&name.to_ascii_lowercase()) {
                    Some(hash) => {
                        let spec = AlgorithmSpec::new(Family::Hmac).with_digest(hash);
                        s.algorithm(line, "authentication", spec);
                    }
                    None => s.unknown("snmp.auth.notRecognised"),
                },
            }
        }
        if self.level.is_none() || self.level == Some("authPriv") {
            match self.privacy {
                None => s.note("snmp.privacy", DEFAULT),
                Some((line, name)) => {
                    let name = name.to_ascii_lowercase();
                    match network::privacy(name.trim_end_matches("cisco")) {
                        Some(spec) => s.algorithm(line, "encryption", network::in_snmp(spec)),
                        None => s.unknown("snmp.privacy.notRecognised"),
                    }
                }
            }
        }
        s.emit(rel, out);
    }
}

/// Access with a community, which SNMPv1 and SNMPv2c send as it is.
fn community(label: &'static str, line: u32, versions: &'static str, rel: &str, out: &mut Found) {
    let mut s = Setting::new(label, ProtocolType::Other, line);
    s.note("snmp.versions", versions);
    s.note(
        "protocol.noEncryption",
        "SNMP community messages have no encryption",
    );
    s.note(
        "protocol.weakVersion",
        "SNMPv1 or SNMPv2c community access or notifications",
    );
    s.emit(rel, out);
}

/// Algorithms of SSH by their names. `kind` is one of `cipher`, `mac`, `kex`
/// and `key`.
fn ssh_words<'a>(s: &mut Setting, line: u32, kind: &str, words: impl IntoIterator<Item = &'a str>) {
    for word in words {
        let long = format!("{word}@openssh.com");
        let (role, spec) = match kind {
            "cipher" => (
                "encryption",
                ssh_names::cipher(word).or_else(|| ssh_names::cipher(&long)),
            ),
            "mac" => ("mac", ssh_names::mac(word)),
            "kex" => ("keyExchange", ssh_names::kex(word)),
            _ => ("signature", ssh_names::key_algorithm(word)),
        };
        match spec {
            Some(spec) => s.algorithm(line, role, spec),
            None => s.unknown("ssh.algorithm.notRecognised"),
        }
        if let Some(hash) = ssh_names::kex_with_sha1(word).filter(|_| kind == "kex") {
            s.algorithm(line, role, hash);
        }
    }
}

/// The routing protocols of these products sign their messages with MD5
/// where they are told to: OSPF (RFC 2328), RIP (RFC 2082), and BGP by the
/// option of TCP (RFC 2385).
fn routing_md5(label: &'static str, line: u32, rel: &str, out: &mut Found) {
    let mut s = Setting::new(label, ProtocolType::Other, line);
    s.algorithm(line, "authentication", crate::model::HashAlg::Md5.spec());
    s.emit(rel, out);
}

#[cfg(test)]
mod tests;
