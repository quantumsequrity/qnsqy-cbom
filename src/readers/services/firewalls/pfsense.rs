//! pfSense and OPNsense: `config.xml`. The names are those of the public
//! sources of both: `ipsec.inc` and `openvpn.inc` of pfSense, and the models
//! of OPNsense. Certificates and keys in the file stand in base64, and are
//! found by the reader of keys inside other files.
use super::{
    cipher_word, community, group_word, network, ssh_words, xml, AlgorithmSpec, Family, Found,
    Hashes, Policy, ProtocolType, Setting, Tunnel, DEFAULT, UNKNOWN,
};
use crate::knowledge::names;
use crate::readers::ipsec::{self, Alone};
use crate::readers::tlsconf::openvpn::protects_itself;

fn digest_name(word: &str) -> String {
    match word {
        "sha2_256" => "sha256".into(),
        "sha2_384" => "sha384".into(),
        "sha2_512" => "sha512".into(),
        _ => word.replace('_', ""),
    }
}

pub(super) fn read(text: &str, rel: &str, out: &mut Found) {
    let mut hashes = Hashes::default();
    for root in xml::roots(text, out) {
        for section in &root.children {
            match section.name {
                "ipsec" => ipsec(section, rel, out),
                "openvpn" => {
                    for tunnel in &section.children {
                        if matches!(tunnel.name, "openvpn-server" | "openvpn-client") {
                            openvpn(tunnel, rel, out);
                        }
                    }
                }
                "system" => system(section, root.name, rel, &mut hashes, out),
                "snmpd" if section.child("enable").is_some_and(|e| e.text != "0") => {
                    community("pfSense SNMP community", section.line, "1, 2c", rel, out);
                }
                // The settings of the newer parts of OPNsense.
                "OPNsense" => {
                    if let Some(tunnels) = section.child("Swanctl") {
                        swanctl(tunnels, rel, out);
                    }
                    if let Some(instances) = section
                        .child("OpenVPN")
                        .and_then(|openvpn| openvpn.child("Instances"))
                    {
                        for instance in &instances.children {
                            openvpn(instance, rel, out);
                        }
                    }
                }
                _ => {}
            }
        }
    }
    hashes.emit(rel, out);
}

/// A tunnel that is switched off has `<disabled/>`, whatever stands in it.
fn off(element: &xml::Element<'_>) -> bool {
    ["disabled", "disable"]
        .iter()
        .any(|name| element.child(name).is_some_and(|e| e.text != "0"))
        || element.child("enabled").is_some_and(|e| e.text == "0")
}

/// The lines of the settings in something that is switched off.
fn passed_over(element: &xml::Element<'_>, out: &mut Found) {
    if element.children.is_empty() {
        out.off_lines.push((element.line, element.line));
    }
    for child in &element.children {
        passed_over(child, out);
    }
}

fn all<'e, 'a>(
    element: &'e xml::Element<'a>,
    name: &'static str,
) -> impl Iterator<Item = &'e xml::Element<'a>> {
    element.children.iter().filter(move |e| e.name == name)
}

/// The word for a cipher: `aes` with its key length beside it. The length
/// beside a name such as `aes256gcm` is that of the tag.
fn cipher(option: &xml::Element<'_>) -> Option<(u32, String)> {
    let name = option.child("name")?;
    let length = option.child("keylen").map_or("", |e| e.text);
    let word = cipher_word(name.text);
    let word = match length {
        "" | "auto" => word,
        length if !length.bytes().all(|b| b.is_ascii_digit()) => word,
        _ if word == "aes" || word == "blowfish" || word == "camellia" => format!("{word}{length}"),
        _ if word.ends_with("gcm") => format!("{word}{length}"),
        _ => word,
    };
    Some((name.line, word))
}

/// `sha256`, and `hmac_sha256` in the second phase.
fn hash(element: &xml::Element<'_>) -> (u32, String) {
    let word = element.text.strip_prefix("hmac_").unwrap_or(element.text);
    (element.line, digest_name(word))
}

fn ipsec(section: &xml::Element<'_>, rel: &str, out: &mut Found) {
    for phase in &section.children {
        let for_ike = match phase.name {
            "phase1" => true,
            "phase2" => false,
            _ => continue,
        };
        if off(phase) {
            passed_over(phase, out);
            continue;
        }
        let mut tunnel = Tunnel {
            for_ike,
            lists: true,
            line: phase.line,
            context: format!("phase {}, line {}", if for_ike { 1 } else { 2 }, phase.line),
            ..Tunnel::default()
        };
        if for_ike {
            first_phase(phase, &mut tunnel);
        } else {
            // AH signs the packets and hides nothing.
            let ah = phase.child("protocol").is_some_and(|e| e.text == "ah");
            if ah {
                tunnel.note("ipsec.protocol", "AH");
                tunnel.only_ah();
            } else {
                let ciphers = all(phase, "encryption-algorithm-option").filter_map(cipher);
                tunnel.values.extend(ciphers);
            }
            // Without a hash the proposal for strongSwan has the cipher alone
            // (`ipsec_setup_proposal_entry` in `ipsec.inc` of pfSense, and the
            // file of that name of OPNsense).
            if all(phase, "hash-algorithm-option").next().is_none() {
                tunnel.alone = Alone::Used("a tunnel has no hash");
            }
            let hashes = all(phase, "hash-algorithm-option").map(hash);
            tunnel.values.extend(hashes);
            match phase.child("pfsgroup") {
                Some(group) if group.text == "0" => tunnel.note("ipsec.pfs", "off"),
                Some(group) if !group.text.is_empty() => {
                    tunnel.groups.push((group.line, group_word(group.text)));
                }
                _ => tunnel.note("ipsec.keyExchange", DEFAULT),
            }
        }
        tunnel.emit(rel, out);
    }
}

fn first_phase(phase: &xml::Element<'_>, tunnel: &mut Tunnel) {
    match phase.child("iketype").map(|e| e.text) {
        Some("ikev1") => tunnel.version = Some("1"),
        Some("ikev2") => tunnel.version = Some("2"),
        // Both, by the choice of the other side.
        Some("auto" | "ike") => {
            tunnel.version = Some("1");
            tunnel.note("ike.version", "1 and 2");
        }
        None | Some("") => tunnel.note("ike.version", DEFAULT),
        Some(_) => tunnel.note("ike.version.notRecognised", UNKNOWN),
    }
    if phase.child("mode").is_some_and(|e| e.text == "aggressive") {
        tunnel.note("ike.mode", "aggressive");
    }
    if let Some(method) = phase.child("authentication_method") {
        let known = [
            "pre_shared_key",
            "cert",
            "rsasig",
            "pkcs11",
            "eap-tls",
            "eap-radius",
        ];
        if known.contains(&method.text) {
            tunnel.authentication.push(method.text.to_string());
        }
    }
    // Older versions keep one proposal in the tunnel itself.
    let own = [phase];
    let items: Vec<&xml::Element<'_>> = phase
        .child("encryption")
        .map(|list| all(list, "item").collect())
        .unwrap_or_default();
    // Only with this switch is the function of its own asked for
    // (`ipsec_setup_proposal_algo` in `ipsec.inc` of pfSense).
    let own_function = phase
        .child("prfselect_enable")
        .is_some_and(|e| e.text == "yes");
    for item in items
        .iter()
        .copied()
        .chain(own.into_iter().filter(|_| items.is_empty()))
    {
        let ciphers = all(item, "encryption-algorithm").filter_map(cipher);
        tunnel.values.extend(ciphers);
        let hashes = all(item, "hash-algorithm")
            .flat_map(|e| parts(e).map(move |text| (e.line, digest_name(text))));
        tunnel.values.extend(hashes);
        let functions = all(item, "prf-algorithm")
            .filter(|e| own_function && !e.text.is_empty())
            .flat_map(|e| parts(e).map(move |text| (e.line, format!("prf{}", digest_name(text)))));
        tunnel.values.extend(functions);
        let groups =
            all(item, "dhgroup").flat_map(|e| parts(e).map(move |text| (e.line, group_word(text))));
        tunnel.groups.extend(groups);
    }
}

/// The parts of a list with commas.
fn parts<'a>(element: &xml::Element<'a>) -> impl Iterator<Item = &'a str> {
    element
        .text
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
}

/// The tunnels of OPNsense that hold proposals in the words of strongSwan.
fn swanctl(section: &xml::Element<'_>, rel: &str, out: &mut Found) {
    for (list, name, for_ike) in [
        ("Connections", "proposals", true),
        ("children", "esp_proposals", false),
    ] {
        for entry in section.child(list).map_or(&[][..], |list| &list.children) {
            if off(entry) {
                continue;
            }
            let mut tunnel = Tunnel {
                for_ike,
                line: entry.line,
                context: format!("connection, line {}", entry.line),
                alone: ipsec::NO_ALGORITHM,
                ..Tunnel::default()
            };
            if let Some(set) = entry.child(name) {
                tunnel
                    .values
                    .extend(parts(set).map(|part| (set.line, part.to_string())));
            }
            if for_ike {
                match entry.child("version").map(|e| e.text) {
                    Some("1") => tunnel.version = Some("1"),
                    Some("2") => tunnel.version = Some("2"),
                    Some("0") => {
                        tunnel.version = Some("1");
                        tunnel.note("ike.version", "1 and 2");
                    }
                    _ => tunnel.note("ike.version", DEFAULT),
                }
            }
            tunnel.emit(rel, out);
        }
    }
}

fn openvpn(tunnel: &xml::Element<'_>, rel: &str, out: &mut Found) {
    if off(tunnel) {
        return;
    }
    let mut s = Setting::new("OpenVPN tunnel", ProtocolType::Other, tunnel.line);
    let mut seen = Vec::new();
    // One key for both sides, with no key exchange at all.
    let static_key = tunnel
        .child("mode")
        .is_some_and(|e| e.text == "p2p_shared_key");
    // Without a negotiation OpenVPN gets the fallback alone: `openvpn.inc`
    // writes `ncp-disable`, and leaves the list out.
    let switched_off = tunnel
        .child("ncp_enable")
        .is_some_and(|e| e.text == "disabled");
    // The first cipher that does not protect the data against changes itself.
    let mut needs_a_mac: Option<String> = None;
    for name in [
        "crypto",
        "data_ciphers",
        "ncp-ciphers",
        "data-ciphers",
        "data_ciphers_fallback",
        "data-ciphers-fallback",
    ] {
        let negotiated = matches!(name, "data_ciphers" | "ncp-ciphers" | "data-ciphers");
        for list in all(tunnel, name) {
            if negotiated && (static_key || switched_off) {
                if !list.text.is_empty() {
                    s.note(
                        "tls.setting.notInEffect",
                        format!("line {} ({name}): no cipher is negotiated", list.line),
                    );
                }
                continue;
            }
            for word in list.text.split([',', ':']).map(str::trim) {
                match word {
                    "" => continue,
                    "none" => {
                        s.note("protocol.noEncryption", "a tunnel has no cipher");
                        needs_a_mac.get_or_insert_with(|| "a tunnel without a cipher".into());
                    }
                    word => match names::parse(word) {
                        Some(spec) => {
                            if !protects_itself(word) {
                                needs_a_mac.get_or_insert_with(|| spec.name());
                            }
                            s.algorithm(list.line, "encryption", spec);
                        }
                        None => s.unknown("openvpn.cipher.notRecognised"),
                    },
                }
                seen.push(name);
            }
        }
    }
    if seen.is_empty() {
        s.note("openvpn.ciphers", DEFAULT);
    }
    match tunnel
        .child("digest")
        .or_else(|| tunnel.child("auth"))
        .filter(|e| !e.text.is_empty())
    {
        None => s.note("openvpn.digest", DEFAULT),
        Some(e) if e.text == "none" => {
            s.note("openvpn.digest", "none");
            if let Some(cipher) = needs_a_mac {
                s.note(
                    "protocol.noIntegrity",
                    format!("the digest is none, and {cipher} does not protect the data itself"),
                );
            }
        }
        Some(e) => {
            let word = e.text.to_ascii_lowercase();
            let word = word.strip_prefix("rsa-").unwrap_or(&word);
            match network::digest(word).or_else(|| names::digest(word)) {
                Some(hash) => {
                    let spec = AlgorithmSpec::new(Family::Hmac).with_digest(hash);
                    s.algorithm(e.line, "mac", spec);
                }
                None => s.unknown("openvpn.digest.notRecognised"),
            }
        }
    }
    if let Some(e) = tunnel.child("dh_length") {
        if let Ok(bits) = e.text.parse::<u32>() {
            if (512..=16_384).contains(&bits) {
                let spec = AlgorithmSpec::new(Family::Dh).bits(bits).ephemeral();
                s.algorithm(e.line, "keyExchange", spec);
            }
        }
    }
    if static_key {
        s.note("openvpn.mode", "one static key for both sides");
    }
    s.emit(rel, out);
}

fn system(section: &xml::Element<'_>, root: &str, rel: &str, hashes: &mut Hashes, out: &mut Found) {
    let (product, label) = match root {
        "pfsense" => ("pfSense", "pfSense SSH"),
        "opnsense" => ("OPNsense", "OPNsense SSH"),
        _ => return,
    };
    for user in all(section, "user") {
        for name in ["bcrypt-hash", "sha512-hash", "md5-hash", "password"] {
            for field in all(user, name).filter(|e| !e.text.is_empty()) {
                // `*` stands for no password, and older files hold the words
                // of another form, which is said to be not read.
                if field.text != "*" {
                    out.partly_read |= !hashes.stored(field.line, field.text);
                }
            }
        }
    }
    let page = section.child("webgui");
    if let Some(http) = page
        .and_then(|p| p.child("protocol"))
        .filter(|p| p.text.eq_ignore_ascii_case("http"))
    {
        let mut s = Setting::new(
            "Firewall administration over HTTP",
            ProtocolType::Other,
            http.line,
        );
        s.note(
            "protocol.noEncryption",
            "the firewall administration page uses HTTP",
        );
        s.emit(rel, out);
    } else if let Some(list) = page
        .and_then(|page| page.child("ssl-ciphers"))
        .filter(|e| !e.text.is_empty())
    {
        let place = format!("administration, line {}", list.line);
        let mut policy = Policy::new(product, &place, list.line);
        for name in list.text.split([':', ',']).map(str::trim) {
            policy.suite(list.line, name);
        }
        policy.emit(rel, out);
    }
    let Some(ssh) = section.child("ssh") else {
        return;
    };
    // It runs when this element is there, and only then: `system/ssh/enable`
    // in `sshd` of pfSense, `openssh_enabled()` in `openssh.inc` of OPNsense.
    let switch = if root == "pfsense" {
        "enable"
    } else {
        "enabled"
    };
    let off_words = ["0", "disabled", "off", "no", "false"];
    let runs = ssh
        .child(switch)
        .is_some_and(|e| !off_words.iter().any(|w| e.text.eq_ignore_ascii_case(w)));
    if off(ssh) || !runs {
        passed_over(ssh, out);
        return;
    }
    let mut s = Setting::new(label, ProtocolType::Ssh, ssh.line);
    let mut used = false;
    for (name, kind) in [
        ("ciphers", "cipher"),
        ("macs", "mac"),
        ("kex", "kex"),
        ("keys", "key"),
        ("keysig", "key"),
    ] {
        for list in all(ssh, name).filter(|e| !e.text.is_empty()) {
            used = true;
            ssh_words(&mut s, list.line, kind, parts(list));
        }
    }
    if used {
        s.emit(rel, out);
    }
}

#[cfg(test)]
#[test]
fn audit_device_21() {
    use crate::readers::{
        device_checks::{has, rule},
        network::scan,
    };
    let f=scan("config.xml","<pfsense><system><webgui><protocol>http</protocol></webgui><ssh><enable>disabled</enable><ciphers>3des-cbc</ciphers></ssh></system></pfsense>");
    assert!(!has(&f, "3DES-168-CBC", 1));
    assert!(rule(f, "weak/no-encryption"));
    let f=scan("config.xml","<pfsense><ipsec><phase1><prfselect_enable>yes</prfselect_enable><prf-algorithm>sha2_256</prf-algorithm></phase1></ipsec></pfsense>");
    assert!(has(&f, "HMAC-SHA-256", 1));
    let f=scan("config.xml","<pfsense><system><ssh><enable>enabled</enable>\n<ciphers>3des-cbc</ciphers></ssh></system></pfsense>");
    assert!(has(&f, "3DES-168-CBC", 2) && has(&f, "pfSense SSH", 1));
}

#[cfg(test)]
#[test]
fn ssh_of_a_firewall_runs_only_when_it_is_switched_on() {
    use crate::readers::{device_checks::has, network::scan};
    for (root, switch, runs) in [
        ("pfsense", "<enable>enabled</enable>", true),
        ("pfsense", "<enable/>", true),
        ("pfsense", "<enable>DISABLED</enable>", false),
        ("pfsense", "<!-- <enable>enabled</enable> -->", false),
        ("pfsense", "", false),
        ("opnsense", "<enabled>enabled</enabled>", true),
        ("opnsense", "<enabled>1</enabled>", true),
        ("opnsense", "<enabled>Disabled</enabled>", false),
        ("opnsense", "<enable>DISABLED</enable>", false),
        ("opnsense", "<noauto>1</noauto>", false),
        ("opnsense", "", false),
    ] {
        let text = format!(
            "<{root}><system><ssh>{switch}\n<ciphers>3des-cbc</ciphers></ssh></system></{root}>"
        );
        let found = scan("config.xml", &text);
        assert_eq!(has(&found, "3DES-168-CBC", 2), runs, "{text}");
        assert_eq!(found.assets.is_empty(), !runs, "{text}");
    }
}

/// pfSense keeps the function in its file when the switch is taken back.
#[cfg(test)]
#[test]
fn a_function_of_its_own_counts_only_with_its_switch() {
    use crate::readers::{device_checks::has, network::scan};
    for (switch, counts) in [
        ("<prfselect_enable>yes</prfselect_enable>", true),
        ("<prfselect_enable></prfselect_enable>", false),
        ("<prfselect_enable/>", false),
        ("<!-- <prfselect_enable>yes</prfselect_enable> -->", false),
        ("", false),
    ] {
        let text = format!(
            "<pfsense><ipsec><phase1>{switch}<encryption><item>\n\
             <hash-algorithm>sha256</hash-algorithm>\n\
             <prf-algorithm>sha1</prf-algorithm>\n\
             </item></encryption></phase1></ipsec></pfsense>"
        );
        let found = scan("config.xml", &text);
        assert!(has(&found, "HMAC-SHA-256", 2), "{text}");
        assert_eq!(has(&found, "HMAC-SHA-1", 3), counts, "{text}");
    }
}
