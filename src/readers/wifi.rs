//! Wi-Fi settings in hostapd, wpa_supplicant, NetworkManager and OpenWrt.

use super::{
    ipsec,
    network::{self, Setting, DEFAULT},
    Ctx,
};
use crate::error::Result;
use crate::fsio::FileView;
use crate::model::{AlgorithmSpec, Family, Found, Mode, ProtocolType};
use std::collections::{BTreeMap, HashMap};

pub(super) const ABOUT: &str = "Wi-Fi settings in hostapd.conf, wpa_supplicant.conf, .nmconnection files and the wireless file of OpenWrt: WPA versions, WEP, TKIP, CCMP, GCMP, key management and SAE groups";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Format {
    Ap,
    Client,
    Manager,
    OpenWrt,
}

/// What a file says of one network.
#[derive(Default)]
struct Profile<'a> {
    disabled: bool,
    invalid_switch: bool,
    /// The line that names the network, or that begins it
    network: Option<u32>,
    /// NetworkManager: the profile has a section on its security.
    secured: bool,
    /// The settings that give a key for WEP, each with its line
    wep: BTreeMap<&'a str, u32>,
    /// The line that switches MACsec on, which is for wired networks
    macsec: Option<u32>,
    /// Numbers that decide what protects the network, and whether they are
    /// other than 0
    switches: BTreeMap<&'a str, bool>,
    fields: BTreeMap<&'static str, (u32, &'a str)>,
}

/// What protects a network.
enum Kind {
    /// WPA in any version, also where the file leaves it to the default
    Wpa,
    /// WEP: the line that says so, and where its keys come from
    Wep(u32, &'static str),
    /// Nothing encrypts, and why
    Open(&'static str),
    /// MACsec on a wired network
    MacSec,
    /// A sign-in with IEEE 802.1X that asks for no keys, or a wired network:
    /// the file does not say what encrypts
    SignIn,
    /// The network for signing up of Hotspot 2.0, which this reader does not
    /// take apart
    Osen,
    /// WPA is off, and the file is for no Wi-Fi network
    Nothing,
}

/// What a file says for all of its networks.
#[derive(Default)]
struct WholeFile<'a> {
    /// The program works on a wired network, or on none.
    wired: bool,
    sae_groups: Option<(u32, &'a str)>,
}

const KEY: &str = "configured";
const FROM_SIGN_IN: &str = "keys from IEEE 802.1X";

fn words(value: &str) -> impl Iterator<Item = &str> {
    value
        .split(|c: char| c.is_ascii_whitespace() || c == ';')
        .filter(|v| !v.is_empty())
}

impl<'a> Profile<'a> {
    fn take(&mut self, format: Format, line: u32, key: &'a str, value: &'a str) {
        let field = match (format, key) {
            (_, "ssid") | (Format::Ap, "ssid2") => {
                self.network.get_or_insert(line);
                self.switches.insert("ssid", true);
                return;
            }
            // The file is a whole one, and not a part to be put into another.
            (Format::Ap, "interface") => {
                self.switches.insert(key, true);
                return;
            }
            (Format::Ap | Format::Client, "macsec_policy") => {
                self.macsec = (value != "0").then_some(line);
                return;
            }
            (
                Format::Ap,
                "ieee8021x" | "osen" | "wep_key_len_broadcast" | "wep_key_len_unicast",
            )
            | (Format::Client, "eapol_flags")
            | (Format::Ap | Format::Client, "macsec_integ_only") => {
                self.switches.insert(key, value != "0");
                return;
            }
            // 1 and 2: somebody else holds the key.
            (Format::Manager, "wep-key-flags") => {
                self.wep_key(
                    line,
                    key,
                    value.parse().is_ok_and(|flags: u8| flags & 3 != 0),
                );
                return;
            }
            (Format::Client, "disabled") | (Format::Ap, "start_disabled") => {
                self.disabled = value != "0";
                self.invalid_switch =
                    !matches!((format, value), (_, "0" | "1") | (Format::Client, "2"));
                return;
            }
            (Format::Ap | Format::Client, "wep_key0" | "wep_key1" | "wep_key2" | "wep_key3")
            | (Format::Manager, "wep-key0" | "wep-key1" | "wep-key2" | "wep-key3") => {
                // That there is a key suffices. Never retain its value.
                let is_key = !value.trim_matches(['"', '\'']).is_empty();
                self.wep_key(line, key, is_key);
                return;
            }
            (Format::Ap, "wpa") => "wpa",
            (Format::Client | Format::Manager, "proto") => "proto",
            (Format::Ap, "wpa_key_mgmt")
            | (Format::Client, "key_mgmt")
            | (Format::Manager, "key-mgmt") => "key",
            (Format::Ap, "wpa_pairwise") => "wpa_pairwise",
            (Format::Ap, "rsn_pairwise") => "rsn_pairwise",
            (Format::Ap, "group_cipher") | (Format::Client | Format::Manager, "group") => "group",
            (Format::Client | Format::Manager, "pairwise") => "pairwise",
            (Format::Ap | Format::Client, "sae_groups") | (Format::Manager, "sae-groups") => "sae",
            (Format::Ap | Format::Client, "macsec_csindex") => "macsec",
            _ => return,
        };
        self.fields.insert(field, (line, value));
    }

    /// One of the four keys for WEP. A later line for the same one counts, and
    /// one without a key takes it away.
    fn wep_key(&mut self, line: u32, name: &'a str, is_key: bool) {
        if is_key {
            self.wep.insert(name, line);
        } else {
            self.wep.remove(name);
        }
    }

    /// What protects the network, as `hostapd_set_security_params()` of
    /// hostapd and `wpa_supplicant_ssid_bss_match()` of wpa_supplicant decide
    /// it. The file can be for a wired network.
    fn kind(&self, format: Format, wired: bool) -> Kind {
        let wep = self.wep.values().min();
        let wep = wep.map(|line| Kind::Wep(*line, KEY));
        let wpa = self.fields.get("wpa").map(|(_, value)| *value);
        let on = |name: &str| self.switches.get(name) == Some(&true);
        match (format, self.fields.get("key")) {
            (Format::OpenWrt, _) if wpa == Some("0") => {
                wep.unwrap_or(Kind::Open("the network is set to have no encryption"))
            }
            (Format::OpenWrt, _) => Kind::Wpa,
            (Format::Ap, _) if wpa.is_some_and(|value| value != "0") => Kind::Wpa,
            (Format::Ap, _) if self.macsec.is_some() => Kind::MacSec,
            (Format::Ap, _) if wired => Kind::Nothing,
            (Format::Ap, _) => {
                let lengths = on("wep_key_len_broadcast") || on("wep_key_len_unicast");
                match (wep, self.network) {
                    (_, Some(line)) if on("ieee8021x") && lengths => Kind::Wep(line, FROM_SIGN_IN),
                    (Some(wep), _) => wep,
                    _ if on("osen") => Kind::Osen,
                    (None, Some(_)) if wpa.is_some() => {
                        Kind::Open("wpa is 0, and the network has no WEP key")
                    }
                    // Without the line hostapd uses no WPA.
                    (None, Some(_)) => Kind::Open("the network has no line wpa and no WEP key"),
                    (None, None) if wpa.is_some() => Kind::Nothing,
                    // Without the line `wpa` the settings for WPA do nothing.
                    (None, None) if on("interface") => Kind::Nothing,
                    // A part of the settings of a network
                    (None, None) => Kind::Wpa,
                }
            }
            (Format::Manager, None) => match (wep, self.network) {
                (Some(wep), _) => wep,
                (None, Some(_)) if !self.secured => {
                    Kind::Open("the profile has no section wifi-security")
                }
                _ => Kind::Wpa,
            },
            // The default is WPA, and a key for WEP is then not used.
            (Format::Client, None) => Kind::Wpa,
            (Format::Client | Format::Manager, Some((line, value))) => {
                let is = |own: &str, word: &str| own.eq_ignore_ascii_case(word);
                let sign_in = words(value).any(|own| is(own, "IEEE8021X"));
                let none = words(value).any(|own| is(own, "NONE"));
                let wpa = words(value).any(|own| !is(own, "IEEE8021X") && !is(own, "NONE"));
                match wep {
                    _ if wpa || !(sign_in || none) => Kind::Wpa,
                    _ if self.macsec.is_some() => Kind::MacSec,
                    _ if self.takes_keys_from_sign_in(format, wired) => {
                        Kind::Wep(*line, FROM_SIGN_IN)
                    }
                    Some(wep) => wep,
                    None if sign_in || wired => Kind::SignIn,
                    None if format == Format::Manager => {
                        Kind::Open("key-mgmt is none, and the profile has no WEP key")
                    }
                    None => Kind::Open("key_mgmt is NONE, and the network has no WEP key"),
                }
            }
        }
    }

    /// Whether the network accepts keys for WEP from a sign-in. IEEE8021X asks
    /// for them by default, other than on a wired network.
    fn takes_keys_from_sign_in(&self, format: Format, wired: bool) -> bool {
        let asks = match format {
            Format::Ap | Format::OpenWrt => false,
            Format::Manager => true,
            Format::Client => {
                let is = |name: &str, on: bool| self.switches.get(name) == Some(&on);
                is("ssid", true) && !wired && !is("eapol_flags", false)
            }
        };
        let key = self.fields.get("key").map_or("", |(_, value)| *value);
        asks && words(key).any(|own| own.eq_ignore_ascii_case("IEEE8021X"))
    }

    fn emit(&self, format: Format, rel: &str, out: &mut Found, whole: &WholeFile<'_>) {
        if self.disabled {
            out.partly_read |= self.invalid_switch;
            return;
        }
        let lines = self.fields.values().map(|field| field.0);
        let Some(first) = lines
            .chain(self.wep.values().copied())
            .chain(self.macsec)
            .min()
            .or(self.network)
        else {
            return;
        };
        let kind = self.kind(format, whole.wired);
        let mut s = match kind {
            Kind::MacSec => Setting::new("MACsec", ProtocolType::Other, first),
            _ => Setting::new("Wi-Fi security", ProtocolType::Wpa, first),
        };
        s.note(
            "wifi.product",
            match format {
                Format::Ap => "hostapd",
                Format::Client => "wpa_supplicant",
                Format::Manager => "NetworkManager",
                Format::OpenWrt => "OpenWrt",
            },
        );
        match kind {
            Kind::Nothing => return,
            Kind::Wpa => {
                self.wpa(&mut s, whole.sae_groups);
                // Beside WPA the network then accepts WEP too.
                if self.takes_keys_from_sign_in(format, whole.wired) {
                    let line = self.fields.get("key").map_or(first, |(line, _)| *line);
                    wep(&mut s, line, FROM_SIGN_IN);
                }
            }
            Kind::Wep(line, keys) => wep(&mut s, line, keys),
            Kind::Open(why) => s.note("protocol.noEncryption", why),
            Kind::MacSec => self.mac_sec(&mut s),
            Kind::Osen => s.unknown("wifi.keyManagement.notRecognised"),
            Kind::SignIn => {}
        }
        let key = self.fields.get("key").filter(|_| format != Format::Ap);
        if let (false, Some((_, value))) = (matches!(kind, Kind::Wpa), key) {
            let written: Vec<&str> = words(value).collect();
            s.note("wifi.keyManagement", written.join(" ").to_ascii_uppercase());
        }
        s.emit(rel, out);
    }

    /// MACsec encrypts, where the file does not ask for integrity alone.
    fn mac_sec(&self, s: &mut Setting) {
        let only_integrity = self.switches.get("macsec_integ_only") == Some(&true);
        if only_integrity {
            s.integrity_only(
                "macsec_integ_only is 1, and MACsec then gives integrity only",
                "IEEE 802.1AE",
            );
        }
        let (line, name, bits) = match self.fields.get("macsec") {
            None => return s.note("wifi.macsec", DEFAULT),
            Some((line, "0")) => (*line, "GCM-AES-128", 128),
            Some((line, "1")) => (*line, "GCM-AES-256", 256),
            Some(_) => return s.unknown("wifi.cipher.notRecognised"),
        };
        s.note("wifi.macsec", name);
        let role = if only_integrity { "mac" } else { "encryption" };
        let spec = AlgorithmSpec::new(Family::Aes).bits(bits).mode(Mode::Gcm);
        s.algorithm(line, role, spec);
    }

    /// The versions of WPA, the ways to sign in and the ciphers.
    fn wpa(&self, s: &mut Setting, global_sae: Option<(u32, &str)>) {
        let field = |k| self.fields.get(k).map(|(_, v)| *v);
        let mut protocols = Vec::new();
        if let Some(bits) = field("wpa") {
            match bits {
                "1" => protocols.push("WPA"),
                "2" => protocols.push("RSN"),
                "3" => protocols.extend(["WPA", "RSN"]),
                _ => s.unknown("wifi.versions.notRecognised"),
            }
        } else if let Some(value) = field("proto") {
            for token in words(value) {
                match token.to_ascii_uppercase().as_str() {
                    "WPA" => protocols.push("WPA"),
                    "RSN" | "WPA2" => protocols.push("RSN"),
                    _ => s.unknown("wifi.versions.notRecognised"),
                }
            }
        }
        if protocols.contains(&"WPA") {
            s.note(
                "protocol.weakVersion",
                "the original WPA protocol is configured",
            );
        }
        if !protocols.is_empty() {
            s.note("wifi.versions", protocols.join(" "));
        } else if field("wpa").is_none() && field("proto").is_none() {
            s.note("wifi.versions", DEFAULT);
        }
        let mut sae = false;
        if let Some(value) = field("key") {
            let mut methods = Vec::new();
            for token in words(value) {
                let method = token.to_ascii_uppercase();
                if matches!(
                    method.as_str(),
                    "NONE"
                        | "WPA-PSK"
                        | "WPA-EAP"
                        | "SAE"
                        | "SAE-EXT-KEY"
                        | "FT-SAE"
                        | "FT-SAE-EXT-KEY"
                        | "FT-PSK"
                        | "FT-EAP"
                        | "FT-EAP-SHA384"
                        | "WPA-EAP-SUITE-B-192"
                        | "WPA-EAP-SUITE-B"
                        | "OWE"
                        | "IEEE8021X"
                        | "IEEE802.1X"
                        | "WPA-PSK-SHA256"
                        | "WPA-EAP-SHA256"
                        | "WPA-EAP-SHA384"
                        | "FILS-SHA256"
                        | "FILS-SHA384"
                        | "FT-FILS-SHA256"
                        | "FT-FILS-SHA384"
                        | "PASN"
                        | "DPP"
                ) {
                    sae |= matches!(
                        method.as_str(),
                        "SAE" | "SAE-EXT-KEY" | "FT-SAE" | "FT-SAE-EXT-KEY"
                    );
                    if !methods.contains(&method) {
                        methods.push(method);
                    }
                } else {
                    s.unknown("wifi.keyManagement.notRecognised");
                }
            }
            if !methods.is_empty() {
                s.note("wifi.keyManagement", methods.join(" "));
            } else {
                s.unknown("wifi.keyManagement.notRecognised");
            }
        } else {
            s.note("wifi.keyManagement", DEFAULT);
        }
        for (key, prop) in [
            ("wpa_pairwise", "wifi.wpaPairwise"),
            ("rsn_pairwise", "wifi.rsnPairwise"),
            ("pairwise", "wifi.pairwise"),
            ("group", "wifi.group"),
        ] {
            if (key == "rsn_pairwise" && field("wpa") == Some("1"))
                || (key == "wpa_pairwise"
                    && field("wpa") == Some("2")
                    && field("rsn_pairwise").is_some())
            {
                continue;
            }
            if let Some(&(line, value)) = self.fields.get(key) {
                ciphers(s, line, prop, value);
            }
        }
        if field("wpa_pairwise").is_none()
            && field("rsn_pairwise").is_none()
            && field("pairwise").is_none()
        {
            s.note("wifi.pairwise", DEFAULT);
        }
        if sae {
            if let Some((line, value)) = self.fields.get("sae").copied().or(global_sae) {
                let mut groups = Vec::new();
                for token in words(value) {
                    if let Some((id, spec)) = token
                        .parse::<u16>()
                        .ok()
                        .and_then(|id| {
                            ipsec::key_exchange(&format!("dh{id}")).map(|spec| (id, spec))
                        })
                        .filter(|(_, spec)| matches!(spec.family, Family::Dh | Family::Ecdh))
                    {
                        if !groups.contains(&id) && groups.len() < 64 {
                            groups.push(id);
                            s.algorithm(line, "keyExchange", spec);
                        }
                    } else {
                        s.unknown("wifi.saeGroups.notRecognised");
                    }
                }
                if groups.is_empty() {
                    s.unknown("wifi.saeGroups.notRecognised");
                } else {
                    s.note(
                        "wifi.saeGroups",
                        groups
                            .iter()
                            .map(u16::to_string)
                            .collect::<Vec<_>>()
                            .join(" "),
                    );
                }
            } else {
                s.note("wifi.saeGroups", DEFAULT);
            }
        }
    }
}

fn wep(s: &mut Setting, line: u32, keys: &'static str) {
    s.note("wifi.wep", keys);
    s.algorithm(line, "encryption", AlgorithmSpec::new(Family::Rc4));
    s.note("protocol.weakVersion", "WEP is configured");
}

fn ciphers(s: &mut Setting, line: u32, prop: &'static str, value: &str) {
    let mut known = Vec::new();
    for token in words(value) {
        let name = token.to_ascii_uppercase();
        let spec = match name.as_str() {
            "TKIP" | "WEP40" | "WEP104" | "WEP" => AlgorithmSpec::new(Family::Rc4),
            "CCMP" | "CCMP-128" => AlgorithmSpec::new(Family::Aes).bits(128).mode(Mode::Ccm),
            "GCMP" | "GCMP-128" => AlgorithmSpec::new(Family::Aes).bits(128).mode(Mode::Gcm),
            "CCMP-256" => AlgorithmSpec::new(Family::Aes).bits(256).mode(Mode::Ccm),
            "GCMP-256" => AlgorithmSpec::new(Family::Aes).bits(256).mode(Mode::Gcm),
            _ => {
                s.unknown("wifi.cipher.notRecognised");
                continue;
            }
        };
        if !known.contains(&name) {
            known.push(name);
            s.algorithm(line, "encryption", spec);
        }
    }
    if known.is_empty() {
        s.unknown("wifi.cipher.notRecognised");
    } else {
        s.note(prop, known.join(" "));
    }
}

/// Whether a file with settings is one of a program by its name, or by the
/// folder it is in.
fn belongs_to(name: &str, rel: &str, program: &str) -> bool {
    let folder = rel.rsplit(['/', '!']).nth(1).unwrap_or("");
    name.ends_with(".conf") && (name.starts_with(program) || folder == program)
}

/// What the word of OpenWrt for the encryption of a network stands for, as
/// `wireless_vif_parse_encryption` in its `netifd-wireless.sh` reads it: the
/// versions of WPA as `wpa=` of hostapd says them, how a station signs in, and
/// the ciphers when the word names them (`psk2+ccmp`, `psk-mixed/tkip+aes`).
fn openwrt_word(word: &str) -> Option<(&'static str, &'static str, Option<&'static str>)> {
    let has = |part: &str| word.contains(part);
    let starts = |list: &[&str]| list.iter().any(|start| word.starts_with(start));
    let versions =
        if starts(&["wpa2", "wpa3", "sae", "owe", "psk3"]) || has("psk2") || word == "dpp" {
            "2"
        } else if has("mixed") && (word.starts_with("wpa") || has("psk")) {
            "3"
        } else if word.starts_with("wpa") || has("psk") {
            "1"
        } else {
            return None;
        };
    let keys = if starts(&["owe"]) {
        "OWE"
    } else if word == "dpp" {
        "DPP"
    } else if starts(&["wpa3-192"]) {
        "WPA-EAP-SUITE-B-192"
    } else if starts(&["wpa3-mixed"]) {
        "WPA-EAP WPA-EAP-SHA256"
    } else if starts(&["wpa3"]) {
        "WPA-EAP-SHA256"
    } else if starts(&["psk3-mixed", "sae-mixed", "sae-compat"]) {
        "WPA-PSK SAE"
    } else if starts(&["psk3", "sae"]) {
        "SAE"
    } else if has("psk") {
        "WPA-PSK"
    } else {
        "WPA-EAP"
    };
    let ends = |list: &[&str]| list.iter().any(|end| word.ends_with(end));
    let ciphers = if ends(&["tkip+aes", "tkip+ccmp", "aes+tkip", "ccmp+tkip"]) {
        Some("CCMP TKIP")
    } else if ends(&["ccmp256"]) {
        Some("CCMP-256")
    } else if ends(&["aes", "ccmp"]) {
        Some("CCMP")
    } else if ends(&["tkip"]) {
        Some("TKIP")
    } else if ends(&["gcmp256"]) || starts(&["wpa3-192"]) {
        Some("GCMP-256")
    } else if ends(&["gcmp"]) {
        Some("GCMP")
    } else if starts(&["sae-compat"]) {
        Some("CCMP")
    } else {
        None
    };
    Some((versions, keys, ciphers))
}

/// The word that holds for a radio on the band of 6 GHz, where only WPA3 and
/// OWE are allowed: `encryption_6g` in `iface.uc` of OpenWrt. Releases that do
/// not replace the word do not start such a network.
fn on_6_ghz(word: &str) -> String {
    let (versions, ciphers) = word.split_at(word.find('+').unwrap_or(word.len()));
    let versions = match versions {
        "none" => "owe",
        "psk" | "psk2" | "psk-mixed" | "psk3-mixed" | "sae-mixed" => "sae",
        "wpa" | "wpa2" | "wpa-mixed" | "wpa3-mixed" => "wpa3",
        other => other,
    };
    format!("{versions}{ciphers}")
}

/// The commands of a file of UCI, each with its line and its words, as `file.c`
/// of UCI takes them apart: quotes, which can go over several lines, a
/// backslash, `;` between two commands, and `#` up to the end of the line.
struct Commands<'a> {
    signs: std::str::Chars<'a>,
    line: u32,
    /// The text ends inside of quotes.
    cut: bool,
}

impl Iterator for Commands<'_> {
    type Item = (u32, Vec<String>);

    fn next(&mut self) -> Option<Self::Item> {
        let mut begins = self.line;
        let mut words: Vec<String> = Vec::new();
        // The word at this place. Two quotes with nothing between are one too.
        let mut word: Option<String> = None;
        let mut quote = None;
        let mut remark = false;
        while let Some(sign) = self.signs.next() {
            self.line = self.line.saturating_add(u32::from(sign == '\n'));
            if remark && sign != '\n' {
                continue;
            }
            match (quote, sign) {
                (Some(own), _) if sign == own => quote = None,
                (None | Some('"'), '\\') => {
                    // At the end of a line it takes the next one to this one.
                    let next = self.signs.next().filter(|sign| *sign != '\r');
                    match next.or_else(|| self.signs.next()) {
                        Some('\n') => self.line = self.line.saturating_add(1),
                        next => word.get_or_insert_default().extend(next),
                    }
                }
                (Some(_), _) => word.get_or_insert_default().push(sign),
                (None, '\'' | '"') => {
                    quote = Some(sign);
                    word.get_or_insert_default();
                }
                (None, '#') => remark = true,
                (None, '\n' | ';') => {
                    words.extend(word.take());
                    if !words.is_empty() {
                        return Some((begins, words));
                    }
                    begins = self.line;
                    remark = false;
                }
                (None, _) if sign.is_ascii_whitespace() => words.extend(word.take()),
                (None, _) => word.get_or_insert_default().push(sign),
            }
        }
        self.cut |= quote.is_some();
        words.extend(word);
        (!words.is_empty()).then_some((begins, words))
    }
}

/// The options that say what protects a network, and whether it is in use.
const OPTIONS: [&str; 5] = ["band", "device", "disabled", "encryption", "mode"];

/// A section of a file of UCI: its line, its kind and name, and what holds in
/// the end.
#[derive(Default)]
pub(super) struct Section {
    pub(super) line: u32,
    pub(super) kind: String,
    /// Empty for a section without a name
    pub(super) name: String,
    pub(super) options: BTreeMap<&'static str, (u32, String)>,
}

impl Section {
    pub(super) fn says(&self, option: &str) -> &str {
        self.options.get(option).map_or("", |(_, value)| value)
    }

    /// Only these two words switch off (`uci_attr_to_blob()` in `blob.c` of
    /// UCI, and `parse_bool()` in `utils.uc` of OpenWrt).
    pub(super) fn is_off(&self) -> bool {
        matches!(self.says("disabled"), "1" | "true")
    }
}

/// The sections of a file of UCI with those of their options that a reader
/// asks for, and whether the text ends inside of quotes.
///
/// Of two lines for one option the last one counts, and a section whose name
/// comes again goes on.
pub(super) fn sections(data: &str, wanted: &[&'static str]) -> (Vec<Section>, bool) {
    let mut sections: Vec<Section> = Vec::new();
    let mut names: HashMap<String, usize> = HashMap::new();
    let mut open = 0;
    let mut commands = Commands {
        signs: data.chars(),
        line: 1,
        cut: false,
    };
    for (line, words) in commands.by_ref() {
        let mut words = words.into_iter();
        let command = words.next().unwrap_or_default();
        let name = words.next().unwrap_or_default();
        let value = words.next().unwrap_or_default();
        let adds = match command.as_str() {
            "config" | "c" => {
                let next = sections.len();
                open = match value.as_str() {
                    "" => next,
                    _ => *names.entry(value.clone()).or_insert(next),
                };
                if open == next {
                    sections.push(Section {
                        line,
                        name: value,
                        ..Section::default()
                    });
                }
                if let Some(section) = sections.get_mut(open) {
                    section.kind = name;
                }
                continue;
            }
            "option" | "o" => false,
            "list" | "l" => true,
            _ => continue,
        };
        let option = wanted.iter().find(|option| **option == name);
        let (Some(option), Some(section)) = (option, sections.get_mut(open)) else {
            continue;
        };
        // Only the radios of a network can be a list.
        if adds && *option != "device" {
            continue;
        }
        let held = section.options.remove(option).filter(|_| adds);
        let value = held.map_or_else(String::new, |(_, held)| held + " ") + &value;
        // An empty value takes the option away.
        if !value.is_empty() {
            section.options.insert(option, (line, value));
        }
    }
    (sections, commands.cut)
}

/// The file `/etc/config/wireless` of OpenWrt: one section for each radio and
/// each network, with `option encryption 'psk2+ccmp'` in it.
fn openwrt(data: &str, rel: &str, out: &mut Found) {
    let (sections, cut) = sections(data, &OPTIONS);
    let radios: HashMap<&str, &Section> = sections
        .iter()
        .filter(|section| section.kind == "wifi-device" && !section.name.is_empty())
        .map(|section| (section.name.as_str(), section))
        .collect();
    out.partly_read |= cut && !sections.is_empty();
    let radio = |name: &str| radios.get(name).copied();
    for section in &sections {
        let mode = section.says("mode");
        if section.kind != "wifi-iface" || section.is_off() || mode == "monitor" {
            continue;
        }
        // Nothing is known of a radio that the file does not have.
        let mut radios = section.says("device").split_ascii_whitespace().map(radio);
        let mut in_use = radios
            .clone()
            .filter(|own| !own.is_some_and(Section::is_off));
        if radios.next().is_some() && in_use.clone().next().is_none() {
            continue;
        }
        let only_6_ghz = in_use.clone().next().is_some()
            && in_use.all(|own| own.is_some_and(|own| own.says("band") == "6g"));
        let mut profile = Profile {
            network: Some(section.line),
            ..Profile::default()
        };
        if let Some((line, word)) = section.options.get("encryption") {
            let word = if only_6_ghz {
                on_6_ghz(word)
            } else {
                word.clone()
            };
            let versions = if matches!(word.as_str(), "none" | "open") {
                "0"
            } else if word.contains("wep") {
                profile.wep_key(*line, "wep", true);
                "0"
            } else if let Some((versions, keys, ciphers)) = openwrt_word(&word) {
                // A mesh signs in with SAE, whatever the word is.
                let (versions, keys) = match mode {
                    "mesh" => ("2", "SAE"),
                    _ => (versions, keys),
                };
                profile.fields.insert("key", (*line, keys));
                if let Some(ciphers) = ciphers {
                    profile.fields.insert("pairwise", (*line, ciphers));
                }
                versions
            } else {
                // A word of another release
                "?"
            };
            profile.fields.insert("wpa", (*line, versions));
        }
        profile.emit(Format::OpenWrt, rel, out, &WholeFile::default());
    }
}

pub(super) fn read(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    let format = match view.name().to_ascii_lowercase().as_str() {
        // Each interface can have a file of its own:
        // `wpa_supplicant-wlan0.conf`, `hostapd/wlan0.conf`.
        name if belongs_to(name, view.place(), "hostapd") => Format::Ap,
        name if belongs_to(name, view.place(), "wpa_supplicant") => Format::Client,
        "wireless" => Format::OpenWrt,
        _ if view.ext().eq_ignore_ascii_case("nmconnection") => Format::Manager,
        _ => return Ok(()),
    };
    let rel = view.rel().to_string();
    let Some(data) = network::text(view, cx, &[], out)? else {
        return Ok(());
    };
    if format == Format::OpenWrt {
        openwrt(data, &rel, out);
        return Ok(());
    }
    // The networks of the file. NetworkManager has a file for each.
    let mut done: Vec<Profile<'_>> = Vec::new();
    let mut profile = Profile::default();
    let mut inside = format == Format::Ap;
    let mut in_wifi = false;
    let mut whole = WholeFile::default();
    for (line, raw) in (1u32..).zip(data.lines()) {
        let body = raw.split('#').next().unwrap_or_default().trim();
        if format == Format::Manager && body.starts_with('[') {
            // Two sections of one name are one.
            inside = matches!(body, "[wifi-security]" | "[802-11-wireless-security]");
            in_wifi = matches!(body, "[wifi]" | "[802-11-wireless]");
            profile.secured |= inside;
            continue;
        }
        if format == Format::Client && body == "}" {
            let closed = std::mem::take(&mut profile);
            done.extend(inside.then_some(closed));
            inside = false;
            continue;
        }
        let Some((key, value)) = body.split_once('=') else {
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        if format == Format::Client && key == "network" && value == "{" {
            if inside {
                out.partly_read = true;
            }
            profile = Profile {
                network: Some(line),
                ..Profile::default()
            };
            inside = true;
        } else if format == Format::Ap && key == "bss" {
            done.push(std::mem::take(&mut profile));
            profile.switches.insert("interface", true);
        } else if format == Format::Ap && key == "driver" {
            whole.wired = matches!(value, "none" | "wired" | "macsec_linux" | "macsec_qca");
        } else if inside || (in_wifi && key == "ssid") {
            profile.take(format, line, key, value);
        } else if format == Format::Client && key == "sae_groups" {
            // It holds for the networks above it too.
            whole.sae_groups = Some((line, value));
        } else if format == Format::Client && key == "ap_scan" {
            whole.wired = value == "0";
        }
    }
    if format != Format::Client {
        done.push(profile);
    } else if inside {
        out.partly_read = true;
    }
    for profile in done {
        profile.emit(format, &rel, out, &whole);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::DEFAULT;
    use crate::model::{Family, Inventory};
    use crate::readers::network::{at, scan};

    #[test]
    fn the_wireless_file_of_openwrt_says_the_encryption_of_each_network() {
        let one = |word: &str| {
            scan(
                "etc/config/wireless",
                &format!(
                    "config wifi-device 'radio0'\n\toption band '2g'\n\nconfig wifi-iface 'a'\n\toption ssid 'FILLER'\n\toption encryption '{word}'\n\toption key 'FILLER'\n"
                ),
            )
        };
        for (word, versions, keys, cipher, weak) in [
            ("wep", None, None, Some(Family::Rc4), true),
            ("wep-shared", None, None, Some(Family::Rc4), true),
            ("wep+open", None, None, Some(Family::Rc4), true),
            ("psk", Some("WPA"), Some("WPA-PSK"), None, true),
            (
                "psk+tkip",
                Some("WPA"),
                Some("WPA-PSK"),
                Some(Family::Rc4),
                true,
            ),
            (
                "psk-mixed+tkip+ccmp",
                Some("WPA RSN"),
                Some("WPA-PSK"),
                Some(Family::Rc4),
                true,
            ),
            (
                "psk2+ccmp",
                Some("RSN"),
                Some("WPA-PSK"),
                Some(Family::Aes),
                false,
            ),
            ("psk2", Some("RSN"), Some("WPA-PSK"), None, false),
            (
                "wpa2+aes",
                Some("RSN"),
                Some("WPA-EAP"),
                Some(Family::Aes),
                false,
            ),
            (
                "wpa3-192",
                Some("RSN"),
                Some("WPA-EAP-SUITE-B-192"),
                Some(Family::Aes),
                false,
            ),
            ("sae-mixed", Some("RSN"), Some("WPA-PSK SAE"), None, false),
            ("sae", Some("RSN"), Some("SAE"), None, false),
            ("owe", Some("RSN"), Some("OWE"), None, false),
        ] {
            let found = one(word);
            let entry = found
                .assets
                .iter()
                .find(|a| a.name == "Wi-Fi security")
                .unwrap();
            let of = |name: &str| entry.properties.get(name).map(String::as_str);
            assert_eq!(of("wifi.versions"), versions, "{word}");
            assert_eq!(of("wifi.keyManagement"), keys, "{word}");
            assert_eq!(of("protocol.weakVersion").is_some(), weak, "{word}");
            assert_eq!(of("wifi.product"), Some("OpenWrt"));
            assert!(cipher.is_none_or(|family| at(&found, 6, family)), "{word}");
            assert!(!format!("{:?}", found.assets).contains("FILLER"));
        }
        // A network that is off, and a radio.
        for text in [
            "config wifi-iface 'a'\n\toption encryption 'wep'\n\toption disabled '1'\n",
            "config wifi-device 'a'\n\toption encryption 'wep'\n",
            "#config wifi-iface 'a'\n#\toption encryption 'wep'\n",
        ] {
            assert!(scan("wireless", text).assets.is_empty(), "{text}");
        }
        // A word of a later version is said to be one. OpenWrt knows its words
        // in small letters only.
        for word in ["future", "PSK2+CCMP", "WEP", "None"] {
            let entry = one(word);
            let network = entry.assets.iter().find(|a| a.name == "Wi-Fi security");
            let own = &network.unwrap().properties;
            assert!(own.contains_key("wifi.versions.notRecognised"), "{word}");
            assert!(!own.contains_key("wifi.versions"), "{word}");
            assert!(!own.contains_key("protocol.noEncryption"), "{word}");
        }
    }

    /// What is said of each network of a file, with its line in front, and the
    /// weak points that it has behind.
    fn networks(name: &str, text: &str) -> Vec<String> {
        let found = scan(name, text);
        assert!(!found.partly_read, "{text}");
        let mut inventory = Inventory::new(100);
        inventory.absorb(found);
        inventory.finish();
        crate::assess::assess(&mut inventory);
        let mut all = Vec::new();
        for network in inventory.assets().filter(|a| a.name == "Wi-Fi security") {
            let mut said: Vec<&str> = Vec::new();
            for property in [
                "wifi.versions",
                "wifi.keyManagement",
                "wifi.pairwise",
                "wifi.wpaPairwise",
                "wifi.rsnPairwise",
                "wifi.wep",
                "protocol.noEncryption",
            ] {
                said.extend(network.properties.get(property).map(String::as_str));
            }
            let findings = inventory.findings.iter();
            let own = findings.filter(|f| f.asset == network.bom_ref && f.rule.starts_with("weak"));
            let mut rules: Vec<&str> = own.map(|f| f.rule).collect();
            rules.sort_unstable();
            let line = network.occurrences[0].line.unwrap();
            all.push((
                line,
                format!(
                    "{line}: {} {rules:?}",
                    said.join(", ").replace(DEFAULT, "?")
                ),
            ));
        }
        all.sort();
        all.into_iter().map(|(_, network)| network).collect()
    }

    const OPEN: &str = "the network is set to have no encryption [\"weak/no-encryption\"]";
    const WEP: &str = "[\"weak/protocol-version\", \"weak/rc4\"]";

    #[test]
    fn of_two_lines_in_a_section_of_openwrt_the_last_one_counts() {
        for (first, second, wanted) in [
            ("wep", "none", format!("3: {OPEN}")),
            ("psk2+ccmp", "none", format!("3: {OPEN}")),
            ("psk2+ccmp", "open", format!("3: {OPEN}")),
            ("none", "psk2+ccmp", "3: RSN, WPA-PSK, CCMP []".to_string()),
            (
                "wep+shared",
                "psk2+ccmp",
                "3: RSN, WPA-PSK, CCMP []".to_string(),
            ),
            ("psk+tkip", "sae", "3: RSN, SAE, ? []".to_string()),
            ("psk2+ccmp", "wep", format!("3: configured {WEP}")),
            // An empty value takes the option away.
            ("wep", "", "1: ?, ?, ? []".to_string()),
        ] {
            let text = format!("config wifi-iface 'a'\n\toption encryption '{first}'\n\toption encryption '{second}'\n");
            assert_eq!(networks("wireless", &text), [wanted], "{text}");
        }
        // A section goes on where its name comes again, and one without a name
        // does not.
        let twice = "config wifi-iface 'a'\n\toption encryption 'wep'\n\nconfig wifi-iface 'b'\n\nconfig wifi-iface 'a'\n\toption encryption 'psk2+ccmp'\n";
        assert_eq!(
            networks("wireless", twice),
            ["4: ?, ?, ? []", "7: RSN, WPA-PSK, CCMP []"]
        );
        assert_eq!(
            networks("wireless", &twice.replace(" 'a'", "")),
            [
                format!("2: configured {WEP}"),
                "4: ?, ?, ? []".to_string(),
                "7: RSN, WPA-PSK, CCMP []".to_string()
            ]
        );
        let off = "config wifi-iface 'a'\n\toption encryption 'wep'\nconfig wifi-iface 'a'\n\toption disabled '1'\n";
        assert!(networks("wireless", off).is_empty());
    }

    #[test]
    fn a_network_of_openwrt_is_off_where_all_its_radios_are() {
        for (devices, first, second, on) in [
            ("option device 'radio0'", "1", "0", false),
            ("option device 'radio1'", "1", "0", true),
            ("option device 'radio0 radio1'", "1", "0", true),
            ("option device 'radio0 \tradio1'", "1", "true", false),
            (
                "list device 'radio0'\n\tlist device 'radio1'",
                "1",
                "1",
                false,
            ),
            (
                "list device 'radio0'\n\tlist device 'radio1'",
                "0",
                "1",
                true,
            ),
            (
                "option device 'radio0'\n\tlist device 'radio1'",
                "1",
                "0",
                true,
            ),
            (
                "option device 'radio1'\n\toption device 'radio0'",
                "1",
                "0",
                false,
            ),
            // A radio that the file does not have, and none at all
            ("option device 'radio2'", "1", "1", true),
            ("option device 'radio0 radio2'", "1", "1", true),
            ("option mode 'ap'", "1", "1", true),
            // Words that do not switch off
            ("option device 'radio0'", "yes", "1", true),
            ("option device 'radio0'", "on", "1", true),
            ("option device 'radio0'", "false", "1", true),
        ] {
            let radios = format!("config wifi-device 'radio0'\n\toption disabled '{first}'\n\nconfig wifi-device 'radio1'\n\toption disabled '{second}'\n\n");
            let network =
                format!("config wifi-iface 'a'\n\t{devices}\n\toption encryption 'wep'\n");
            for text in [format!("{radios}{network}"), format!("{network}{radios}")] {
                assert_eq!(networks("wireless", &text).len(), usize::from(on), "{text}");
            }
        }
        for (word, on) in [("1", false), ("true", false), ("0", true), ("yes", true)] {
            let text = format!("config wifi-iface\n\toption disabled '{word}'\n");
            assert_eq!(networks("wireless", &text).len(), usize::from(on), "{word}");
        }
    }

    #[test]
    fn the_mode_and_the_band_of_openwrt_count_too() {
        let one = |band: &str, mode: &str, word: &str| {
            let text = format!("config wifi-device 'r'\n\toption band '{band}'\nconfig wifi-iface\n\toption device 'r'\n\toption mode '{mode}'\n\toption encryption '{word}'\n");
            networks("wireless", &text).join("\n")
        };
        assert_eq!(one("2g", "sta", "none"), format!("6: {OPEN}"));
        assert_eq!(one("2g", "monitor", "none"), "");
        assert_eq!(one("2g", "mesh", "none"), format!("6: {OPEN}"));
        assert_eq!(one("2g", "mesh", "psk2+ccmp"), "6: RSN, SAE, CCMP []");
        assert_eq!(one("2g", "ap", "psk2+ccmp"), "6: RSN, WPA-PSK, CCMP []");
        assert_eq!(one("2g", "ap", "owe"), "6: RSN, OWE, ? []");
        assert_eq!(
            one("2g", "ap", "sae-compat"),
            "6: RSN, WPA-PSK SAE, CCMP []"
        );
        // On 6 GHz there is WPA3 and OWE only.
        assert_eq!(one("6g", "ap", "none"), "6: RSN, OWE, ? []");
        assert_eq!(one("6g", "ap", "psk2+ccmp"), "6: RSN, SAE, CCMP []");
        assert_eq!(one("6g", "ap", "wpa2"), "6: RSN, WPA-EAP-SHA256, ? []");
        assert_eq!(one("6g", "ap", "sae"), "6: RSN, SAE, ? []");
        // One radio of two does not decide it.
        for second in ["config wifi-device 'b'\n\toption band '5g'\n", ""] {
            let text = format!("config wifi-device 'a'\n\toption band '6g'\n{second}config wifi-iface\n\toption device 'a b'\n\toption encryption 'none'\n");
            assert!(networks("wireless", &text)[0].ends_with(OPEN), "{text}");
        }
    }

    #[test]
    fn a_file_of_uci_is_read_in_every_form() {
        for (line, text) in [
            (2, "config wifi-iface a\n option encryption psk2+ccmp\n"),
            (2, "config 'wifi-iface' \"a\"\n\toption \"encryption\" \"psk2+ccmp\"\n"),
            (4, "package wireless\n\nconfig wifi-iface#a\n\toption encryption 'psk2+ccmp' # none\n"),
            (1, "c wifi-iface a; o encryption psk2+ccmp;\n"),
            (4, "config wifi-iface\n\toption ssid 'FILLER\n\toption encryption none'\n\toption encryption psk2'+cc'mp\n"),
            (2, "config wifi-iface\n\toption encryption \\\n\tpsk2+cc\\\r\nmp\n"),
            (3, "\r\nconfig wifi-iface\r\n\toption encryption 'psk2+ccmp'\r\n"),
            (3, "config wifi-iface\n#\toption encryption 'wep'\n\toption encryption 'psk2+ccmp'"),
        ] {
            let wanted = format!("{line}: RSN, WPA-PSK, CCMP []");
            assert_eq!(networks("etc/config/wireless", text), [wanted], "{text}");
        }
        // The quotes never end, so that the rest of the file is one word.
        let cut = scan("wireless", "config wifi-iface\n\toption key 'FILLER\n");
        assert!(cut.partly_read);
        let text = scan("wireless", "It's a file on networks without wires.\n");
        assert!(!text.partly_read && text.assets.is_empty());
    }

    #[test]
    fn a_network_without_encryption_is_reported() {
        let no_wpa = "the network has no line wpa and no WEP key [\"weak/no-encryption\"]";
        let wpa_0 = "wpa is 0, and the network has no WEP key [\"weak/no-encryption\"]";
        let none =
            "NONE, key_mgmt is NONE, and the network has no WEP key [\"weak/no-encryption\"]";
        let no_section = "the profile has no section wifi-security [\"weak/no-encryption\"]";
        let no_key =
            "NONE, key-mgmt is none, and the profile has no WEP key [\"weak/no-encryption\"]";
        let from_sign_in = format!("keys from IEEE 802.1X {WEP}");
        let wep = format!("configured {WEP}");
        for (name, text, wanted) in [
            (
                "hostapd.conf",
                "interface=a\nssid=FILLER\nchannel=6\n",
                format!("2: {no_wpa}"),
            ),
            (
                "hostapd.conf",
                "ssid2=\"FILLER\"\nwpa=0\n",
                format!("2: {wpa_0}"),
            ),
            (
                "hostapd.conf",
                "ssid=FILLER\nwpa_key_mgmt=SAE\nrsn_pairwise=CCMP\n",
                format!("2: {no_wpa}"),
            ),
            (
                "hostapd.conf",
                "ssid=FILLER\n#wpa=2\n",
                format!("1: {no_wpa}"),
            ),
            (
                "hostapd.conf",
                "ssid=FILLER\nwpa=2\nwpa=0\n",
                format!("3: {wpa_0}"),
            ),
            (
                "hostapd.conf",
                "ssid=FILLER\nwpa=0\nwpa=2\n",
                "3: RSN, ?, ? []".to_string(),
            ),
            (
                "hostapd.conf",
                "ssid=FILLER\nieee8021x=1\n",
                format!("1: {no_wpa}"),
            ),
            (
                "hostapd.conf",
                "ssid=FILLER\nieee8021x=1\nwep_key_len_unicast=13\nwep_key_len_broadcast=0\n",
                format!("1: {from_sign_in}"),
            ),
            (
                "hostapd.conf",
                "ssid=FILLER\nieee8021x=0\nwep_key_len_broadcast=13\n",
                format!("1: {no_wpa}"),
            ),
            (
                "hostapd.conf",
                "ssid=FILLER\nieee8021x=1\nwep_key_len_broadcast=13\nwpa=2\n",
                "4: RSN, ?, ? []".to_string(),
            ),
            (
                "hostapd.conf",
                "ssid=FILLER\nwep_key0=FILLER\n",
                format!("2: {wep}"),
            ),
            (
                "hostapd.conf",
                "ssid=FILLER\nosen=0\n",
                format!("1: {no_wpa}"),
            ),
            (
                "wpa_supplicant.conf",
                "network={\n ssid=\"FILLER\"\n key_mgmt=NONE\n}\n",
                format!("3: {none}"),
            ),
            (
                "wpa_supplicant.conf",
                "network={\n key_mgmt=WPA-PSK\n key_mgmt=NONE\n}\n",
                format!("3: {none}"),
            ),
            (
                "wpa_supplicant.conf",
                "network={\n key_mgmt=NONE\n key_mgmt=WPA-PSK\n}\n",
                "3: ?, WPA-PSK, ? []".to_string(),
            ),
            (
                "wpa_supplicant.conf",
                "network={\n key_mgmt=NONE\n wep_key0=FILLER\n}\n",
                format!("2: NONE, {wep}"),
            ),
            (
                "wpa_supplicant.conf",
                "network={\n ssid=\"FILLER\"\n key_mgmt=IEEE8021X\n}\n",
                format!("3: IEEE8021X, {from_sign_in}"),
            ),
            // Wired networks have no name, and their driver asks for no keys.
            (
                "wpa_supplicant.conf",
                "network={\n key_mgmt=IEEE8021X\n}\n",
                "2: IEEE8021X []".to_string(),
            ),
            (
                "wpa_supplicant.conf",
                "network={\n ssid=\"FILLER\"\n key_mgmt=IEEE8021X\n}\nap_scan=0\n",
                "3: IEEE8021X []".to_string(),
            ),
            (
                "wpa_supplicant.conf",
                "ap_scan=0\nap_scan=1\nnetwork={\n ssid=\"FILLER\"\n key_mgmt=IEEE8021X\n}\n",
                format!("5: IEEE8021X, {from_sign_in}"),
            ),
            (
                "wpa_supplicant.conf",
                "network={\n ssid=\"FILLER\"\n key_mgmt=IEEE8021X\n eapol_flags=0\n}\n",
                "3: IEEE8021X []".to_string(),
            ),
            // WEP is allowed beside WPA, and a network without encryption is
            // not: `wpa_supplicant_match_privacy()`.
            (
                "wpa_supplicant.conf",
                "network={\n ssid=\"FILLER\"\n key_mgmt=WPA-EAP IEEE8021X\n}\n",
                "3: ?, WPA-EAP IEEE8021X, ?, keys from IEEE 802.1X [\"weak/protocol-version\", \"weak/rc4\"]".to_string(),
            ),
            (
                "wpa_supplicant.conf",
                "network={\n ssid=\"FILLER\"\n key_mgmt=WPA-EAP IEEE8021X\n eapol_flags=0\n}\n",
                "3: ?, WPA-EAP IEEE8021X, ? []".to_string(),
            ),
            (
                "wpa_supplicant.conf",
                "network={\n ssid=\"FILLER\"\n key_mgmt=WPA-PSK NONE\n}\n",
                "3: ?, WPA-PSK NONE, ? []".to_string(),
            ),
            // The default is WPA, and then a key for WEP is not used.
            (
                "wpa_supplicant.conf",
                "network={\n ssid=\"FILLER\"\n psk=\"FILLER\"\n}\n",
                "1: ?, ?, ? []".to_string(),
            ),
            (
                "wpa_supplicant.conf",
                "network={\n wep_key0=FILLER\n}\n",
                "2: ?, ?, ? []".to_string(),
            ),
            (
                "a.nmconnection",
                "[connection]\ntype=wifi\n\n[wifi]\nssid=FILLER\n\n[ipv4]\nmethod=auto\n",
                format!("5: {no_section}"),
            ),
            (
                "a.nmconnection",
                "[802-11-wireless]\nssid=FILLER\n#[wifi-security]\n#key-mgmt=sae\n",
                format!("2: {no_section}"),
            ),
            (
                "a.nmconnection",
                "[wifi-security]\nkey-mgmt=none\n[wifi]\nssid=FILLER\n",
                format!("2: {no_key}"),
            ),
            (
                "a.nmconnection",
                "[wifi]\nssid=FILLER\n[wifi-security]\nkey-mgmt=none\nwep-key-flags=1\n",
                format!("4: NONE, {wep}"),
            ),
            (
                "a.nmconnection",
                "[wifi]\nssid=FILLER\n[wifi-security]\nkey-mgmt=ieee8021x\n",
                format!("4: IEEE8021X, {from_sign_in}"),
            ),
            (
                "a.nmconnection",
                "[wifi-security]\nkey-mgmt=wpa-psk\npsk=FILLER\n[wifi]\nssid=FILLER\n",
                "2: ?, WPA-PSK, ? []".to_string(),
            ),
            (
                "a.nmconnection",
                "[wifi-security]\nkey-mgmt=none\n[ipv4]\n[wifi-security]\nkey-mgmt=sae\n",
                "5: ?, SAE, ? []".to_string(),
            ),
        ] {
            assert_eq!(networks(name, text), [wanted], "{name}: {text}");
        }
        for (name, text) in [
            ("hostapd.conf", "ssid=FILLER\nstart_disabled=1\n"),
            ("hostapd.conf", "#ssid=FILLER\ninterface=a\nieee8021x=1\n"),
            ("hostapd.conf", "ssid=FILLER\nieee8021x=1\ndriver=wired\n"),
            ("hostapd.conf", "driver=none\nssid=FILLER\n"),
            (
                "wpa_supplicant.conf",
                "network={\n key_mgmt=NONE\n disabled=1\n}\n",
            ),
            ("wpa_supplicant.conf", "#network={\n# key_mgmt=NONE\n#}\n"),
            (
                "a.nmconnection",
                "[connection]\ntype=ethernet\n[ethernet]\n",
            ),
        ] {
            assert!(networks(name, text).is_empty(), "{name}: {text}");
        }
        // Each network of an access point is judged alone.
        let two = "ssid=FILLER\nwpa=2\nwpa_key_mgmt=SAE\nrsn_pairwise=CCMP\nbss=a_1\nssid=FILLER\n";
        assert_eq!(
            networks("hostapd.conf", two),
            ["2: RSN, SAE, CCMP []".to_string(), format!("6: {no_wpa}")]
        );
        // The network for signing up is encrypted, and not taken apart here.
        let osen = scan("hostapd.conf", "ssid=FILLER\nosen=1\n");
        let own = &osen.assets[0].properties;
        assert!(own.contains_key("wifi.keyManagement.notRecognised"));
        assert!(!own.contains_key("protocol.noEncryption"));
    }

    #[test]
    fn a_key_for_wep_can_be_taken_away_again() {
        let client = "network={\n key_mgmt=NONE\n";
        let manager = "[wifi]\nssid=FILLER\n[wifi-security]\nkey-mgmt=none\n";
        for (name, before, lines, key) in [
            (
                "wpa_supplicant.conf",
                client,
                " wep_key0=FILLER\n wep_key0=\"\"\n}\n",
                None,
            ),
            (
                "wpa_supplicant.conf",
                client,
                " wep_key0=\"\"\n wep_key0=FILLER\n}\n",
                Some(4),
            ),
            // Each of the four keys is one of its own.
            (
                "wpa_supplicant.conf",
                client,
                " wep_key0=FILLER\n wep_key1=\"\"\n}\n",
                Some(3),
            ),
            (
                "wpa_supplicant.conf",
                client,
                " wep_key0=FILLER\n wep_key3=FILLER\n wep_key0=\n}\n",
                Some(4),
            ),
            (
                "wpa_supplicant.conf",
                client,
                " wep_key2=FILLER\n wep_key3=FILLER\n}\n",
                Some(3),
            ),
            (
                "hostapd.conf",
                "ssid=FILLER\n",
                "wep_key0=FILLER\nwep_key0=\n",
                None,
            ),
            (
                "hostapd.conf",
                "ssid=FILLER\n",
                "wep_key0=\nwep_key0=\"FILLER\"\n",
                Some(3),
            ),
            ("hostapd.conf", "ssid=FILLER\n", "wep_key0=\"\"\n", None),
            ("hostapd.conf", "ssid=FILLER\n", "#wep_key0=FILLER\n", None),
            ("a.nmconnection", manager, "wep-key0=\"\"\n", None),
            ("a.nmconnection", manager, "wep-key1=FILLER\n", Some(5)),
            (
                "a.nmconnection",
                manager,
                "wep-key-flags=1\nwep-key-flags=0\n",
                None,
            ),
            (
                "a.nmconnection",
                manager,
                "wep-key-flags=0\nwep-key-flags=2\n",
                Some(6),
            ),
            (
                "a.nmconnection",
                manager,
                "wep-key0=FILLER\nwep-key-flags=0\n",
                Some(5),
            ),
        ] {
            let text = format!("{before}{lines}");
            let found = scan(name, &text);
            let mut reported = (1..10).filter(|line| at(&found, *line, Family::Rc4));
            assert_eq!(reported.next(), key, "{name}: {text}");
            assert_eq!(reported.next(), None, "{name}: {text}");
            let [said] = &networks(name, &text)[..] else {
                panic!("{name}: {text}");
            };
            let rules = key.map_or("[\"weak/no-encryption\"]", |_| WEP);
            assert!(said.ends_with(rules), "{text}: {said}");
        }
    }

    #[test]
    fn the_names_for_the_sign_in_are_those_of_both_programs() {
        let one = |name: &str| {
            let text = format!(
                "ssid=FILLER\nwpa=2\nwpa_key_mgmt={name}\nrsn_pairwise=GCMP-256\nsae_groups=20\n"
            );
            let found = scan("hostapd.conf", &text);
            let network = found.assets.iter().find(|a| a.name == "Wi-Fi security");
            let own = network.unwrap().properties.clone();
            (own, at(&found, 5, Family::Ecdh))
        };
        for name in [
            "WPA-PSK",
            "WPA-PSK-SHA256",
            "WPA-EAP",
            "WPA-EAP-SHA256",
            "WPA-EAP-SHA384",
            "WPA-EAP-SUITE-B-192",
            "SAE",
            "SAE-EXT-KEY",
            "FT-PSK",
            "FT-EAP",
            "FT-EAP-SHA384",
            "FT-SAE",
            "FT-SAE-EXT-KEY",
            "FILS-SHA256",
            "FILS-SHA384",
            "FT-FILS-SHA256",
            "FT-FILS-SHA384",
            "OWE",
            "DPP",
            "PASN",
        ] {
            let (own, groups) = one(name);
            assert_eq!(own["wifi.keyManagement"], name);
            assert!(!own.contains_key("wifi.keyManagement.notRecognised"));
            // The groups count for SAE only.
            assert_eq!(groups, name.contains("SAE"), "{name}");
        }
        for name in ["SAE-EXT", "WPA-NONE", "WPS", "FILLER"] {
            let (own, groups) = one(name);
            assert!(own.contains_key("wifi.keyManagement.notRecognised"));
            assert!(!groups && !own.contains_key("wifi.keyManagement"), "{name}");
        }
    }

    /// MACsec protects a wired network, also where `key_mgmt` is NONE because
    /// both ends hold the key.
    #[test]
    fn macsec_is_not_a_network_without_encryption() {
        let default = Some(DEFAULT.to_string());
        let named = |name: &str| Some(name.to_string());
        let only = named("macsec_integ_only is 1, and MACsec then gives integrity only");
        let block = |lines: &str| format!("network={{\n key_mgmt=NONE\n{lines}}}\n");
        for (name, text, cipher, open) in [
            (
                "wpa_supplicant.conf",
                block(" macsec_policy=1\n mka_cak=FILLER\n"),
                default.clone(),
                None,
            ),
            (
                "wpa_supplicant.conf",
                "network={\n key_mgmt=IEEE8021X\n eapol_flags=0\n macsec_policy=1\n macsec_csindex=0\n}\n".to_string(),
                named("GCM-AES-128"),
                None,
            ),
            (
                "wpa_supplicant.conf",
                block(" macsec_policy=1\n macsec_csindex=1\n macsec_integ_only=0\n"),
                named("GCM-AES-256"),
                None,
            ),
            (
                "wpa_supplicant.conf",
                block(" macsec_policy=1\n macsec_integ_only=1\n"),
                default.clone(),
                only.clone(),
            ),
            (
                "hostapd.conf",
                "driver=macsec_linux\nieee8021x=1\nmacsec_policy=1\n".to_string(),
                default,
                None,
            ),
        ] {
            let found = scan(name, &text);
            let [entry] = found
                .assets
                .iter()
                .filter(|asset| asset.properties.contains_key("wifi.product"))
                .collect::<Vec<_>>()[..]
            else {
                panic!("{text}: {:?}", found.assets);
            };
            assert_eq!(entry.name, "MACsec");
            let of = |name: &str| entry.properties.get(name).cloned();
            assert_eq!(of("wifi.macsec"), cipher, "{text}");
            assert_eq!(of("protocol.noEncryption"), open, "{text}");
            assert_eq!(of("protocol.weakVersion"), None, "{text}");
        }
        let odd = scan(
            "wpa_supplicant.conf",
            &block(" macsec_policy=1\n macsec_csindex=7\n"),
        );
        assert!(odd.assets[0]
            .properties
            .contains_key("wifi.cipher.notRecognised"));
        // Switched off, commented out and taken back
        for lines in [
            " macsec_policy=0\n",
            "# macsec_policy=1\n",
            " macsec_policy=1\n macsec_policy=0\n",
        ] {
            let said = networks("wpa_supplicant.conf", &block(lines));
            assert!(said[0].ends_with("[\"weak/no-encryption\"]"), "{said:?}");
        }
    }

    #[test]
    fn the_groups_for_sae_hold_for_the_networks_above_them_too() {
        let found = scan(
            "wpa_supplicant.conf",
            "network={\n key_mgmt=SAE\n}\nsae_groups=19\n",
        );
        assert!(at(&found, 4, Family::Ecdh));
    }

    #[test]
    fn no_file_takes_long() {
        let begin = crate::worktime::used();
        let radios = "radio0 ".repeat(9_000);
        let network = format!("config wifi-iface\n\toption device '{radios}'\n");
        for (name, text) in [
            (
                "wireless",
                "config wifi-iface\n\toption encryption none\n".repeat(60_000),
            ),
            (
                "wireless",
                format!("config wifi-device radio0\n{}", network.repeat(400)),
            ),
            (
                "wireless",
                "config wifi-iface a\n\tlist device b\n".repeat(90_000),
            ),
            ("wireless", "\\".repeat(60_000)),
            ("wpa_supplicant.conf", "network={\n}\n".repeat(90_000)),
            ("hostapd.conf", "bss=a\nssid=a\n".repeat(90_000)),
        ] {
            let _ = scan(name, &text);
        }
        let used = crate::worktime::used() - begin;
        assert!(used.as_secs() < 60, "{used:?}");
    }

    #[test]
    fn a_file_for_one_interface_is_read_too() {
        for name in ["hostapd-phy0.conf", "etc/hostapd/wlan0.conf"] {
            assert!(
                at(&scan(name, "wpa=1\nwpa_pairwise=TKIP\n"), 2, Family::Rc4),
                "{name}"
            );
        }
        for name in ["wpa_supplicant-wlan0.conf", "etc/wpa_supplicant/wlan0.conf"] {
            let found = scan(name, "network={\nkey_mgmt=NONE\nwep_key0=FILLER\n}\n");
            assert!(at(&found, 3, Family::Rc4), "{name}");
        }
        assert!(scan("wlan0.conf", "wpa=1\nwpa_pairwise=TKIP\n")
            .assets
            .is_empty());
    }

    #[test]
    fn inactive_wpa_ciphers_do_not_override_explicit_rsn_ciphers() {
        let found = scan(
            "hostapd.conf",
            "wpa=2\nwpa_pairwise=TKIP\nrsn_pairwise=CCMP\n",
        );
        assert!(at(&found, 3, Family::Aes));
        assert!(!at(&found, 2, Family::Rc4));
        let wep = scan(
            "wpa_supplicant.conf",
            "network={\nkey_mgmt=NONE\nwep_key0=FILLER\nproto=RSN\npairwise=GCMP\n}\n",
        );
        assert!(at(&wep, 3, Family::Rc4));
        assert!(!at(&wep, 5, Family::Aes));
        assert!(!wep
            .assets
            .iter()
            .any(|a| a.properties.contains_key("wifi.versions")));
    }

    #[test]
    fn incomplete_disabled_profiles_and_unknown_switches_are_not_active() {
        let input = format!(
            "wpa=2\nrsn_pairwise=CCMP\n#{}\nstart_disabled=1\n",
            "x".repeat(66_000)
        );
        let found = scan("hostapd.conf", &input);
        assert!(found.partly_read && found.assets.is_empty());
        let unknown = scan(
            "wpa_supplicant.conf",
            "network={\nkey_mgmt=SAE\ndisabled=FILLER\n}\n",
        );
        assert!(unknown.partly_read && unknown.assets.is_empty());
    }

    #[test]
    fn hostapd_keeps_wpa_bitmask_ciphers_key_management_and_sae_groups() {
        let found = scan("hostapd.conf","ssid=FILLER\nwpa=3\nwpa_key_mgmt=WPA-PSK SAE\nwpa_pairwise=TKIP CCMP\nrsn_pairwise=GCMP-256\nsae_groups=19 20\nwpa_passphrase=FILLER\n");
        let prop = |k: &str, v: &str| {
            found
                .assets
                .iter()
                .any(|a| a.properties.get(k).is_some_and(|s| s == v))
        };
        assert!(prop("wifi.versions", "WPA RSN"));
        assert!(prop("wifi.keyManagement", "WPA-PSK SAE"));
        assert!(prop("wifi.saeGroups", "19 20"));
        assert!(at(&found, 4, Family::Rc4));
        assert!(at(&found, 4, Family::Aes));
        assert!(found
            .assets
            .iter()
            .any(|a| a.name == "AES-256-GCM" && a.occurrences[0].line == Some(5)));
        assert!(at(&found, 6, Family::Ecdh));
    }

    #[test]
    fn supplicant_isolates_networks_and_respects_disabled_profiles() {
        let found=scan("wpa_supplicant.conf","network={\n ssid=\"FILLER\"\n key_mgmt=NONE\n wep_key0=FILLER\n}\nnetwork={\n pairwise=GCMP\n disabled=1\n}\nnetwork={\n key_mgmt=WPA-EAP\n proto=RSN\n pairwise=CCMP\n}\n");
        assert!(at(&found, 4, Family::Rc4));
        assert!(!at(&found, 7, Family::Aes));
        assert!(at(&found, 13, Family::Aes));
        assert_eq!(
            found
                .assets
                .iter()
                .filter(|a| a.properties.contains_key("wifi.product"))
                .count(),
            2
        );
    }

    #[test]
    fn disabled_profiles_cannot_affect_the_next_access_point() {
        let found=scan("hostapd.conf","wpa=2\nstart_disabled=1\nrsn_pairwise=GCMP\nbss=FILLER\nwpa=1\nwpa_pairwise=TKIP\nrsn_pairwise=CCMP\n");
        assert!(at(&found, 6, Family::Rc4));
        assert!(!found
            .assets
            .iter()
            .any(|a| a.spec().is_some_and(|spec| spec.family == Family::Aes)));
    }

    #[test]
    fn disabled_or_unrelated_settings_are_not_uses() {
        for (name, text) in [
            (
                "hostapd.conf",
                "wpa=0\nwpa_key_mgmt=SAE\nrsn_pairwise=GCMP\n",
            ),
            // No line `wpa`, no key for WEP, and no network that is named
            (
                "hostapd.conf",
                "interface=a\nwep_key0=\"\"\nrsn_pairwise=CCMP\n",
            ),
            (
                "hostapd.conf",
                "wpa=2\nstart_disabled=1\nwpa_pairwise=TKIP\n",
            ),
            (
                "wpa_supplicant.conf",
                "network={\n pairwise=TKIP\n disabled=1\n}\n",
            ),
            (
                "a.nmconnection",
                "[wifi]\nkey-mgmt=sae\n[ipv4]\ngroup=tkip\n",
            ),
            ("settings.conf", "wpa=2\nrsn_pairwise=CCMP\n"),
        ] {
            assert!(scan(name, text).is_empty(), "{name}");
        }
        assert!(scan("wpa_supplicant.conf", "network={\n pairwise=TKIP\n").partly_read);
    }

    #[test]
    fn network_manager_scope_and_unknown_names() {
        let found=scan("n.nmconnection","[wifi]\nssid=FILLER\npairwise=tkip\n[wifi-security]\nkey-mgmt=sae\nproto=rsn;\npairwise=ccmp;FILLER;\ngroup=gcmp;\npsk=FILLER\n");
        assert!(!at(&found, 3, Family::Rc4));
        assert!(at(&found, 7, Family::Aes));
        assert!(at(&found, 8, Family::Aes));
        assert!(found
            .assets
            .iter()
            .any(|a| a.properties.contains_key("wifi.cipher.notRecognised")));
        let wep = scan(
            "f.nmconnection",
            "[802-11-wireless-security]\nkey-mgmt=none\nwep-key0=FILLER\n",
        );
        assert!(at(&wep, 3, Family::Rc4));
    }
}

#[cfg(test)]
#[test]
fn audit_device_17() {
    use crate::readers::{device_checks::has, network::scan};
    for (file, text) in [
        (
            "hostapd.conf",
            "interface=wlan0\nwep_key0=\"\"\nrsn_pairwise=CCMP\n",
        ),
        (
            "wep.nmconnection",
            "[wifi-security]\nkey-mgmt=none\nwep-key0=\"\"\n",
        ),
    ] {
        assert!(scan(file, text).assets.iter().all(|a| a.spec().is_none()));
    }
    let f = scan(
        "hostapd.conf",
        "wpa=0\nwpa=2\nwpa_key_mgmt=SAE-EXT-KEY\nrsn_pairwise=GCMP-256\n",
    );
    assert!(has(&f, "AES-256-GCM", 4));
    let cleared = scan(
        "wpa_supplicant.conf",
        "network={\nkey_mgmt=NONE\nwep_key0=FILLER\nwep_key0=\"\"\n}\n",
    );
    assert!(cleared.assets.iter().all(|a| a.spec().is_none()));
    let changed = scan(
        "wireless",
        "config wifi-iface\noption encryption wep\noption encryption psk2+ccmp\n",
    );
    assert!(has(&changed, "AES-128-CCM", 3) && !has(&changed, "RC4", 2));
    assert!(!f.assets.iter().any(|a| a
        .properties
        .contains_key("wifi.keyManagement.notRecognised")));
}
