//! What the settings in the registry mean.

use super::{Data, Place, Programs, Section, Source, Values, What};
use crate::knowledge::tls_names;
use crate::model::{AlgorithmSpec, Family, Found, ProtocolType};
use crate::readers::kerberos;
use crate::readers::network::{self, Setting, DEFAULT};
use crate::readers::tlsconf::Version;

/// The settings of Remote Desktop in one file: those of a policy, and those of
/// the computer.
struct Desktop<'s> {
    policy: Option<&'s Values>,
    local: Option<&'s Values>,
    denied: Option<bool>,
}

impl<'s> Desktop<'s> {
    /// The key whose value of this name counts.
    fn counts(&self, name: &str) -> Option<&'s Values> {
        let mut both = [self.policy, self.local].into_iter().flatten();
        both.find(|values| values.contains_key(name))
    }

    fn number(&self, name: &str) -> Option<u32> {
        number(self.counts(name)?, name)
    }

    /// Whether both say it, so that the one of the computer does not count.
    fn is_replaced(&self, name: &str) -> bool {
        let says = |values: Option<&Values>| values.is_some_and(|v| v.contains_key(name));
        says(self.policy) && says(self.local)
    }
}

/// Judge the settings of one file. Certificates are left to `stores`.
pub(super) fn judge<'s>(
    sections: impl Iterator<Item = &'s Section> + Clone,
    source: Source<'_>,
    out: &mut Found,
) {
    // Remote Desktop has its switch in another key than its settings. The one
    // of a policy counts more.
    let denies = |what: What| {
        sections
            .clone()
            .filter(|s| s.place.what == what)
            .find_map(|s| number(&s.values, "fdenytsconnections"))
    };
    let denied = denies(What::RemoteDesktop("policy"))
        .or_else(|| denies(What::RemoteDesktopSwitch))
        .map(|n| n != 0);
    // So does each of its settings: a value of the policy takes the place of
    // the one of the computer. Source: Win32_TSGeneralSetting of Microsoft,
    // `PolicySourceSecurityLayer` and its siblings.
    let desktop = |scope: &'static str| {
        let place = What::RemoteDesktop(scope);
        let mut found = sections.clone().filter(|s| s.place.what == place);
        found.next().map(|s| &s.values)
    };
    let desktop = Desktop {
        policy: desktop("policy"),
        local: desktop("local"),
        denied,
    };
    for section in sections {
        let Some(first) = section.values.values().map(|(at, _)| *at).min() else {
            continue;
        };
        let entry = Entry {
            section,
            source,
            first,
        };
        match section.place.what {
            What::Protocol(side) => entry.protocol(side, out),
            What::Schannel(kind) => entry.schannel(kind, out),
            What::Suites(scope) => entry.suites(scope, out),
            What::Lsa => entry.lsa(out),
            What::Fips => entry.fips("enabled", out),
            What::DotNet(programs) => entry.dotnet(programs, out),
            What::Versions(label, programs) => entry.versions(label, programs, out),
            What::Kerberos => entry.kerberos(out),
            What::Smb(side) => entry.smb(side, out),
            What::RemoteDesktop(scope) => entry.remote_desktop(scope, &desktop, out),
            What::CurrentSet | What::RemoteDesktopSwitch | What::Certificate(_) => {}
        }
    }
}

fn number(values: &Values, name: &str) -> Option<u32> {
    values.get(name)?.1.number()
}

/// A value that is on or off.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Switch {
    NotThere,
    /// Something else than a number
    Unknown,
    Is(bool),
}

fn switch(values: &Values, name: &str) -> Switch {
    match values.get(name) {
        None => Switch::NotThere,
        Some((_, data)) => data
            .number()
            .map_or(Switch::Unknown, |n| Switch::Is(n != 0)),
    }
}

/// A key that is judged.
struct Entry<'s> {
    section: &'s Section,
    source: Source<'s>,
    /// Where its first value stands
    first: u32,
}

impl Entry<'_> {
    fn values(&self) -> &Values {
        &self.section.values
    }

    fn place(&self) -> &'static Place {
        self.section.place
    }

    /// The name that stands at the only `*` of the place.
    fn name(&self) -> &str {
        self.section.names.first().map_or("", String::as_str)
    }

    fn setting(&self, label: &'static str, kind: ProtocolType, at: u32) -> Setting {
        self.source.setting(label, kind, at, self.place())
    }

    fn emit(&self, s: Setting, out: &mut Found) {
        s.emit(self.source.rel, out);
    }

    /// A switch that is written into the entry.
    fn note_flag(
        &self,
        s: &mut Setting,
        value: &str,
        note: &'static str,
        unknown: &'static str,
        words: [&str; 2],
    ) {
        let [off, on] = words;
        match switch(self.values(), value) {
            Switch::NotThere => s.note(note, DEFAULT),
            Switch::Is(true) => s.note(note, on),
            Switch::Is(false) => s.note(note, off),
            Switch::Unknown => s.unknown(unknown),
        }
    }

    /// The start of an entry of SCHANNEL, and what `Enabled` says. `None` when
    /// it is switched off.
    fn switched(&self, kind: &'static str) -> Option<(Setting, Switch)> {
        let enabled = switch(self.values(), "enabled");
        if enabled == Switch::Is(false) {
            return None;
        }
        let at = self.values().get("enabled").map_or(self.first, |e| e.0);
        let mut s = self.setting("Windows SCHANNEL policy", ProtocolType::Tls, at);
        s.note("schannel.section", kind);
        self.note_flag(
            &mut s,
            "enabled",
            "schannel.enabled",
            "schannel.flag.notRecognised",
            ["false", "true"],
        );
        Some((s, enabled))
    }

    /// A version of a protocol, which has a second switch: "Disabled by
    /// default: unless the SSPI caller explicitly requests this protocol
    /// version using the deprecated `SCHANNEL_CRED` structure, Schannel SSP
    /// will not negotiate this protocol version" (Microsoft, "Transport Layer
    /// Security (TLS) registry settings", until 2022). It counts without
    /// `Enabled` too: on Windows Server 2008 R2 it alone keeps TLS 1.2 from
    /// being used ("TLS/SSL Settings").
    fn protocol(&self, side: &'static str, out: &mut Found) {
        let Some((mut s, enabled)) = self.switched("protocols") else {
            return;
        };
        self.note_flag(
            &mut s,
            "disabledbydefault",
            "schannel.disabledByDefault",
            "schannel.flag.notRecognised",
            ["false", "true"],
        );
        let by_default = switch(self.values(), "disabledbydefault");
        if by_default == Switch::Is(true) {
            s.note(
                "schannel.state",
                "off by default: only a program that asks for this version by name gets it",
            );
        }
        s.note("schannel.endpoint", side);
        if let Some(version) = Version::parse(&self.name().replace(' ', "")) {
            s.version(version.number());
            s.note("schannel.protocol", version.label());
            let weak = version.weak().and_then(|why| match (enabled, by_default) {
                (_, Switch::Is(true)) => Some(format!(
                    "{} is off by default, and a program that asks for it by name still gets it",
                    version.label()
                )),
                (Switch::Is(true), Switch::Is(false) | Switch::NotThere) => Some(why.to_string()),
                _ => None,
            });
            if let Some(why) = weak {
                s.note("protocol.weakVersion", why);
            }
        } else {
            s.unknown("schannel.protocol.notRecognised");
        }
        self.emit(s, out);
    }

    /// A cipher, a hash or a key exchange: `Enabled` is their only switch.
    fn schannel(&self, kind: &'static str, out: &mut Found) {
        let Some((mut s, enabled)) = self.switched(kind) else {
            return;
        };
        let active = enabled == Switch::Is(true);
        let at = self.values().get("enabled").map_or(self.first, |e| e.0);
        let mut smallest = None;
        let mut limits = false;
        // The smallest size that lets weak keys in, and where it stands.
        let mut weak: Option<(u32, u32)> = None;
        for (value, note) in [
            ("clientminkeybitlength", "schannel.clientMinimumBits"),
            ("serverminkeybitlength", "schannel.serverMinimumBits"),
            ("minkeybitlength", "schannel.minimumBits"),
        ] {
            let Some((line, data)) = self.values().get(value) else {
                continue;
            };
            limits = true;
            if let Some(n) = data.number().filter(|n| *n > 0) {
                s.note(note, n.to_string());
                if !counts(value, self.name()) {
                    continue;
                }
                smallest = Some(smallest.map_or(n, |old: u32| old.min(n)));
                if n < 2048 && value != "minkeybitlength" && weak.is_none_or(|w| n < w.1) {
                    weak = Some((*line, n));
                }
            } else {
                s.unknown("schannel.minimumBits.notRecognised");
            }
        }
        if let Some(bits) = smallest {
            s.note("schannel.minimumBits", bits.to_string());
        } else if kind == "keyexchangealgorithms" && !limits {
            s.note("schannel.minimumBits", DEFAULT);
        }
        let name = self.name();
        if kind == "ciphers" && name == "null" {
            s.note("schannel.algorithm", "NULL");
            if active {
                s.note("protocol.noEncryption", "SCHANNEL permits a NULL cipher");
            }
        } else if let Some(spec) = algorithm(kind, name) {
            s.note("schannel.algorithm", spec.name());
            if active {
                let role = match kind {
                    "ciphers" => "encryption",
                    "hashes" => "digest",
                    _ => "keyExchange",
                };
                match weak.filter(|_| sized(spec.family)) {
                    Some((_, bits)) => s.algorithm(at, role, spec.bits(bits)),
                    None => s.algorithm(at, role, spec),
                }
            } else if let Some((line, bits)) = weak.filter(|_| sized(spec.family)) {
                // A limit counts without `Enabled` too: both are on by default.
                s.algorithm(line, "keyExchange", spec.bits(bits));
            }
        } else {
            s.unknown("schannel.algorithm.notRecognised");
        }
        self.emit(s, out);
    }

    fn suites(&self, scope: &'static str, out: &mut Found) {
        if let Some((at, data)) = self.values().get("functions") {
            let label = "Windows TLS cipher suite order";
            let mut s = self.setting(label, ProtocolType::Tls, *at);
            s.note("schannel.scope", scope);
            let names = list(data);
            if names.is_empty() {
                s.unknown("schannel.Functions.notRecognised");
            }
            for name in names {
                s.suite(*at, name);
            }
            self.emit(s, out);
        }
        if let Some((at, data)) = self.values().get("ecccurves") {
            let mut s = self.setting("Windows TLS curve order", ProtocolType::Tls, *at);
            s.note("schannel.scope", scope);
            let names = list(data);
            let mut known = Vec::new();
            for name in &names {
                if let Some(spec) = curve(name) {
                    known.push(spec.name());
                    s.algorithm(*at, "keyExchange", spec);
                }
            }
            if known.len() < names.len() || names.is_empty() {
                s.unknown("schannel.EccCurves.notRecognised");
            }
            if !known.is_empty() {
                s.note("schannel.curves", known.join(", "));
            }
            self.emit(s, out);
        }
    }

    fn lsa(&self, out: &mut Found) {
        // Before Windows Vista the switch for FIPS was a value of this key.
        if self.values().contains_key("fipsalgorithmpolicy") {
            self.fips("fipsalgorithmpolicy", out);
        }
        let policy = ["lmcompatibilitylevel", "nolmhash"];
        let first = policy
            .iter()
            .filter_map(|v| self.values().get(v))
            .map(|v| v.0)
            .min();
        let Some(first) = first else {
            return;
        };
        let mut s = self.setting("Windows LSA policy", ProtocolType::Other, first);
        for (value, note, max) in [
            ("lmcompatibilitylevel", "lsa.LmCompatibilityLevel", 5),
            ("nolmhash", "lsa.NoLMHash", 1),
        ] {
            match self.values().get(value) {
                None => s.note(note, DEFAULT),
                Some((_, data)) => match data.number().filter(|n| *n <= max) {
                    Some(n) => s.note(note, n.to_string()),
                    None => s.unknown("lsa.policy.notRecognised"),
                },
            }
        }
        // "Network security: LAN Manager authentication level" of Microsoft:
        // up to level 1 this computer answers with LM and NTLM, at level 2 with
        // NTLM. Both answers are made with single DES ([MS-NLMP], 3.3.1).
        let number = |value| {
            let (line, data) = self.values().get(value)?;
            Some((*line, data.number()?))
        };
        let mut old = Vec::new();
        if let Some((line, level @ 0..=2)) = number("lmcompatibilitylevel") {
            s.note(
                "lsa.logon",
                if level < 2 {
                    "LM and NTLMv1 (DES)"
                } else {
                    "NTLMv1 (DES)"
                },
            );
            old.push(line);
        }
        if let Some((line, 0)) = number("nolmhash") {
            s.note(
                "lsa.lmHash",
                "a new password is also stored as an LM hash (DES)",
            );
            old.push(line);
        }
        for line in old {
            let des = AlgorithmSpec::new(Family::Des).bits(56);
            s.algorithm(line, "authentication", des);
        }
        self.emit(s, out);
    }

    /// The switch "Use FIPS compliant algorithms". It says what Windows was
    /// told to use, and nothing on a validation.
    fn fips(&self, value: &'static str, out: &mut Found) {
        let at = self.values().get(value).map_or(self.first, |v| v.0);
        let mut s = self.setting("Windows FIPS switch", ProtocolType::Other, at);
        let (note, unknown) = ("windows.fipsSwitch", "windows.fipsSwitch.notRecognised");
        self.note_flag(&mut s, value, note, unknown, ["off", "on"]);
        self.emit(s, out);
    }

    fn dotnet(&self, programs: Programs, out: &mut Found) {
        let mut s = self.setting(".NET Framework TLS policy", ProtocolType::Tls, self.first);
        note_programs(&mut s, programs);
        let version = if self.place().key.ends_with("v2.0.50727") {
            "2.0 to 3.5"
        } else {
            "4.0 and later"
        };
        s.note("dotnet.version", version);
        let unknown = "dotnet.policy.notRecognised";
        let words = ["off", "on"];
        for (value, note) in [
            ("schusestrongcrypto", "dotnet.strongCryptography"),
            ("systemdefaulttlsversions", "dotnet.versionsOfTheSystem"),
        ] {
            self.note_flag(&mut s, value, note, unknown, words);
        }
        if switch(self.values(), "schusestrongcrypto") == Switch::Is(false) {
            s.note(
                "protocol.weakVersion",
                "The strong cryptography of the .NET Framework is switched off, so its programs \
                 may use TLS versions before 1.2",
            );
        }
        self.emit(s, out);
    }

    fn versions(&self, label: &'static str, programs: Programs, out: &mut Found) {
        let mut s = self.setting(label, ProtocolType::Tls, self.first);
        note_programs(&mut s, programs);
        let mask = self.values().values().find_map(|(_, data)| data.number());
        let known = VERSIONS.iter().fold(0, |all, (bit, _)| all | bit);
        let versions: Vec<Version> = VERSIONS
            .iter()
            .filter(|(bit, _)| mask.is_some_and(|m| m & bit != 0))
            .map(|(_, version)| *version)
            .collect();
        if mask.is_none_or(|m| m & !known != 0) {
            s.unknown("tls.versions.notRecognised");
        }
        if let [version] = versions.as_slice() {
            s.version(version.number());
        }
        if let Some(why) = versions.iter().find_map(|v| v.weak()) {
            s.note("protocol.weakVersion", why);
        }
        if !versions.is_empty() {
            let labels: Vec<_> = versions.iter().map(|v| v.label()).collect();
            s.note("tls.versions", labels.join(", "));
        } else if mask == Some(0) {
            s.note("tls.versions", "none");
        }
        self.emit(s, out);
    }

    fn kerberos(&self, out: &mut Found) {
        let mut s = self.setting("Windows Kerberos policy", ProtocolType::Other, self.first);
        s.note("protocol.name", "Kerberos");
        let Some(mask) = number(self.values(), "supportedencryptiontypes") else {
            s.unknown("kerberos.enctypes.notRecognised");
            self.emit(s, out);
            return;
        };
        // One box of the policy sets every bit that had no type then.
        let future = mask & FUTURE == FUTURE;
        let mask = if future { mask & !FUTURE } else { mask };
        let mut names = Vec::new();
        for (bit, number) in ENCRYPTION_TYPES {
            if mask & bit == 0 {
                continue;
            }
            names.extend(kerberos::registered(number).map(|(name, _)| name));
            if let Some(spec) = kerberos::cipher(number) {
                s.algorithm(self.first, "encryption", spec);
            }
        }
        if !names.is_empty() {
            s.note("kerberos.enctypes", names.join(", "));
        }
        if future {
            s.note("kerberos.enctypes.future", "allowed");
        }
        let known = ENCRYPTION_TYPES.iter().fold(0, |all, (bit, _)| all | bit);
        let nothing = names.is_empty() && !future;
        if nothing || mask & !(known | OTHER_BITS) != 0 {
            s.unknown("kerberos.enctypes.notRecognised");
        }
        self.emit(s, out);
    }

    fn smb(&self, side: &'static str, out: &mut Found) {
        let server = side == "server";
        let label = if server {
            "Windows SMB server"
        } else {
            "Windows SMB client"
        };
        let mut s = self.setting(label, ProtocolType::Other, self.first);
        let unknown = "smb.policy.notRecognised";
        let (required, offered) = if server {
            ("smb.serverSigning", "smb.serverSigning.version1")
        } else {
            ("smb.clientSigning", "smb.clientSigning.version1")
        };
        let words = ["not required", "required"];
        self.note_flag(&mut s, "requiresecuritysignature", required, unknown, words);
        let words = ["not offered", "offered"];
        self.note_flag(&mut s, "enablesecuritysignature", offered, unknown, words);
        if server {
            for (value, note) in [("smb1", "smb.version1"), ("smb2", "smb.version2")] {
                self.note_flag(&mut s, value, note, unknown, ["off", "on"]);
            }
            if switch(self.values(), "smb1") == Switch::Is(true) {
                s.note("protocol.weakVersion", "SMB 1 is enabled");
            }
        }
        self.emit(s, out);
    }

    fn remote_desktop(&self, scope: &'static str, desktop: &Desktop<'_>, out: &mut Found) {
        let denied = desktop.denied;
        // A policy that only has the switch says nothing on cryptography.
        let values = ["securitylayer", "minencryptionlevel", "userauthentication"];
        let first = values
            .iter()
            .filter_map(|v| self.values().get(v))
            .map(|v| v.0)
            .min();
        let Some(at) = first else {
            return;
        };
        let mut s = self.setting("Windows Remote Desktop", ProtocolType::Other, at);
        s.note("rdp.scope", scope);
        if let Some(denied) = denied {
            s.note("rdp.connections", if denied { "denied" } else { "allowed" });
        }
        let unknown = "rdp.policy.notRecognised";
        // What counts is judged once: at the key that says the layer.
        let layer = desktop
            .counts("securitylayer")
            .filter(|values| std::ptr::eq(*values, self.values()))
            .and_then(|values| number(values, "securitylayer"));
        let level = desktop.number("minencryptionlevel");
        if scope != "policy" && values.iter().any(|name| desktop.is_replaced(name)) {
            s.note(
                "rdp.replacedByPolicy",
                "a policy in the same file says some of these settings, and its values count",
            );
        }
        for (value, note, words) in [
            (
                "securitylayer",
                "rdp.securityLayer",
                &[Some("RDP"), Some("negotiated"), Some("TLS")][..],
            ),
            (
                "minencryptionlevel",
                "rdp.encryptionLevel",
                &[
                    None,
                    Some("low: what the computer sends is not encrypted"),
                    Some("client compatible"),
                    Some("high"),
                    Some("FIPS compliant"),
                ],
            ),
            (
                "userauthentication",
                "rdp.networkLevelAuthentication",
                &[Some("not required"), Some("required")],
            ),
        ] {
            let Some((_, data)) = self.values().get(value) else {
                s.note(note, DEFAULT);
                continue;
            };
            let word = data
                .number()
                .and_then(|n| words.get(usize::try_from(n).ok()?).copied()?);
            match word {
                Some(word) => s.note(note, word),
                None => s.unknown(unknown),
            }
        }
        // A client that does not ask for TLS gets the encryption of RDP itself,
        // unless it has to sign in first, which takes TLS. Without the value
        // for that, nothing is said: the sources differ on its default.
        // Source: \[MS-RDPBCGR\] 2.2.1.2.2, 3.3.5.3.1 and 3.3.5.3.2.
        let fallback = layer == Some(1) && desktop.number("userauthentication") == Some(0);
        // The encryption of RDP itself. The two lower levels take the longest
        // key that the other side has.
        // Source: \[MS-RDPBCGR\] 5.3.1 and 5.3.6.
        if (layer == Some(0) || fallback) && denied != Some(true) {
            if fallback {
                s.note(
                    "rdp.withoutNegotiation",
                    "a client that does not ask for TLS gets the encryption of RDP itself",
                );
            }
            if level == Some(1) {
                s.note(
                    "protocol.noEncryption",
                    if fallback {
                        "with a client that does not ask for TLS, Remote Desktop encrypts only \
                         what is sent to this computer, not what it sends itself"
                    } else {
                        "Remote Desktop encrypts only what is sent to this computer, not what it \
                         sends itself"
                    },
                );
            }
            match level {
                Some(1 | 2) => s.algorithm(at, "encryption", AlgorithmSpec::new(Family::Rc4)),
                Some(3) => {
                    s.algorithm(at, "encryption", AlgorithmSpec::new(Family::Rc4).bits(128));
                }
                Some(4) => s.algorithm(at, "encryption", AlgorithmSpec::new(Family::TripleDes)),
                // Without a level it is RC4 as well: every level but the one
                // for FIPS has it, and that one has to be asked for.
                None => s.algorithm(at, "encryption", AlgorithmSpec::new(Family::Rc4)),
                Some(_) => {}
            }
        }
        self.emit(s, out);
    }
}

fn note_programs(s: &mut Setting, programs: Programs) {
    if programs == Programs::Of32Bits {
        s.note("windows.programs", "those of 32 bits");
    }
}

/// The names of a list, which has commas or zeros between them.
fn list(data: &Data) -> Vec<&str> {
    let Data::Text(text) = data else {
        return Vec::new();
    };
    text.split([',', '\0'])
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .collect()
}

/// A curve by the name that Windows has for it: `NistP256`, `curve25519`.
fn curve(name: &str) -> Option<AlgorithmSpec> {
    let lower = name.to_ascii_lowercase();
    tls_names::group(lower.strip_prefix("nist").unwrap_or(&lower))
}

/// The versions in a mask of `WinHTTP`, which `WinINet` has too. Source: the page
/// of Microsoft on `DefaultSecureProtocols`, and `winhttp.h` for TLS 1.3.
const VERSIONS: [(u32, Version); 6] = [
    (0x8, Version::Ssl2),
    (0x20, Version::Ssl3),
    (0x80, Version::Tls10),
    (0x200, Version::Tls11),
    (0x800, Version::Tls12),
    (0x2000, Version::Tls13),
];

/// Whether a limit counts for a key exchange. There is none for RSA on a
/// server: there the key of its certificate has the size. Source: "TLS
/// registry settings" of Microsoft, section "`KeyExchangeAlgorithm` key sizes".
fn counts(limit: &str, exchange: &str) -> bool {
    limit != "serverminkeybitlength" || !matches!(exchange, "pkcs" | "rsa")
}

/// Whether SCHANNEL has a limit in bits for a key exchange of this family.
fn sized(family: Family) -> bool {
    matches!(family, Family::Dh | Family::Rsa)
}

/// The bits of the encryption types of Kerberos and the numbers that these
/// have in the registry of IANA. Source: \[MS-KILE\] 2.2.7.
const ENCRYPTION_TYPES: [(u32, u16); 7] = [
    (0x1, 1),
    (0x2, 3),
    (0x4, 23),
    (0x8, 17),
    (0x10, 18),
    (0x40, 19),
    (0x80, 20),
];

/// What the box "Future encryption types" of the policy sets: every bit
/// behind the first five but the highest.
const FUTURE: u32 = 0x7FFF_FFE0;

/// Bits of \[MS-KILE\] 2.2.7 that are no encryption types: keys for sessions
/// in AES, FAST, compound identity, claims, and the compression of SIDs.
const OTHER_BITS: u32 = 0x000F_0020;

fn algorithm(kind: &str, name: &str) -> Option<AlgorithmSpec> {
    use Family::*;
    Some(match kind {
        "hashes" => network::digest(name)?.spec(),
        "keyexchangealgorithms" => match name {
            "diffie-hellman" => AlgorithmSpec::new(Dh),
            "ecdh" => AlgorithmSpec::new(Ecdh),
            // Windows has RSA under the name of its standard.
            "pkcs" | "rsa" => AlgorithmSpec::new(Rsa),
            _ => return None,
        },
        "ciphers" => match name {
            "aes 128/128" => AlgorithmSpec::new(Aes).bits(128),
            "aes 256/256" => AlgorithmSpec::new(Aes).bits(256),
            "rc4 40/128" | "rc4 56/128" | "rc4 64/128" | "rc4 128/128" => AlgorithmSpec::new(Rc4),
            "rc2 40/128" | "rc2 56/128" | "rc2 128/128" => AlgorithmSpec::new(Rc2),
            "des 56/56" => AlgorithmSpec::new(Des),
            "triple des 168" | "triple des 168/168" => AlgorithmSpec::new(TripleDes),
            _ => network::privacy(name)?,
        },
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use crate::model::{AssetKind, Family, Found, Inventory, Severity};
    use crate::readers::network::scan;

    const SYSTEM: &str = r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet";
    const SOFTWARE: &str = r"HKEY_LOCAL_MACHINE\SOFTWARE";

    /// What the export of one key with these values gives.
    fn key(key: &str, values: &[(&str, u32)]) -> Found {
        let mut text = format!("[{key}]\n");
        for (name, number) in values {
            text += &format!("\"{name}\"=dword:{number:08x}\n");
        }
        scan("a.reg", &text)
    }

    /// The value of a property, where one entry has it.
    fn property<'f>(found: &'f Found, name: &str) -> Option<&'f str> {
        let mut values = found.assets.iter().filter_map(|a| a.properties.get(name));
        let value = values.next().map(String::as_str);
        assert!(values.next().is_none(), "{name} stands in two entries");
        value
    }

    fn families(found: &Found) -> Vec<Family> {
        let mut families: Vec<Family> = found
            .assets
            .iter()
            .filter_map(|a| a.spec().map(|s| s.family))
            .collect();
        families.sort_by_key(|family| format!("{family:?}"));
        families.dedup();
        families
    }

    fn rules(found: Found) -> Vec<(&'static str, String)> {
        let mut inv = Inventory::new(100);
        inv.absorb(found);
        inv.finish();
        crate::assess::assess(&mut inv);
        let findings = inv.findings.iter();
        findings.map(|f| (f.rule, f.advice.clone())).collect()
    }

    #[test]
    fn old_answers_of_a_sign_in_are_named_with_their_algorithm() {
        let lsa = format!(r"{SYSTEM}\Control\Lsa");
        for (level, hash, says) in [
            (0, 1, Some("LM and NTLMv1 (DES)")),
            (1, 0, Some("LM and NTLMv1 (DES)")),
            (2, 1, Some("NTLMv1 (DES)")),
            (3, 1, None),
            (5, 0, None),
        ] {
            let found = key(&lsa, &[("LmCompatibilityLevel", level), ("NoLMHash", hash)]);
            assert_eq!(property(&found, "lsa.logon"), says, "{level}");
            assert_eq!(property(&found, "lsa.lmHash").is_some(), hash == 0);
            let des = found
                .assets
                .iter()
                .any(|asset| asset.name.starts_with("DES"));
            assert_eq!(des, says.is_some() || hash == 0, "{level}");
        }
    }

    /// A version has two switches, and three states: on, off by default, and
    /// off. Off by default is not off.
    #[test]
    fn a_version_that_is_off_by_default_is_not_off() {
        let versions = format!(r"{SYSTEM}\Control\SecurityProviders\SCHANNEL\Protocols");
        let on = "TLS 1.0 is enabled.";
        let asked = "TLS 1.0 is off by default, and a program that asks for it by name still \
                     gets it.";
        for (values, says) in [
            (&[("Enabled", 1), ("DisabledByDefault", 1)][..], Some(asked)),
            (
                &[("DisabledByDefault", 1), ("Enabled", u32::MAX)],
                Some(asked),
            ),
            (&[("DisabledByDefault", 1)], Some(asked)),
            (&[("Enabled", 1), ("DisabledByDefault", 0)], Some(on)),
            (&[("Enabled", u32::MAX)], Some(on)),
        ] {
            for side in ["Client", "Server"] {
                let place = format!(r"{versions}\TLS 1.0\{side}");
                let found = key(&place, values);
                assert_eq!(found.assets.len(), 1, "{values:?}");
                let state = property(&found, "schannel.state");
                assert_eq!(state.is_some(), says == Some(asked), "{values:?}");
                assert_eq!(property(&found, "schannel.endpoint"), Some(side));
                let mut inv = Inventory::new(100);
                inv.absorb(found);
                inv.finish();
                crate::assess::assess(&mut inv);
                let old = inv.findings.iter();
                let mut old = old.filter(|f| f.rule == "weak/protocol-version");
                let finding = old.next().unwrap();
                assert_eq!(Some(finding.message.as_str()), says, "{values:?}");
                let severity = if says == Some(on) { "high" } else { "medium" };
                assert_eq!(finding.severity.as_str(), severity);
                assert!(old.next().is_none());
            }
        }
        // Off, whatever the second switch says.
        for by_default in [0, 1] {
            let values = [("Enabled", 0), ("DisabledByDefault", by_default)];
            let found = key(&format!(r"{versions}\TLS 1.0\Server"), &values);
            assert!(found.assets.is_empty());
        }
        // A version that is good is named with its state, without a finding.
        let good = key(
            &format!(r"{versions}\TLS 1.2\Server"),
            &[("DisabledByDefault", 1)],
        );
        assert!(property(&good, "schannel.state").is_some());
        assert_eq!(property(&good, "protocol.weakVersion"), None);
        // Left to the default of Windows: nothing is said to be on.
        let open = key(
            &format!(r"{versions}\TLS 1.0\Server"),
            &[("DisabledByDefault", 0)],
        );
        assert_eq!(property(&open, "schannel.state"), None);
        assert_eq!(property(&open, "protocol.weakVersion"), None);
    }

    /// A cipher and a hash have one switch. The second one of the versions
    /// changes nothing there.
    #[test]
    fn only_enabled_switches_a_cipher() {
        let place = format!(r"{SYSTEM}\Control\SecurityProviders\SCHANNEL");
        for (name, family) in [
            (r"Ciphers\RC4 128/128", Family::Rc4),
            (r"Hashes\MD5", Family::Md5),
        ] {
            let place = format!(r"{place}\{name}");
            let on = key(&place, &[("Enabled", 1), ("DisabledByDefault", 1)]);
            assert_eq!(families(&on), [family]);
            assert_eq!(property(&on, "schannel.state"), None);
            let off = key(&place, &[("Enabled", 0), ("DisabledByDefault", 0)]);
            assert!(off.assets.is_empty());
        }
    }

    /// A limit that lets short keys in is a key of that size, whether or not
    /// `Enabled` stands beside it.
    #[test]
    fn a_limit_that_lets_short_keys_in_is_a_weak_size() {
        let exchange =
            format!(r"{SYSTEM}\Control\SecurityProviders\SCHANNEL\KeyExchangeAlgorithms");
        let (client, server) = ("ClientMinKeyBitLength", "ServerMinKeyBitLength");
        // The name and the line of the algorithm, and the weight.
        let of = |name: &str, values: &[(&str, u32)]| {
            let found = key(&format!(r"{exchange}\{name}"), values);
            let algorithm = found.assets.iter().find(|a| a.spec().is_some());
            let place = algorithm.map(|a| (a.name.clone(), a.occurrences[0].line.unwrap()));
            let mut inv = Inventory::new(100);
            inv.absorb(found);
            inv.finish();
            crate::assess::assess(&mut inv);
            let sizes = inv.findings.iter().filter(|f| f.rule == "weak/key-size");
            let sizes = sizes.inspect(|f| assert!(f.advice.contains("MinKeyBitLength")));
            let mut weight: Vec<_> = sizes.map(|f| f.severity.as_str()).collect();
            weight.dedup();
            assert!(weight.len() < 2);
            (place, weight.first().copied())
        };
        let is = |name: &str, line| Some((name.to_string(), line));
        let (dh, rsa) = ("Diffie-Hellman", "PKCS");
        let on = ("Enabled", u32::MAX);
        for (name, values, place, weight) in [
            (
                dh,
                &[on, (client, 512), (server, 1024)][..],
                is("FFDH-512", 2),
                Some("critical"),
            ),
            (
                dh,
                &[(server, 1024), (client, 2048)],
                is("FFDH-1024", 2),
                Some("high"),
            ),
            (
                dh,
                &[(client, 3072), (server, 768)],
                is("FFDH-768", 3),
                Some("critical"),
            ),
            // Set twice: the last one counts.
            (
                dh,
                &[(client, 512), (client, 1024)],
                is("FFDH-1024", 3),
                Some("high"),
            ),
            (dh, &[(client, 512), (client, 2048)], None, None),
            (rsa, &[(client, 512)], is("RSA-512", 2), Some("critical")),
            (rsa, &[on, (client, 1024)], is("RSA-1024", 2), Some("high")),
            // Large enough, not there, switched off, and not a size.
            (
                dh,
                &[on, (client, 2048), (server, 3072)],
                is("FFDH", 2),
                None,
            ),
            (dh, &[on], is("FFDH", 2), None),
            (dh, &[("Enabled", 0), (client, 512)], None, None),
            (dh, &[(client, 0)], None, None),
            // RSA has no limit for a server, and ECDH none in bits.
            (rsa, &[(server, 512)], None, None),
            ("ECDH", &[(client, 256)], None, None),
        ] {
            assert_eq!(of(name, values), (place, weight), "{name} {values:?}");
        }
        let nothing = key(&format!(r"{exchange}\{dh}"), &[(client, 0)]);
        assert!(property(&nothing, "schannel.minimumBits.notRecognised").is_some());
        assert_eq!(property(&nothing, "schannel.minimumBits"), None);
        // Cut off in the number, and commented out.
        for (row, unread) in [("=dword:0000", true), ("=", true), ("", false)] {
            let text = format!("[{exchange}\\{dh}]\n\"Enabled\"=dword:1\n\"{client}\"{row}");
            let found = scan("a.reg", &text);
            assert!(families(&found).is_empty(), "{row}");
            let said = property(&found, "schannel.minimumBits.notRecognised");
            assert_eq!(said.is_some(), unread, "{row}");
        }
        let text = format!("[{exchange}\\{dh}]\n;\"{client}\"=dword:00000200\n");
        assert!(scan("a.reg", &text).is_empty());
    }

    #[test]
    fn the_switch_for_fips_is_read_in_both_places() {
        let lsa = format!(r"{SYSTEM}\Control\Lsa");
        let new = format!(r"{lsa}\FipsAlgorithmPolicy");
        for (number, word) in [(0, "off"), (1, "on")] {
            for found in [
                key(&new, &[("Enabled", number)]),
                key(&lsa, &[("fipsalgorithmpolicy", number)]),
            ] {
                assert_eq!(found.assets.len(), 1);
                assert_eq!(property(&found, "windows.fipsSwitch"), Some(word));
            }
        }
        // It stands beside the other values of the key.
        let found = key(&lsa, &[("FipsAlgorithmPolicy", 1), ("NoLMHash", 1)]);
        assert_eq!(found.assets.len(), 2);
        assert_eq!(property(&found, "lsa.NoLMHash"), Some("1"));
        let found = scan("a.reg", &format!("[{new}]\n\"Enabled\"=\"FILLER\"\n"));
        assert_eq!(property(&found, "windows.fipsSwitch"), None);
        assert!(property(&found, "windows.fipsSwitch.notRecognised").is_some());
    }

    #[test]
    fn the_versions_of_net_programs_are_those_of_the_system_or_not() {
        let new = format!(r"{SOFTWARE}\Microsoft\.NETFramework\v4.0.30319");
        let old = format!(r"{SOFTWARE}\Wow6432Node\Microsoft\.NETFramework\v2.0.50727");
        let found = key(&new, &[("SchUseStrongCrypto", 1)]);
        assert_eq!(property(&found, "dotnet.version"), Some("4.0 and later"));
        assert_eq!(property(&found, "dotnet.strongCryptography"), Some("on"));
        assert_eq!(
            property(&found, "dotnet.versionsOfTheSystem"),
            Some("left to the default")
        );
        assert_eq!(property(&found, "protocol.weakVersion"), None);
        assert_eq!(property(&found, "windows.programs"), None);
        let found = key(
            &old,
            &[("SchUseStrongCrypto", 0), ("SystemDefaultTlsVersions", 1)],
        );
        assert_eq!(property(&found, "dotnet.version"), Some("2.0 to 3.5"));
        assert_eq!(property(&found, "dotnet.versionsOfTheSystem"), Some("on"));
        assert_eq!(
            property(&found, "windows.programs"),
            Some("those of 32 bits")
        );
        assert!(property(&found, "protocol.weakVersion").is_some());
        assert!(rules(found).iter().any(|r| r.0 == "weak/protocol-version"));
    }

    #[test]
    fn the_versions_of_a_mask_are_read() {
        let place = r"Microsoft\Windows\CurrentVersion\Internet Settings";
        let winhttp = format!(r"{SOFTWARE}\{place}\WinHttp");
        for (mask, versions, only, weak) in [
            (0x800, Some("TLS 1.2"), Some("1.2"), false),
            (0x2800, Some("TLS 1.2, TLS 1.3"), None, false),
            (0xA0, Some("SSL 3.0, TLS 1.0"), None, true),
            (0xA00, Some("TLS 1.1, TLS 1.2"), None, true),
            (0x8, Some("SSL 2.0"), Some("2.0"), true),
            (0, Some("none"), None, false),
        ] {
            let found = key(&winhttp, &[("DefaultSecureProtocols", mask)]);
            assert_eq!(found.assets.len(), 1);
            assert_eq!(property(&found, "tls.versions"), versions, "{mask:x}");
            let weakness = property(&found, "protocol.weakVersion");
            assert_eq!(weakness.is_some(), weak, "{mask:x}");
            assert!(property(&found, "tls.versions.notRecognised").is_none());
            let AssetKind::Protocol(protocol) = &found.assets[0].kind else {
                panic!("a protocol");
            };
            assert_eq!(protocol.version.as_deref(), only);
        }
        let found = key(&winhttp, &[("DefaultSecureProtocols", 0x1800)]);
        assert_eq!(property(&found, "tls.versions"), Some("TLS 1.2"));
        assert!(property(&found, "tls.versions.notRecognised").is_some());
        // Internet Explorer has them for each user.
        for user in [
            "HKEY_CURRENT_USER",
            r"HKEY_USERS\S-1-5-21-1-2-3-1001",
            "HKCU",
        ] {
            for policy in ["", r"Policies\"] {
                let place = format!(r"{user}\Software\{policy}{place}");
                let found = key(&place, &[("SecureProtocols", 0xA80)]);
                assert_eq!(
                    property(&found, "tls.versions"),
                    Some("TLS 1.0, TLS 1.1, TLS 1.2")
                );
            }
        }
        // Others are not read, however alike they are.
        for (other, value) in [
            (format!(r"HKEY_CLASSES_ROOT\{place}"), "SecureProtocols"),
            (format!(r"HKEY_USERS\Software\{place}"), "SecureProtocols"),
            (format!(r"{winhttp}\More"), "DefaultSecureProtocols"),
            (format!(r"{SOFTWARE}\FILLER\{place}"), "SecureProtocols"),
            (winhttp.clone(), "SecureProtocols"),
        ] {
            assert!(key(&other, &[(value, 0x800)]).is_empty(), "{other}");
        }
    }

    #[test]
    fn the_encryption_types_of_kerberos_are_read() {
        let place = format!(
            r"{SOFTWARE}\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters"
        );
        let of = |mask| key(&place, &[("SupportedEncryptionTypes", mask)]);
        let types = "kerberos.enctypes";
        let unknown = "kerberos.enctypes.notRecognised";
        // AES alone, and the box for types that may come.
        let found = of(0x7FFF_FFF8);
        assert_eq!(
            property(&found, types),
            Some("aes128-cts-hmac-sha1-96, aes256-cts-hmac-sha1-96")
        );
        assert_eq!(
            property(&found, "kerberos.enctypes.future"),
            Some("allowed")
        );
        assert_eq!(families(&found), [Family::Aes]);
        assert!(property(&found, unknown).is_none());
        // Every box.
        assert_eq!(
            families(&of(0x7FFF_FFFF)),
            [Family::Aes, Family::Des, Family::Rc4]
        );
        // RC4, and keys for sessions in AES.
        let found = of(0x24);
        assert_eq!(property(&found, types), Some("rc4-hmac"));
        assert!(property(&found, unknown).is_none());
        assert!(rules(found).iter().any(|r| r.0.starts_with("weak/")));
        let found = of(0xC0);
        assert_eq!(
            property(&found, types),
            Some("aes128-cts-hmac-sha256-128, aes256-cts-hmac-sha384-192")
        );
        for mask in [0, 0x100, 0x118] {
            assert!(property(&of(mask), unknown).is_some(), "{mask:x}");
        }
    }

    #[test]
    fn signing_and_the_versions_of_smb_are_noted() {
        let place = |service: &str| format!(r"{SYSTEM}\Services\{service}\Parameters");
        let found = key(
            &place("LanmanServer"),
            &[("RequireSecuritySignature", 1), ("SMB1", 0), ("SMB2", 1)],
        );
        assert_eq!(property(&found, "protocol.weakVersion"), None);
        let old = key(&place("LanmanServer"), &[("SMB1", 1)]);
        assert_eq!(
            property(&old, "protocol.weakVersion"),
            Some("SMB 1 is enabled")
        );
        assert_eq!(found.assets.len(), 1);
        for (name, value) in [
            ("smb.serverSigning", "required"),
            ("smb.serverSigning.version1", "left to the default"),
            ("smb.version1", "off"),
            ("smb.version2", "on"),
        ] {
            assert_eq!(property(&found, name), Some(value), "{name}");
        }
        let found = key(
            &place("LanmanWorkstation"),
            &[("RequireSecuritySignature", 0), ("SMB1", 1)],
        );
        assert_eq!(property(&found, "smb.clientSigning"), Some("not required"));
        assert_eq!(property(&found, "smb.version1"), None);
        assert!(key(&place("Other"), &[("RequireSecuritySignature", 0)]).is_empty());
    }

    /// The findings on something weak in an export: the rule, how bad it is,
    /// the name of the entry and its line.
    fn weak(text: &str) -> Vec<(&'static str, Severity, String, Option<u32>)> {
        let mut inv = Inventory::new(100);
        inv.absorb(scan("a.reg", text));
        inv.finish();
        crate::assess::assess(&mut inv);
        let findings = inv.findings.iter().filter(|f| f.rule.starts_with("weak/"));
        let mut all: Vec<_> = findings
            .map(|f| {
                let line = f.location.as_ref().and_then(|l| l.line);
                (f.rule, f.severity, f.asset_name.clone(), line)
            })
            .collect();
        all.sort_by_key(|f| (f.0, f.3));
        all
    }

    #[test]
    fn signing_that_is_not_required_is_a_finding() {
        let key = |service: &str| format!("[{SYSTEM}\\Services\\{service}\\Parameters]\n");
        let off = "\"RequireSecuritySignature\"=dword:00000000\n";
        let on = "\"RequireSecuritySignature\"=dword:00000001\n";
        let rule = "weak/no-integrity";
        let both = format!(
            "{}{off}\n{}{off}",
            key("LanmanServer"),
            key("LanmanWorkstation")
        );
        assert_eq!(
            weak(&both),
            [
                (rule, Severity::Medium, "Windows SMB server".into(), Some(2)),
                (rule, Severity::Medium, "Windows SMB client".into(), Some(5)),
            ]
        );
        for service in ["LanmanServer", "LanmanWorkstation"] {
            let of = |values: &str| weak(&(key(service) + values));
            // The last one counts.
            assert_eq!(of(&format!("{on}{off}")).len(), 1);
            assert_eq!(of(&format!("{off}{on}")), []);
            for silent in [
                on,
                "\"EnableSecuritySignature\"=dword:00000000\n",
                "\"RequireSecuritySignature\"=\"0\"\n",
                "\"RequireSecuritySignature\"=dword:",
                "\"RequireSecuritySig",
                "\"RequireSecuritySignature\"=-\n",
            ] {
                assert_eq!(of(silent), [], "{silent}");
            }
            assert_eq!(of(&format!(";{off}\"SMB1\"=dword:00000000\n")), []);
        }
        // With both switched off, nothing of SMB is spoken.
        let old = "\"SMB1\"=dword:00000000\n";
        let server = key("LanmanServer") + off + old;
        assert_eq!(weak(&server).len(), 1);
        assert_eq!(weak(&(server + "\"SMB2\"=dword:00000000\n")), []);
        let advice = rules(scan("a.reg", &both));
        let of_rule = advice.iter().filter(|r| r.0 == rule);
        assert!(of_rule.clone().count() == 2);
        assert!(of_rule
            .into_iter()
            .all(|r| r.1.contains("RequireSecuritySignature")));
    }

    #[test]
    fn a_client_that_does_not_negotiate_gets_the_old_cipher() {
        let terminal = format!(r"{SYSTEM}\Control\Terminal Server");
        let station = format!(r"{terminal}\WinStations\RDP-Tcp");
        let policy = format!(r"{SOFTWARE}\Policies\Microsoft\Windows NT\Terminal Services");
        let layer = "\"SecurityLayer\"=dword:00000001\n";
        let nla = |n: u32| format!("\"UserAuthentication\"=dword:{n:08x}\n");
        let level = |n: u32| format!("\"MinEncryptionLevel\"=dword:{n:08x}\n");
        let note = "rdp.withoutNegotiation";
        let none = "protocol.noEncryption";
        for key in [&station, &policy] {
            for (number, cipher) in [
                (1, Family::Rc4),
                (2, Family::Rc4),
                (3, Family::Rc4),
                (4, Family::TripleDes),
            ] {
                let text = format!("[{key}]\n{layer}{}{}", level(number), nla(0));
                let found = scan("a.reg", &text);
                assert_eq!(families(&found), [cipher]);
                assert_eq!(property(&found, "rdp.securityLayer"), Some("negotiated"));
                assert!(property(&found, note).is_some_and(|n| n.contains("does not ask for TLS")));
                let open = property(&found, none);
                assert_eq!(open.is_some(), number == 1);
                assert!(open.is_none_or(|why| why.contains("a client that does not ask for TLS")));
            }
            let start = format!("[{key}]\n{layer}{}", level(1));
            let findings = weak(&format!("{start}{}", nla(0)));
            let desktop = "Windows Remote Desktop".to_string();
            assert_eq!(
                findings,
                [
                    (
                        "weak/no-encryption",
                        Severity::Critical,
                        desktop.clone(),
                        Some(2)
                    ),
                    ("weak/rc4", Severity::High, desktop, Some(2)),
                ]
            );
            assert_eq!(weak(&format!("{start}{}{}", nla(1), nla(0))), findings);
            let denied = format!("[{terminal}]\n\"fDenyTSConnections\"=dword:00000001\n");
            for silent in [
                start.clone(),
                format!("{start}{}", nla(1)),
                format!("{start}{}{}", nla(0), nla(1)),
                format!("{start};{}", nla(0)),
                format!("{start}\"UserAuthentication\"=\"0\"\n"),
                format!("{start}\"UserAuthentication\"=dword:"),
                format!("{start}{}\"SecurityLayer\"=dword:00000002\n", nla(0)),
                format!("{denied}{start}{}", nla(0)),
            ] {
                let found = scan("a.reg", &silent);
                assert!(property(&found, note).is_none(), "{silent}");
                assert!(families(&found).is_empty(), "{silent}");
                assert_eq!(weak(&silent), [], "{silent}");
            }
            // Without the level it is RC4 too: only the level for FIPS has
            // another cipher.
            let found = scan("a.reg", &format!("[{key}]\n{layer}{}", nla(0)));
            assert!(property(&found, note).is_some());
            assert_eq!(families(&found), [Family::Rc4]);
            let own = "\"SecurityLayer\"=dword:00000000\n";
            let found = scan("a.reg", &format!("[{key}]\n{own}"));
            assert_eq!(families(&found), [Family::Rc4]);
            let tls = "\"SecurityLayer\"=dword:00000002\n";
            let found = scan("a.reg", &format!("[{key}]\n{tls}"));
            assert!(families(&found).is_empty());
        }
    }

    #[test]
    fn a_policy_takes_the_place_of_the_settings_of_the_computer() {
        let station = format!(r"[{SYSTEM}\Control\Terminal Server\WinStations\RDP-Tcp]");
        let policy = format!(r"[{SOFTWARE}\Policies\Microsoft\Windows NT\Terminal Services]");
        let set = |layer: Option<u32>, level: Option<u32>, nla: Option<u32>| -> String {
            [
                ("SecurityLayer", layer),
                ("MinEncryptionLevel", level),
                ("UserAuthentication", nla),
            ]
            .iter()
            .filter_map(|(name, n)| Some(format!("\"{name}\"=dword:{:08x}\n", (*n)?)))
            .collect()
        };
        let open = set(Some(1), Some(2), Some(0));
        let rc4 = |line| {
            let name = "Windows Remote Desktop".to_string();
            vec![("weak/rc4", Severity::High, name, Some(line))]
        };
        for (of_policy, expected) in [
            // The policy leaves nothing of the weak setting, in one value.
            (set(Some(2), None, None), vec![]),
            (set(None, None, Some(1)), vec![]),
            // It says nothing on this, or the same.
            (set(None, Some(3), None), rc4(2)),
            (open.clone(), rc4(6)),
            (set(Some(0), None, None), rc4(6)),
            // Taken out or commented out, it does not count.
            (
                format!("{}\"SecurityLayer\"=-\n", set(Some(2), None, Some(0))),
                rc4(2),
            ),
            (
                format!(";{}{}", set(Some(2), None, None), set(None, Some(2), None)),
                rc4(2),
            ),
        ] {
            let text = format!("{station}\n{open}{policy}\n{of_policy}");
            assert_eq!(weak(&text), expected, "{of_policy}");
        }
        // The order of the keys in the file has no meaning.
        let strong = set(Some(2), Some(3), Some(1));
        assert_eq!(weak(&format!("{policy}\n{strong}{station}\n{open}")), []);
        // A weak policy counts over a strong setting, together with what only
        // the computer says.
        let text = format!(
            "{station}\n{}{policy}\n{}",
            set(Some(2), Some(2), Some(0)),
            set(Some(1), None, None)
        );
        assert_eq!(weak(&text), rc4(6));
        let found = scan("a.reg", &format!("{station}\n{open}"));
        assert!(property(&found, "rdp.replacedByPolicy").is_none());
        let found = scan("a.reg", &text);
        assert!(property(&found, "rdp.replacedByPolicy").is_some());
    }

    #[test]
    fn remote_desktop_without_tls_has_an_old_cipher() {
        let terminal = format!(r"{SYSTEM}\Control\Terminal Server");
        let station = format!(r"{terminal}\WinStations\RDP-Tcp");
        let of = |denied: Option<u32>, values: &[(&str, u32)]| {
            let mut text = String::new();
            if let Some(denied) = denied {
                text += &format!("[{terminal}]\n\"fDenyTSConnections\"=dword:{denied:08x}\n");
            }
            text += &format!("[{station}]\n");
            for (name, number) in values {
                text += &format!("\"{name}\"=dword:{number:08x}\n");
            }
            scan("a.reg", &text)
        };
        let layer = |n| ("SecurityLayer", n);
        let level = |n| ("MinEncryptionLevel", n);
        let none = "protocol.noEncryption";
        let found = of(Some(0), &[layer(0), level(1)]);
        assert_eq!(property(&found, "rdp.connections"), Some("allowed"));
        assert_eq!(property(&found, "rdp.securityLayer"), Some("RDP"));
        assert_eq!(
            property(&found, "rdp.networkLevelAuthentication"),
            Some("left to the default")
        );
        assert!(property(&found, none).is_some());
        assert_eq!(families(&found), [Family::Rc4]);
        let rules = rules(found);
        let advice = rules.iter().find(|r| r.0 == "weak/no-encryption");
        assert!(advice.is_some_and(|r| r.1.contains("SecurityLayer")));
        for (number, family) in [(3, Family::Rc4), (4, Family::TripleDes)] {
            let found = of(None, &[layer(0), level(number)]);
            assert_eq!(families(&found), [family]);
            assert_eq!(property(&found, none), None);
            assert_eq!(property(&found, "rdp.connections"), None);
        }
        // Nobody can connect, nothing says whether a client has to sign in
        // first, or TLS is used.
        for found in [
            of(Some(1), &[layer(0), level(1)]),
            of(Some(0), &[layer(1), level(1)]),
            of(Some(0), &[layer(2), level(3), ("UserAuthentication", 1)]),
        ] {
            assert!(families(&found).is_empty() && property(&found, none).is_none());
        }
        let found = of(None, &[layer(7), level(0)]);
        assert!(property(&found, "rdp.policy.notRecognised").is_some());
        // The switch alone says nothing on cryptography.
        assert!(of(Some(0), &[]).is_empty());
        // The one of a policy counts more.
        let policy = format!(r"{SOFTWARE}\Policies\Microsoft\Windows NT\Terminal Services");
        let text = format!(
            "[{terminal}]\n\"fDenyTSConnections\"=dword:00000000\n[{policy}]\n\
             \"fDenyTSConnections\"=dword:00000001\n\"SecurityLayer\"=dword:00000000\n\
             \"MinEncryptionLevel\"=dword:00000003\n"
        );
        let found = scan("a.reg", &text);
        assert_eq!(property(&found, "rdp.scope"), Some("policy"));
        assert_eq!(property(&found, "rdp.connections"), Some("denied"));
        assert!(families(&found).is_empty());
    }

    #[test]
    fn the_order_of_the_curves_and_the_sizes_for_rsa_are_read() {
        let place =
            format!(r"{SOFTWARE}\Policies\Microsoft\Cryptography\Configuration\SSL\00010002");
        let text = |list: &str| format!("[{place}]\n\"EccCurves\"=\"{list}\"\n");
        let found = scan(
            "a.reg",
            &text("NistP384,NistP256,brainpoolP512r1,curve25519"),
        );
        let curves = property(&found, "schannel.curves").unwrap();
        assert_eq!(curves.split(", ").count(), 4);
        assert!(curves.find("384") < curves.find("256"));
        assert!(property(&found, "schannel.EccCurves.notRecognised").is_none());
        let found = scan("a.reg", &text("NistP384,FILLER"));
        assert_eq!(families(&found), [Family::Ecdh]);
        assert!(property(&found, "schannel.EccCurves.notRecognised").is_some());
        // Windows has RSA under the name of its standard.
        let exchange =
            format!(r"{SYSTEM}\Control\SecurityProviders\SCHANNEL\KeyExchangeAlgorithms");
        let found = key(
            &format!(r"{exchange}\PKCS"),
            &[("ClientMinKeyBitLength", 1024), ("Enabled", 1)],
        );
        assert_eq!(property(&found, "schannel.minimumBits"), Some("1024"));
        assert_eq!(property(&found, "schannel.algorithm"), Some("RSA"));
        assert_eq!(families(&found), [Family::Rsa]);
    }
}

#[cfg(test)]
#[test]
fn audit_device_18() {
    use crate::readers::{device_checks::note, network::scan};
    let p="[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.0\\Server]";
    let f = scan(
        "a.reg",
        &format!("{p}\n\"Enabled\"=dword:00000001\n\"DisabledByDefault\"=dword:00000001\n"),
    );
    assert!(note(&f, "schannel.disabledByDefault", "true"));
    use crate::readers::device_checks::rule;
    assert!(rule(f, "weak/protocol-version"));
    let dh = r"[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\KeyExchangeAlgorithms\Diffie-Hellman]";
    for (n, weak) in [(1024, true), (2048, false)] {
        let f = scan(
            "a.reg",
            &format!("{dh}\n\"ClientMinKeyBitLength\"=dword:{n:08x}\n"),
        );
        assert_eq!(rule(f, "weak/key-size"), weak);
    }
    let rdp = r"[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp]";
    // A client that has to sign in first uses TLS. Without the value for that
    // nothing is said: the documents of Microsoft differ on its default.
    let sign_in = "\"UserAuthentication\"=dword:00000000\n";
    for (n, more, old) in [(1, sign_in, true), (1, "", false), (2, sign_in, false)] {
        let f = scan(
            "a.reg",
            &format!("{rdp}\n\"SecurityLayer\"=dword:{n:08x}\n{more}"),
        );
        // The encryption of RDP itself, which such a client is given.
        let named: Vec<&str> = f
            .assets
            .iter()
            .filter(|a| a.spec().is_some())
            .map(|a| a.name.as_str())
            .collect();
        assert_eq!(named, if old { vec!["RC4"] } else { vec![] });
        let said = |a: &crate::model::Asset| a.properties.contains_key("rdp.withoutNegotiation");
        assert_eq!(f.assets.iter().any(said), old);
    }
    assert!(!scan("driver.inf", "[Version]\n; [System Access]\n").partly_read);
    assert!(scan("a.reg", &format!("{p}\n\"Enabled\"=dword:00000000\n"))
        .assets
        .is_empty());
    assert!(scan("secpol.inf", "[System Access]\nClearTextPassword = 1\n").partly_read);
}
