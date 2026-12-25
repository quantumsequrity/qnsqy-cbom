//! What the registry of Windows says about cryptography: the settings of
//! Windows itself, and the certificates in its stores.
//!
//! The registry is read from an export (`.reg`) and from the files that it is
//! kept in, the hives (`SYSTEM`, `SOFTWARE`, `NTUSER.DAT`). Both hand the same
//! keys and values to the same judgments, so that a hive and its export give
//! the same entries.

mod hive;
mod policy;
mod stores;

use super::{network, Ctx};
use crate::error::Result;
use crate::fsio::FileView;
use crate::model::{Found, ProtocolType};
use network::Setting;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use zeroize::Zeroizing;

#[cfg(test)]
pub(crate) use hive::tests::examples;

pub(super) const ABOUT: &str = "Registry of Windows, as exports (.reg, including UTF-16) and as \
     the files it is kept in (hives: SYSTEM, SOFTWARE, NTUSER.DAT): SCHANNEL protocols, ciphers, \
     hashes and key exchange limits, the order of the TLS cipher suites and curves, the FIPS \
     switch, the TLS versions of .NET, WinHTTP and Internet Explorer, the encryption types of \
     Kerberos, LmCompatibilityLevel and NoLMHash, SMB signing, Remote Desktop, and the \
     certificates in its stores. A hive with the secrets of accounts (SAM, SECURITY) is named \
     and not read";

/// What the values of a key are about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum What {
    /// A version of TLS in SCHANNEL, for one side of a connection
    Protocol(&'static str),
    /// The other parts of SCHANNEL
    Schannel(&'static str),
    /// The TLS cipher suites, and who set them
    Suites(&'static str),
    /// Which of the sets of settings of the system counts
    CurrentSet,
    Lsa,
    Fips,
    DotNet(Programs),
    /// The TLS versions of a library of Windows
    Versions(&'static str, Programs),
    Kerberos,
    Smb(&'static str),
    RemoteDesktop(&'static str),
    /// Whether Remote Desktop is on at all
    RemoteDesktopSwitch,
    /// A certificate, and whose store it is in
    Certificate(&'static str),
}

/// The programs a setting is for: a computer of 64 bits has some twice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Programs {
    Native,
    Of32Bits,
}

/// A key that is read.
struct Place {
    /// Its name, where `*` stands for any one name in it
    key: &'static str,
    /// The values that count, in lower case
    values: &'static [&'static str],
    what: What,
}

const fn p(key: &'static str, values: &'static [&'static str], what: What) -> Place {
    Place { key, values, what }
}

const SCHANNEL: &[&str] = &[
    "enabled",
    "disabledbydefault",
    "clientminkeybitlength",
    "serverminkeybitlength",
    "minkeybitlength",
];
const SUITES: &[&str] = &["functions", "ecccurves"];
const DOTNET: &[&str] = &["schusestrongcrypto", "systemdefaulttlsversions"];
const WINHTTP: &[&str] = &["defaultsecureprotocols"];
const WININET: &[&str] = &["secureprotocols"];
const BLOB: &[&str] = &["blob"];
const WINHTTP_NAME: &str = "Windows WinHTTP";
const WININET_NAME: &str = "Windows Internet Explorer and WinINet";

/// The keys that are read. The sources, all pages of Microsoft: "TLS registry
/// settings"; "TLS Elliptic Curves in Windows 10 version 1607 and later" and
/// "Cryptography Policy CSP"; "Speaking in Ciphers and other Enigmatic
/// tongues", for the FIPS switch; "TLS best practices with .NET Framework";
/// "Update to enable TLS 1.1 and TLS 1.2 as default secure protocols in
/// `WinHTTP`"; "Windows Configurations for Kerberos Supported Encryption Type";
/// "Overview of Server Message Block signing"; "Detect, enable, and disable
/// `SMBv1`, `SMBv2`, and `SMBv3`"; "Windows Certificate System Store Locations
/// and Registry Paths"; the settings of Remote Desktop for an unattended setup.
/// The versions for Internet Explorer: the guide of DISA for it, DTBI014.
#[rustfmt::skip]
static PLACES: [Place; 36] = [
    // For an export. In a hive the names of the sets lead to the others.
    p(r"HKLM\SYSTEM\Select", &["current"], What::CurrentSet),
    p(r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa", &["lmcompatibilitylevel", "nolmhash", "fipsalgorithmpolicy"], What::Lsa),
    p(r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa\FipsAlgorithmPolicy", &["enabled"], What::Fips),
    p(r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\*\Client", SCHANNEL, What::Protocol("Client")),
    p(r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\*\Server", SCHANNEL, What::Protocol("Server")),
    p(r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Ciphers\*", SCHANNEL, What::Schannel("ciphers")),
    p(r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Hashes\*", SCHANNEL, What::Schannel("hashes")),
    p(r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\KeyExchangeAlgorithms\*", SCHANNEL, What::Schannel("keyexchangealgorithms")),
    p(r"HKLM\SYSTEM\CurrentControlSet\Control\Cryptography\Configuration\Local\SSL\00010002", SUITES, What::Suites("local")),
    p(r"HKLM\SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002", SUITES, What::Suites("policy")),
    p(r"HKLM\SOFTWARE\Microsoft\.NETFramework\v2.0.50727", DOTNET, What::DotNet(Programs::Native)),
    p(r"HKLM\SOFTWARE\Microsoft\.NETFramework\v4.0.30319", DOTNET, What::DotNet(Programs::Native)),
    p(r"HKLM\SOFTWARE\Wow6432Node\Microsoft\.NETFramework\v2.0.50727", DOTNET, What::DotNet(Programs::Of32Bits)),
    p(r"HKLM\SOFTWARE\Wow6432Node\Microsoft\.NETFramework\v4.0.30319", DOTNET, What::DotNet(Programs::Of32Bits)),
    p(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp", WINHTTP, What::Versions(WINHTTP_NAME, Programs::Native)),
    p(r"HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp", WINHTTP, What::Versions(WINHTTP_NAME, Programs::Of32Bits)),
    p(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings", WININET, What::Versions(WININET_NAME, Programs::Native)),
    p(r"HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Internet Settings", WININET, What::Versions(WININET_NAME, Programs::Of32Bits)),
    p(r"HKLM\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings", WININET, What::Versions(WININET_NAME, Programs::Native)),
    p(r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings", WININET, What::Versions(WININET_NAME, Programs::Native)),
    p(r"HKCU\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings", WININET, What::Versions(WININET_NAME, Programs::Native)),
    p(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters", &["supportedencryptiontypes"], What::Kerberos),
    p(r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", &["requiresecuritysignature", "enablesecuritysignature", "smb1", "smb2"], What::Smb("server")),
    p(r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters", &["requiresecuritysignature", "enablesecuritysignature"], What::Smb("client")),
    p(r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server", &["fdenytsconnections"], What::RemoteDesktopSwitch),
    p(r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp", &["securitylayer", "minencryptionlevel", "userauthentication"], What::RemoteDesktop("local")),
    p(r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services", &["securitylayer", "minencryptionlevel", "userauthentication", "fdenytsconnections"], What::RemoteDesktop("policy")),
    p(r"HKLM\SOFTWARE\Microsoft\SystemCertificates\*\Certificates\*", BLOB, What::Certificate("the computer")),
    p(r"HKLM\SOFTWARE\Policies\Microsoft\SystemCertificates\*\Certificates\*", BLOB, What::Certificate("the computer, by a policy")),
    p(r"HKLM\SOFTWARE\Microsoft\EnterpriseCertificates\*\Certificates\*", BLOB, What::Certificate("the enterprise")),
    p(r"HKLM\SOFTWARE\Microsoft\Cryptography\Services\*\SystemCertificates\*\Certificates\*", BLOB, What::Certificate("a service")),
    p(r"HKCU\SOFTWARE\Microsoft\SystemCertificates\*\Certificates\*", BLOB, What::Certificate("a user")),
    p(r"HKCU\SOFTWARE\Policies\Microsoft\SystemCertificates\*\Certificates\*", BLOB, What::Certificate("a user, by a policy")),
    // The keys of a computer of 64 bits that are not shared between the two
    // kinds of programs.
    p(r"HKLM\SOFTWARE\Wow6432Node\Policies\Microsoft\Windows\CurrentVersion\Internet Settings", WININET, What::Versions(WININET_NAME, Programs::Of32Bits)),
    p(r"HKLM\SOFTWARE\Wow6432Node\Microsoft\SystemCertificates\*\Certificates\*", BLOB, What::Certificate("the computer")),
    p(r"HKLM\SOFTWARE\Wow6432Node\Microsoft\EnterpriseCertificates\*\Certificates\*", BLOB, What::Certificate("the enterprise")),
];

impl Place {
    fn steps(&self) -> impl Iterator<Item = &'static str> {
        self.key.split('\\')
    }

    /// The part of the key that is the same for all, as it is shown.
    fn shown(&self) -> &'static str {
        self.key.split(r"\*").next().unwrap_or(self.key)
    }

    fn is_store(&self) -> bool {
        matches!(self.what, What::Certificate(_))
    }
}

/// Whether a step of a place is this name of a key.
fn fits(step: &str, name: &str) -> bool {
    step == "*" || step.eq_ignore_ascii_case(name)
}

/// The place that a key is, and the names in it that stand at a `*`.
fn place(names: &[&str]) -> Option<(&'static Place, Vec<String>)> {
    let place = PLACES.iter().find(|place| {
        let mut steps = place.steps();
        names
            .iter()
            .all(|name| steps.next().is_some_and(|step| fits(step, name)))
            && steps.next().is_none()
    })?;
    let own = place
        .steps()
        .zip(names)
        .filter(|(step, _)| *step == "*")
        .map(|(_, name)| name.to_ascii_lowercase())
        .collect();
    Some((place, own))
}

/// The data of a value, in the types that count here.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Data {
    /// `REG_DWORD`
    Number(u32),
    /// `REG_SZ`, or `REG_MULTI_SZ` with a zero behind each entry
    Text(Zeroizing<String>),
    /// `REG_BINARY`
    Bytes(Zeroizing<Vec<u8>>),
    /// Of another type, or damaged
    Other,
}

impl Data {
    /// The numbers of the types: the description of the format of hives.
    fn read(kind: u32, bytes: Zeroizing<Vec<u8>>) -> Self {
        let read = match kind {
            1 | 2 => text(&bytes, false).map(Self::Text),
            3 => return Self::Bytes(bytes),
            4 => <[u8; 4]>::try_from(bytes.as_slice())
                .ok()
                .map(|b| Self::Number(u32::from_le_bytes(b))),
            7 => text(&bytes, true).map(Self::Text),
            _ => None,
        };
        read.unwrap_or(Self::Other)
    }

    fn number(&self) -> Option<u32> {
        match self {
            Self::Number(n) => Some(*n),
            _ => None,
        }
    }
}

/// Text in UTF-16. A single text ends at its first zero, a list needs one at
/// its end.
fn text(bytes: &[u8], list: bool) -> Option<Zeroizing<String>> {
    if !bytes.len().is_multiple_of(2) || (list && !bytes.ends_with(&[0, 0])) {
        return None;
    }
    let units = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|unit| u16::from_le_bytes(*unit))
        .take_while(|unit| list || *unit != 0);
    // One unit is at most three bytes: reserved once, so that no copy is left.
    let mut read = Zeroizing::new(String::with_capacity(bytes.len() / 2 * 3));
    for c in char::decode_utf16(units) {
        read.push(c.ok()?);
    }
    Some(read)
}

/// The values of a key that count: where each stands (its line, or in a hive
/// its offset), and its data.
type Values = BTreeMap<&'static str, (u32, Data)>;

/// A key that is one of the places.
struct Section {
    place: &'static Place,
    /// The names in it that stand at a `*`
    names: Vec<String>,
    values: Values,
}

/// Where the keys come from.
#[derive(Clone, Copy)]
struct Source<'a> {
    rel: &'a str,
    /// A hive, in which a value stands at an offset and not in a line
    hive: bool,
}

impl Source<'_> {
    fn setting(self, label: &'static str, kind: ProtocolType, at: u32, place: &Place) -> Setting {
        let mut s = Setting::new(label, kind, at);
        if self.hive {
            s.at_offsets();
        }
        s.note("registry.key", place.shown());
        s
    }
}

/// The names on the way to a key of an export, as the places have them.
fn way(key: &str) -> Option<Vec<&str>> {
    // More names than the longest place has.
    let mut names: Vec<&str> = key.split('\\').take(16).collect();
    let root = names.first()?.to_ascii_lowercase();
    let root = match root.as_str() {
        "hkey_local_machine" | "hklm" => "HKLM",
        "hkey_current_user" | "hkcu" => "HKCU",
        "hkey_users" | "hku" if names.len() > 1 => {
            // The next name is the one of the user.
            names.remove(1);
            "HKCU"
        }
        _ => return None,
    };
    *names.first_mut()? = root;
    if names
        .get(1)
        .is_some_and(|n| n.eq_ignore_ascii_case("system"))
    {
        let set = names.get_mut(2)?;
        let number = set
            .get(..10)
            .filter(|s| s.eq_ignore_ascii_case("controlset"));
        let number = number.and_then(|_| set.get(10..));
        if number.is_some_and(|n| n.len() == 3 && n.bytes().all(|b| b.is_ascii_digit())) {
            *set = "CurrentControlSet";
        }
    }
    Some(names)
}

/// What a running system calls the set that counts, in lower case.
const CURRENT: &str = "currentcontrolset";

/// The set of settings of the system that a key of an export is in. Both are
/// in lower case.
fn set_of(key: &str) -> Option<&str> {
    let mut names = key.split('\\').skip(1);
    names.next().filter(|name| *name == "system")?;
    let set = names.next()?;
    let number = set.strip_prefix("controlset");
    let numbered = number.is_some_and(|n| n.len() == 3 && n.bytes().all(|b| b.is_ascii_digit()));
    (numbered || set == CURRENT).then_some(set)
}

/// The most keys that are kept from one file.
const MOST_KEYS: usize = 20_000;

/// Words that stand in the keys that are read.
const WORDS: &[&str] = &[
    "\\schannel\\",
    "\\configuration\\ssl\\",
    "\\local\\ssl\\",
    "\\lsa",
    "\\.netframework\\",
    "\\internet settings",
    "\\kerberos\\parameters",
    "\\lanmanserver\\parameters",
    "\\lanmanworkstation\\parameters",
    "\\terminal server",
    "\\terminal services",
    "\\systemcertificates\\",
    "\\enterprisecertificates\\",
];

pub(super) fn read(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    if view.head().starts_with(b"regf") {
        return hive::read(view, cx, out);
    }
    if view.ext().eq_ignore_ascii_case("inf") {
        // Security templates are distinct from ordinary driver setup files.
        let sections = ["[System Access]", "[Kerberos Policy]", "[Registry Values]"];
        if let Some(data) = network::text(view, cx, &sections, out)? {
            out.partly_read |= data
                .lines()
                .any(|line| sections.iter().any(|s| line.trim().eq_ignore_ascii_case(s)));
        }
        return Ok(());
    }
    if !view.ext().eq_ignore_ascii_case("reg") {
        return Ok(());
    }
    let rel = view.rel().to_string();
    let Some(data) = network::text(view, cx, WORDS, out)? else {
        return Ok(());
    };
    let mut sections: BTreeMap<String, Section> = BTreeMap::new();
    let mut sets: BTreeSet<String> = BTreeSet::new();
    let mut active: Option<&mut Section> = None;
    let mut lines = data.lines().enumerate();
    while let Some((i, raw)) = lines.next() {
        let line = raw.trim();
        if line.starts_with('[') {
            active = None;
            let Some(header) = line.strip_prefix('[').and_then(|h| h.strip_suffix(']')) else {
                continue;
            };
            let lower = header.to_ascii_lowercase();
            sets.extend(set_of(&lower).map(str::to_string));
            if let Some(deleted) = lower.strip_prefix('-') {
                sections.retain(|k, _| {
                    k != deleted
                        && !k
                            .strip_prefix(deleted)
                            .is_some_and(|tail| tail.starts_with('\\'))
                });
            } else if let Some((place, names)) = way(header).as_deref().and_then(place) {
                if sections.len() >= MOST_KEYS {
                    out.partly_read = true;
                    break;
                }
                active = Some(sections.entry(lower).or_insert_with(|| Section {
                    place,
                    names,
                    values: Values::new(),
                }));
            }
            continue;
        }
        let Some(section) = active.as_deref_mut() else {
            continue;
        };
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let Some(name) = key
            .trim()
            .strip_prefix('"')
            .and_then(|k| k.strip_suffix('"'))
        else {
            continue;
        };
        let known = section.place.values.iter();
        let Some(name) = known.copied().find(|v| v.eq_ignore_ascii_case(name)) else {
            continue;
        };
        if value.trim() == "-" {
            section.values.remove(name);
            continue;
        }
        let mut value = Zeroizing::new(value.trim().to_string());
        while value.ends_with('\\') {
            value.pop();
            let Some((_, next)) = lines.next() else {
                out.partly_read = true;
                break;
            };
            if value.len().saturating_add(next.len()) > cx.limits.text_max_line_bytes {
                out.partly_read = true;
                break;
            }
            value.push_str(next.trim());
        }
        let line = u32::try_from(i + 1).unwrap_or(u32::MAX);
        section.values.insert(name, (line, exported(&value)));
    }
    // An export with several sets of the system says which one counts, as the
    // hive does. The others are older or for a repair.
    let current = sections
        .values()
        .filter(|section| section.place.what == What::CurrentSet)
        .find_map(|section| section.values.get("current")?.1.number())
        .map(|number| format!("controlset{number:03}"));
    let there = |name: &String| sets.contains(name) || sets.contains(CURRENT);
    if let Some(current) = current.filter(there) {
        sections.retain(|key, _| set_of(key).is_none_or(|set| set == current || set == CURRENT));
    }
    let source = Source {
        rel: &rel,
        hive: false,
    };
    policy::judge(sections.values(), source, out);
    let mut forbidden = stores::Forbidden::default();
    for section in sections.values() {
        stores::certificate(section, source, cx, &mut forbidden, out);
    }
    forbidden.report(source, out);
    Ok(())
}

/// Where the forbidden certificates stand in the text of an export, in rising
/// order. They are counted here, and no other reader is to list them. What is
/// commented out belongs to the key above it, commented out or not.
pub(super) fn forbidden_parts(text: &[u8]) -> Vec<Range<usize>> {
    let mut parts: Vec<Range<usize>> = Vec::new();
    let (mut at, mut inside, mut inside_comment) = (0usize, false, false);
    for line in text.split_inclusive(|byte| *byte == b'\n') {
        let (start, words) = (at, line.trim_ascii());
        at += line.len();
        let commented = words.starts_with(b";");
        let marks = words.iter().take_while(|b| b";\t ".contains(b)).count();
        let words = words.get(marks..).unwrap_or_default();
        if let Some(key) = words
            .strip_prefix(b"[")
            .and_then(|key| key.strip_suffix(b"]"))
        {
            let key = String::from_utf8_lossy(key);
            let place = way(&key).as_deref().and_then(place);
            inside_comment = place
                .is_some_and(|(place, names)| place.is_store() && stores::is_forbidden(&names));
            if !commented {
                inside = inside_comment;
            }
            continue;
        }
        if !(if commented { inside_comment } else { inside }) {
            continue;
        }
        match parts.last_mut().filter(|part| part.end == start) {
            Some(part) => part.end = at,
            None => parts.push(start..at),
        }
    }
    parts
}

/// The data of a value as an export writes it.
fn exported(value: &str) -> Data {
    if let Some(quoted) = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
        let mut text = Zeroizing::new(String::with_capacity(quoted.len()));
        let mut chars = quoted.chars();
        while let Some(c) = chars.next() {
            text.push(if c == '\\' {
                chars.next().unwrap_or(c)
            } else {
                c
            });
        }
        return Data::Text(text);
    }
    let Some((kind, digits)) = value.split_once(':') else {
        return Data::Other;
    };
    let kind = kind.trim().to_ascii_lowercase();
    if kind == "dword" {
        let number = (digits.len() == 8 && digits.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| u32::from_str_radix(digits, 16).ok())
            .flatten();
        return number.map_or(Data::Other, Data::Number);
    }
    let number = match kind.as_str() {
        "hex" => Some(3),
        _ => kind
            .strip_prefix("hex(")
            .and_then(|k| k.strip_suffix(')'))
            .and_then(|k| u32::from_str_radix(k, 16).ok()),
    };
    let Some(number) = number else {
        return Data::Other;
    };
    let mut bytes = Zeroizing::new(Vec::with_capacity(digits.len() / 3 + 1));
    for pair in digits.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        match u8::from_str_radix(pair, 16) {
            Ok(byte) if pair.len() == 2 => bytes.push(byte),
            _ => return Data::Other,
        }
    }
    Data::read(number, bytes)
}

#[cfg(test)]
mod tests {
    use crate::model::{AssetKind, Family};
    use crate::readers::network::{at, scan};
    const CONTROL: &str = r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control";
    const POLICY: &str =
        r"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002";

    #[test]
    fn an_enabled_null_cipher_has_tls_advice_and_unspecified_key_limits_stay_at_defaults() {
        let base = format!(r"{CONTROL}\SecurityProviders\SCHANNEL");
        let text = format!(
            r#"[{base}\Ciphers\NULL]
"Enabled"=dword:ffffffff
[{base}\KeyExchangeAlgorithms\ECDH]
"Enabled"=dword:ffffffff
"#
        );
        let found = scan("suite.reg", &text);
        assert!(found.assets.iter().any(|a| a
            .properties
            .get("schannel.minimumBits")
            .is_some_and(|v| v == "left to the default")));
        let mut inv = crate::model::Inventory::new(100);
        inv.absorb(found);
        inv.finish();
        crate::assess::assess(&mut inv);
        assert!(inv
            .findings
            .iter()
            .any(|f| f.rule == "weak/no-encryption" && f.advice.contains("TLS")));
    }

    #[test]
    fn unrelated_deleted_and_disabled_registry_keys_give_nothing() {
        let base = format!(r"{CONTROL}\SecurityProviders\SCHANNEL\Hashes\MD5");
        let text = format!(
            r#"[{base}]
"Enabled"=dword:00000001
"Enabled"=dword:00000000
[{base}x]
"Enabled"=dword:00000001
[-{base}x]
[HKEY_CURRENT_USER\FILLER\SCHANNEL\Hashes\MD5]
"Enabled"=dword:00000001
[{CONTROL}\Lsa]
"Functions"="FILLER"
"#
        );
        assert!(scan("tls.reg", &text).is_empty());
        assert!(scan(
            "other.txt",
            &format!("[{base}]\n\"Enabled\"=dword:00000001\n")
        )
        .is_empty());
        let damaged = scan("bad.reg", &format!("[{POLICY}]\n\"Functions\"=hex(7):ab\n"));
        assert!(damaged.assets.iter().any(|a| a
            .properties
            .contains_key("schannel.Functions.notRecognised")));
    }

    #[test]
    fn an_export_that_names_the_set_that_counts_gives_only_this_one() {
        let hash = |set: &str, name: &str| {
            let place = r"Control\SecurityProviders\SCHANNEL\Hashes";
            format!("[HKEY_LOCAL_MACHINE\\SYSTEM\\{set}\\{place}\\{name}]\n\"Enabled\"=dword:00000001\n")
        };
        let both = hash("ControlSet001", "MD5") + &hash("ControlSet002", "SHA");
        let select = |number: u32| {
            format!("[HKEY_LOCAL_MACHINE\\SYSTEM\\Select]\n\"Current\"=dword:{number:08x}\n")
        };
        let families = |text: &str| -> Vec<Family> {
            let found = scan("a.reg", text);
            let specs = found.assets.iter().filter_map(|a| a.spec());
            specs.map(|spec| spec.family).collect()
        };
        assert_eq!(families(&both), [Family::Md5, Family::Sha1]);
        assert_eq!(families(&(select(1) + &both)), [Family::Md5]);
        assert_eq!(families(&(both.clone() + &select(2))), [Family::Sha1]);
        // One that is not there, and the name that a running system has for it.
        assert_eq!(families(&(select(3) + &both)).len(), 2);
        let live = hash("CurrentControlSet", "MD5") + &hash("ControlSet002", "SHA");
        assert_eq!(families(&(select(1) + &live)), [Family::Md5]);
        assert_eq!(families(&(select(2) + &live)).len(), 2);
    }

    #[test]
    fn a_malformed_minimum_is_not_treated_as_a_default() {
        let base = format!(r"{CONTROL}\SecurityProviders\SCHANNEL");
        let text = format!(
            r#"[{base}\KeyExchangeAlgorithms\ECDH]
"ClientMinKeyBitLength"="FILLER"
[{base}\Ciphers\NULL]
"Enabled"=dword:00000000
"#
        );
        let found = scan("suite.reg", &text);
        assert!(found.assets.iter().any(|a| a
            .properties
            .contains_key("schannel.minimumBits.notRecognised")));
        assert!(!found
            .assets
            .iter()
            .any(|a| a.properties.contains_key("schannel.minimumBits")
                || a.properties.contains_key("protocol.noEncryption")));
    }

    #[test]
    fn schannel_preserves_endpoint_status_and_minimum_size() {
        let base = format!(r"{CONTROL}\SecurityProviders\SCHANNEL");
        let text = format!(
            r#"Windows Registry Editor Version 5.00
[{base}\Protocols\TLS 1.0\Client]
"Enabled"=dword:ffffffff
"DisabledByDefault"=dword:00000000
[{base}\Protocols\TLS 1.0\Server]
"Enabled"=dword:00000000
[{base}\Protocols\TLS 1.2\Server]
"DisabledByDefault"=dword:00000001
[{base}\Ciphers\RC4 40/128]
"Enabled"=dword:00000001
[{base}\Hashes\MD5]
"Enabled"=dword:00000001
[{base}\KeyExchangeAlgorithms\Diffie-Hellman]
"ClientMinKeyBitLength"=dword:00000800
"ServerMinKeyBitLength"=dword:00000400
"Enabled"=dword:00000001
[{base}\Protocols\TLS 1.3\Server]
"DisabledByDefault"=dword:00000000
"#
        );
        let found = scan("tls.reg", &text);
        assert!(at(&found, 10, Family::Rc4));
        assert!(at(&found, 12, Family::Md5));
        assert!(at(&found, 16, Family::Dh));
        let prop = |k: &str, v: &str| {
            found
                .assets
                .iter()
                .any(|a| a.properties.get(k).is_some_and(|s| s == v))
        };
        assert!(prop("schannel.minimumBits", "1024"));
        assert!(prop("schannel.endpoint", "Client"));
        assert!(prop("schannel.enabled", "left to the default"));
        assert_eq!(
            found
                .assets
                .iter()
                .filter(|a| a.properties.contains_key("protocol.weakVersion"))
                .count(),
            1
        );
        // TLS 1.0 for the client, TLS 1.3 for the server, and TLS 1.2 for the
        // server, which is off by default and not off.
        assert_eq!(
            found
                .assets
                .iter()
                .filter(|a| a.properties.contains_key("schannel.endpoint"))
                .count(),
            3
        );
    }

    #[test]
    fn utf16_registry_and_suites_keep_order_and_local_policy() {
        use crate::{
            fsio::FileView,
            limits::Limits,
            readers::{read_file, Ctx},
        };
        let names = ["TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256"];
        let list = format!("{}\0{}\0\0", names[0], names[1]);
        let hex: Vec<_> = list
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .map(|b| format!("{b:02x}"))
            .collect();
        for value in [
            format!("\"{}\"", names.join(",")),
            format!(
                "hex(7):{},\\\r\n  {}",
                hex[..10].join(","),
                hex[10..].join(",")
            ),
        ] {
            let text=format!("[{POLICY}]\r\n\"Functions\"={value}\r\n[{CONTROL}\\Lsa]\r\n\"LmCompatibilityLevel\"=dword:00000005\r\n\"NoLMHash\"=dword:00000001\r\n");
            let bytes = std::iter::once(0xfeff)
                .chain(text.encode_utf16())
                .flat_map(u16::to_le_bytes)
                .collect();
            let limits = Limits::default();
            let mut view = FileView::from_bytes("local.reg", bytes, &limits);
            let (found, error) = read_file(
                &mut view,
                &Ctx {
                    limits: &limits,
                    now_unix: 1_800_000_000,
                },
            );
            assert!(error.is_none() && !found.partly_read);
            let suites: Vec<_> = found
                .assets
                .iter()
                .filter_map(|a| match &a.kind {
                    AssetKind::Protocol(p) => Some(&p.cipher_suites),
                    _ => None,
                })
                .flatten()
                .filter_map(|s| s.name.as_deref())
                .collect();
            assert_eq!(suites, names);
            for (key, value) in [("lsa.LmCompatibilityLevel", "5"), ("lsa.NoLMHash", "1")] {
                assert!(found
                    .assets
                    .iter()
                    .any(|a| a.properties.get(key).is_some_and(|v| v == value)));
            }
            assert!(found
                .assets
                .iter()
                .flat_map(|a| &a.occurrences)
                .all(|o| o.location == "local.reg" && o.line.is_some()));
        }
    }
}
