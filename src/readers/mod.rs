//! Readers: one per family of formats.
//!
//! A reader gets one file and adds what it finds to a [`Found`]. It decides
//! for itself, from the file's name and first bytes, whether the file is one
//! of its formats, and returns at once when it is not. A reader never opens
//! another file, never follows a reference out of the file, and records
//! content it cannot parse as "not read" instead of guessing.

pub mod age;
pub(crate) mod apk;
pub mod byname;
pub mod capture;
mod certfiles;
mod cisco;
pub mod cms;
pub mod code;
pub mod conftext;
pub mod containers;
pub(crate) mod cose;
pub mod deep;
pub mod derfile;
pub mod dnssec;
pub mod embedded;
pub mod ethereum;
mod forbidden;
pub mod gnupg;
pub mod hashsig;
pub mod ipsec;
pub mod jose;
pub mod kerberos;
pub(crate) mod keylists;
pub mod keys;
pub mod keystore;
mod legacy;
pub(crate) use legacy::{sap, sequoia, stash as stored_password};
#[cfg(test)]
mod device_checks;
pub mod libpolicy;
pub(crate) mod network;
mod ocsp;
pub mod oldkeys;
pub mod openpgp;
pub mod packages;
pub mod pemfile;
mod places;
pub mod program;
pub mod pwhash;
mod services;
mod signify;
mod snmp;
pub mod ssh;
pub mod sshconf;
mod times;
pub mod tlsconf;
pub(crate) mod tlsoff;
pub mod tools;
pub mod uefi;
pub(crate) mod unread;
pub mod vault;
mod wifi;
pub(crate) mod winreg;
pub mod wireguard;
mod withheld;
pub mod x509;
mod xmlalg;
mod zeros;

use crate::archive;
use crate::error::Result;
use crate::fsio::FileView;
use crate::limits::Limits;
use crate::model::{Asset, AssetKind, Basis, Found};
use crate::parse::memory;
use crate::parse::pem::find;

/// What a reader is given besides the file.
#[derive(Debug, Clone, Copy)]
pub struct Ctx<'a> {
    /// The bounds of the scan
    pub limits: &'a Limits,
    /// The time of the scan in seconds since 1970, used to tell an expired
    /// certificate from a valid one
    pub now_unix: i64,
}

/// One reader.
pub struct ReaderDef {
    /// A short stable name
    pub id: &'static str,
    /// What it looks for, in one sentence
    pub about: &'static str,
    /// The reader itself
    pub read: fn(&mut FileView, &Ctx<'_>, &mut Found) -> Result<()>,
}

/// Every reader, in the order they run.
pub static READERS: &[ReaderDef] = &[
    ReaderDef {
        id: "key-lists",
        about: keylists::ABOUT,
        read: keylists::read,
    },
    ReaderDef {
        id: "cloud-settings",
        about: "Kubernetes ingress settings, cert-manager Certificate privateKey requests, Terraform .tf ssl_policy and key sizes, and the security policies of AWS for load balancers and CloudFront in Terraform, CloudFormation and Kubernetes annotations",
        read: services::cloud::read,
    },
    ReaderDef {
        id: "stores-settings",
        about: "TLS in Kafka, Elasticsearch, MongoDB, RabbitMQ, Cassandra and IBM MQ channels",
        read: services::stores::read,
    },
    ReaderDef {
        id: "dotnet-settings",
        about: "Microsoft web.config and machine.config machineKey algorithm choices and sslProtocols",
        read: services::dotnet::read,
    },
    ReaderDef {
        id: "java-settings",
        about: "Tomcat server.xml, Spring Boot application.properties and application.yml, JVM options, WildFly, WebLogic, WebSphere and Jetty TLS",
        read: services::java::read,
    },
    ReaderDef {
        id: "database-addresses",
        about: services::addresses::ABOUT,
        read: services::addresses::read,
    },
    ReaderDef {
        id: "directory-settings",
        about: services::directory::ABOUT,
        read: services::directory::read,
    },
    ReaderDef {
        id: "system-settings",
        about: services::system::ABOUT,
        read: services::system::read,
    },
    ReaderDef {
        id: "xml-algorithms",
        about: xmlalg::ABOUT,
        read: xmlalg::read,
    },
    ReaderDef {
        id: "tls-by-program",
        about: services::programs::ABOUT,
        read: services::programs::read,
    },
    ReaderDef {
        id: "firewall-settings",
        about: services::firewalls::ABOUT,
        read: services::firewalls::read,
    },
    ReaderDef {
        id: "password-settings",
        about: services::passwords::ABOUT,
        read: services::passwords::read,
    },
    ReaderDef {
        id: "legacy-settings",
        about: legacy::ABOUT,
        read: legacy::read,
    },
    ReaderDef {
        id: "snmp-settings",
        about: snmp::ABOUT,
        read: snmp::read,
    },
    ReaderDef {
        id: "wifi-settings",
        about: wifi::ABOUT,
        read: wifi::read,
    },
    ReaderDef {
        id: "windows-registry",
        about: winreg::ABOUT,
        read: winreg::read,
    },
    ReaderDef {
        id: "cisco-settings",
        about: cisco::ABOUT,
        read: cisco::read,
    },
    ReaderDef {
        id: "pem",
        about: pemfile::ABOUT,
        read: pemfile::read,
    },
    ReaderDef {
        id: "keystore",
        about: keystore::ABOUT,
        read: keystore::read,
    },
    ReaderDef {
        id: "cms",
        about: cms::ABOUT,
        read: cms::read,
    },
    ReaderDef {
        id: "der",
        about: derfile::ABOUT,
        read: derfile::read,
    },
    ReaderDef {
        id: "ssh",
        about: ssh::ABOUT,
        read: ssh::read,
    },
    ReaderDef {
        id: "old-keys",
        about: oldkeys::ABOUT,
        read: oldkeys::read,
    },
    ReaderDef {
        id: "openpgp",
        about: openpgp::ABOUT,
        read: openpgp::read,
    },
    ReaderDef {
        id: "gnupg",
        about: gnupg::ABOUT,
        read: gnupg::read,
    },
    ReaderDef {
        id: "age",
        about: age::ABOUT,
        read: age::read,
    },
    ReaderDef {
        id: "jose",
        about: jose::ABOUT,
        read: jose::read,
    },
    ReaderDef {
        id: "ethereum",
        about: ethereum::ABOUT,
        read: ethereum::read,
    },
    ReaderDef {
        id: "tls-settings",
        about: tlsconf::ABOUT,
        read: tlsconf::read,
    },
    ReaderDef {
        id: "tool-settings",
        about: tools::ABOUT,
        read: tools::read,
    },
    ReaderDef {
        id: "ssh-settings",
        about: sshconf::ABOUT,
        read: sshconf::read,
    },
    ReaderDef {
        id: "ipsec-settings",
        about: ipsec::ABOUT,
        read: ipsec::read,
    },
    ReaderDef {
        id: "wireguard",
        about: wireguard::ABOUT,
        read: wireguard::read,
    },
    ReaderDef {
        id: "kerberos",
        about: kerberos::ABOUT,
        read: kerberos::read,
    },
    ReaderDef {
        id: "dnssec",
        about: dnssec::ABOUT,
        read: dnssec::read,
    },
    ReaderDef {
        id: "password-hashes",
        about: pwhash::ABOUT,
        read: pwhash::read,
    },
    ReaderDef {
        id: "password-encrypted",
        about: vault::ABOUT,
        read: vault::read,
    },
    ReaderDef {
        id: "embedded-pem",
        about: embedded::ABOUT,
        read: embedded::read,
    },
    ReaderDef {
        id: "apk-signatures",
        about: apk::ABOUT,
        read: apk::read,
    },
    ReaderDef {
        id: "containers",
        about: containers::ABOUT,
        read: containers::read,
    },
    ReaderDef {
        id: "tls-library-policy",
        about: libpolicy::ABOUT,
        read: libpolicy::read,
    },
    ReaderDef {
        id: "uefi-signature-lists",
        about: uefi::ABOUT,
        read: uefi::read,
    },
    // The next two look only at files in which no reader above found
    // anything.
    ReaderDef {
        id: "deep",
        about: deep::ABOUT,
        read: deep::read,
    },
    ReaderDef {
        id: "named-only",
        about: byname::ABOUT,
        read: byname::read,
    },
    // The tables of a program are read whatever the others found, and after
    // them, so that a name in them takes nothing from the two above.
    ReaderDef {
        id: "network-scans",
        about: services::scanners::ABOUT,
        read: services::scanners::read,
    },
    ReaderDef {
        id: "network-captures",
        about: capture::ABOUT,
        read: capture::read,
    },
    ReaderDef {
        id: "programs",
        about: program::ABOUT,
        read: program::read,
    },
    // Program code is read whatever the others found, and after them, so
    // that a call in it takes nothing from the two above.
    ReaderDef {
        id: "program-code",
        about: code::ABOUT,
        read: code::read,
    },
    // The last one: it names the settings that none of the others read.
    ReaderDef {
        id: "not-understood",
        about: unread::ABOUT,
        read: unread::read,
    },
    // Behind it: a library that a file names takes nothing from the settings
    // in the same file.
    ReaderDef {
        id: "packages",
        about: packages::ABOUT,
        read: packages::read,
    },
];

/// The byte order of text in UTF-16.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Utf16 {
    /// The low byte first, as Windows writes it
    Little,
    /// The high byte first
    Big,
}

impl Utf16 {
    fn name(self) -> &'static str {
        match self {
            Self::Little => "UTF-16LE",
            Self::Big => "UTF-16BE",
        }
    }
}

/// Whether a file is text in UTF-16, by its first bytes, and where the text
/// starts.
///
/// A byte order mark says so (`FF FE` or `FE FF`; `FF FE 00 00` is UTF-32
/// and is not read). With no mark, the file is taken for UTF-16 when its
/// first bytes are plain characters with a zero byte beside each: that is
/// what a PEM key, a certificate or a settings file looks like in UTF-16,
/// and nothing else this tool reads starts that way.
fn utf16_text(head: &[u8]) -> Option<(Utf16, usize)> {
    if head.starts_with(&[0xFF, 0xFE]) {
        if matches!(head.get(2..4), Some([0, 0])) {
            return None;
        }
        return Some((Utf16::Little, 2));
    }
    if head.starts_with(&[0xFE, 0xFF]) {
        return Some((Utf16::Big, 2));
    }
    // No mark: the first characters decide, up to 32 of them and at least 8.
    let sample = head.get(..head.len().min(64))?;
    if sample.len() < 16 {
        return None;
    }
    let plain = |b: u8| b.is_ascii_graphic() || b.is_ascii_whitespace();
    let pairs = sample.as_chunks::<2>().0;
    let little = pairs.iter().all(|p| matches!(p, [c, 0] if plain(*c)));
    let big = pairs.iter().all(|p| matches!(p, [0, c] if plain(*c)));
    match (little, big) {
        (true, false) => Some((Utf16::Little, 0)),
        (false, true) => Some((Utf16::Big, 0)),
        _ => None,
    }
}

/// The characters of EBCDIC code page 037, each by its number in Latin-1, all
/// of which this page holds. Written by the codec of Python;
/// `scripts/interop-check.sh` compares both pages with `iconv`.
#[rustfmt::skip]
const CODE_PAGE_037: [u8; 256] = [
    0x00, 0x01, 0x02, 0x03, 0x9C, 0x09, 0x86, 0x7F, 0x97, 0x8D, 0x8E, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
    0x10, 0x11, 0x12, 0x13, 0x9D, 0x85, 0x08, 0x87, 0x18, 0x19, 0x92, 0x8F, 0x1C, 0x1D, 0x1E, 0x1F,
    0x80, 0x81, 0x82, 0x83, 0x84, 0x0A, 0x17, 0x1B, 0x88, 0x89, 0x8A, 0x8B, 0x8C, 0x05, 0x06, 0x07,
    0x90, 0x91, 0x16, 0x93, 0x94, 0x95, 0x96, 0x04, 0x98, 0x99, 0x9A, 0x9B, 0x14, 0x15, 0x9E, 0x1A,
    0x20, 0xA0, 0xE2, 0xE4, 0xE0, 0xE1, 0xE3, 0xE5, 0xE7, 0xF1, 0xA2, 0x2E, 0x3C, 0x28, 0x2B, 0x7C,
    0x26, 0xE9, 0xEA, 0xEB, 0xE8, 0xED, 0xEE, 0xEF, 0xEC, 0xDF, 0x21, 0x24, 0x2A, 0x29, 0x3B, 0xAC,
    0x2D, 0x2F, 0xC2, 0xC4, 0xC0, 0xC1, 0xC3, 0xC5, 0xC7, 0xD1, 0xA6, 0x2C, 0x25, 0x5F, 0x3E, 0x3F,
    0xF8, 0xC9, 0xCA, 0xCB, 0xC8, 0xCD, 0xCE, 0xCF, 0xCC, 0x60, 0x3A, 0x23, 0x40, 0x27, 0x3D, 0x22,
    0xD8, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0xAB, 0xBB, 0xF0, 0xFD, 0xFE, 0xB1,
    0xB0, 0x6A, 0x6B, 0x6C, 0x6D, 0x6E, 0x6F, 0x70, 0x71, 0x72, 0xAA, 0xBA, 0xE6, 0xB8, 0xC6, 0xA4,
    0xB5, 0x7E, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7A, 0xA1, 0xBF, 0xD0, 0xDD, 0xDE, 0xAE,
    0x5E, 0xA3, 0xA5, 0xB7, 0xA9, 0xA7, 0xB6, 0xBC, 0xBD, 0xBE, 0x5B, 0x5D, 0xAF, 0xA8, 0xB4, 0xD7,
    0x7B, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0xAD, 0xF4, 0xF6, 0xF2, 0xF3, 0xF5,
    0x7D, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E, 0x4F, 0x50, 0x51, 0x52, 0xB9, 0xFB, 0xFC, 0xF9, 0xFA, 0xFF,
    0x5C, 0xF7, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5A, 0xB2, 0xD4, 0xD6, 0xD2, 0xD3, 0xD5,
    0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0xB3, 0xDB, 0xDC, 0xD9, 0xDA, 0x9F,
];

/// The bytes that stand for another character in code page 1047, the one of
/// z/OS UNIX: `^`, `[`, the not sign, a capital Y with an accent, the
/// diaeresis and `]`.
const IN_1047: [(u8, u8); 6] = [
    (0x5F, b'^'),
    (0xAD, b'['),
    (0xB0, 0xAC),
    (0xBA, 0xDD),
    (0xBB, 0xA8),
    (0xBD, b']'),
];

/// A character of EBCDIC, by its number in Latin-1.
fn from_ebcdic(byte: u8, page_1047: bool) -> u8 {
    let other = IN_1047
        .iter()
        .find(|(b, _)| page_1047 && *b == byte)
        .map(|(_, c)| *c);
    other.unwrap_or_else(|| {
        CODE_PAGE_037
            .get(usize::from(byte))
            .copied()
            .unwrap_or(b'?')
    })
}

/// A text in EBCDIC, the encoding of IBM mainframes and of IBM i.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Ebcdic {
    /// The code page is 1047 and not 037
    page_1047: bool,
    /// The brackets in the text say which page it is. A text without them is
    /// the same in both, but for `^` and the not sign.
    page_known: bool,
    /// The lines are records of 80 characters with nothing between them, as
    /// in a data set of a mainframe
    records: bool,
}

/// The length of a line in a data set of a mainframe, once the length of a
/// punched card.
const RECORD: usize = 80;

/// The end of a line on z/OS ("new line"). IBM i writes a line feed.
const NEW_LINE: u8 = 0x15;
const LINE_FEED: u8 = 0x25;

/// Whether bytes are text in EBCDIC: no control character but those of a
/// text, and nine of ten characters in ASCII.
///
/// Nothing else that is read here looks like that. The space, the digits and
/// the line ends of ASCII, and with them every text in an encoding that
/// contains ASCII, are control characters of EBCDIC. Of bytes drawn at random
/// a quarter are control characters, and half of the others are outside ASCII.
/// `data` is the file or its first part, `size` the size of the file.
fn ebcdic_text(data: &[u8], size: u64) -> Option<Ebcdic> {
    const LEAST: usize = 16;
    let sample = data.get(..data.len().min(8192)).unwrap_or(data);
    if sample.len() < LEAST || crate::parse::looks_like_text(sample) {
        return None;
    }
    let mut outside_ascii = 0usize;
    for byte in sample {
        match (*byte, from_ebcdic(*byte, true)) {
            (NEW_LINE | LINE_FEED, _) | (_, b'\t' | b'\r' | 0x0C | b' '..=b'~') => {}
            (_, 0xA0..=0xFF) => outside_ascii += 1,
            _ => return None,
        }
    }
    if outside_ascii * 10 > sample.len() {
        return None;
    }
    let count = |signs: [u8; 2]| data.iter().filter(|b| signs.contains(b)).count();
    // Where each page has `[` and `]`.
    let (page_1047, page_037) = (count([0xAD, 0xBD]), count([0xBA, 0xBB]));
    Some(Ebcdic {
        page_1047: page_1047 >= page_037,
        page_known: page_1047 != page_037,
        records: size >= RECORD as u64
            && size.is_multiple_of(RECORD as u64)
            && count([NEW_LINE, LINE_FEED]) == 0,
    })
}

/// How a file holds its text, when not as plain UTF-8 with line feeds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TextForm {
    /// UTF-16, with the number of bytes of its byte order mark
    Utf16(Utf16, usize),
    Utf32(bool),
    Ebcdic(Ebcdic),
    NonUtf8,
    InteriorMark,
    /// UTF-8 behind a byte order mark
    MarkedUtf8,
    /// UTF-8 in which some line ends in a carriage return alone
    CarriageReturns,
}

impl TextForm {
    /// The words for the property `file.encoding`, given whether some line
    /// of the text ended in a carriage return alone.
    fn name(self, returns: bool) -> String {
        let encoding = match self {
            Self::Utf16(order, _) => order.name(),
            Self::MarkedUtf8 => "UTF-8 with a byte order mark",
            Self::Utf32(true) => "UTF-32LE",
            Self::Utf32(false) => "UTF-32BE",
            Self::Ebcdic(text) if !text.page_known => "EBCDIC",
            Self::Ebcdic(text) if text.page_1047 => "EBCDIC, code page 1047",
            Self::Ebcdic(_) => "EBCDIC, code page 037",
            Self::NonUtf8 => "not UTF-8; the bytes that could not be decoded were replaced",
            Self::InteriorMark => "UTF-8 with interior byte order marks",
            Self::CarriageReturns => "UTF-8",
        };
        if returns {
            format!("{encoding}, with lines that end in a carriage return alone")
        } else {
            encoding.to_string()
        }
    }

    /// The text in UTF-8 with line feeds, and whether some line ended in a
    /// carriage return alone. The text is decoded first; then every line
    /// end is made a line feed in one pass, in place.
    fn plain(self, data: &[u8]) -> (Vec<u8>, bool) {
        let mut text = match self {
            Self::Utf16(order, start) => utf16_to_utf8(data.get(start..).unwrap_or(&[]), order),
            Self::MarkedUtf8 => data.get(3..).unwrap_or(&[]).to_vec(),
            Self::CarriageReturns | Self::InteriorMark => data.to_vec(),
            Self::Ebcdic(form) => {
                // A character becomes at most two bytes, and a record gets a
                // line feed: reserved once, so that no copy is left behind.
                let mut text = String::with_capacity(
                    data.len()
                        .saturating_mul(2)
                        .saturating_add(data.len() / RECORD + 1),
                );
                let line = if form.records {
                    RECORD
                } else {
                    data.len().max(1)
                };
                for record in data.chunks(line) {
                    for byte in record {
                        text.push(match *byte {
                            NEW_LINE | LINE_FEED => '\n',
                            byte => char::from(from_ebcdic(byte, form.page_1047)),
                        });
                    }
                    if form.records {
                        // Spaces fill the record up behind its line.
                        text.truncate(text.trim_end_matches(' ').len());
                        text.push('\n');
                    }
                }
                text.into_bytes()
            }
            Self::NonUtf8 => {
                // One byte becomes at most the three of the replacement
                // character: reserved once, so that no copy is left behind.
                let mut text = String::with_capacity(data.len().saturating_mul(3));
                for chunk in data.utf8_chunks() {
                    text.push_str(chunk.valid());
                    if !chunk.invalid().is_empty() {
                        text.push(char::REPLACEMENT_CHARACTER);
                    }
                }
                text.into_bytes()
            }
            Self::Utf32(little) => {
                let mut text = String::with_capacity(data.len());
                for group in data.get(4..).unwrap_or_default().chunks(4) {
                    let ch = <[u8; 4]>::try_from(group).ok().and_then(|b| {
                        char::from_u32(if little {
                            u32::from_le_bytes(b)
                        } else {
                            u32::from_be_bytes(b)
                        })
                    });
                    text.push(ch.unwrap_or(char::REPLACEMENT_CHARACTER));
                }
                text.into_bytes()
            }
        };
        let returns = line_feeds(&mut text);
        // Strip a mark only in the indentation of a line, never in a word.
        let mut to = 0;
        let mut from = 0;
        let mut indent = true;
        while let Some(&b) = text.get(from) {
            if indent && text.get(from..from + 3) == Some(b"\xef\xbb\xbf") {
                from += 3;
                continue;
            }
            indent = b == b'\n' || (indent && matches!(b, b' ' | b'\t'));
            text.copy_within(from..=from, to);
            to += 1;
            from += 1;
        }
        text.truncate(to);
        (text, returns)
    }
}

/// Whether some line of a text ends in a carriage return alone (one that no
/// line feed follows). A carriage return as the very last byte counts only
/// when the text is the whole file (`whole`): in the first part of a longer
/// file, a line feed may follow it.
fn lone_return(text: &[u8], whole: bool) -> bool {
    let mut rest = text;
    while let Some(at) = rest.iter().position(|b| *b == b'\r') {
        match rest.get(at + 1) {
            Some(b'\n') => {}
            Some(_) => return true,
            None => return whole,
        }
        // Always forward: past the carriage return just looked at.
        rest = rest.get(at + 1..).unwrap_or(&[]);
    }
    false
}

/// Make every line end a line feed, in place: a carriage return and a line
/// feed become one line feed, and a carriage return alone becomes a line
/// feed. Each line end stays one line end, so the lines keep their numbers.
/// The text never grows, so no copy of it is made. Returns whether a
/// carriage return alone was found.
fn line_feeds(text: &mut Vec<u8>) -> bool {
    if !text.contains(&b'\r') {
        return false;
    }
    let mut alone = false;
    let mut kept = 0;
    for at in 0..text.len() {
        let byte = text.get(at).copied().unwrap_or(b'\n');
        let out = if byte == b'\r' {
            if text.get(at + 1) == Some(&b'\n') {
                continue;
            }
            alone = true;
            b'\n'
        } else {
            byte
        };
        if let Some(slot) = text.get_mut(kept) {
            *slot = out;
        }
        kept += 1;
    }
    text.truncate(kept);
    alone
}

/// Whether a file is text in a form that the readers of text do not take as
/// it is, judged by its first bytes.
///
/// Only text is turned into another form. A file that merely starts like
/// one of these (firmware that begins with `FF FE`, an encrypted file) is
/// not text once decoded, and goes to the readers as it is: a binary file
/// is never hidden from the readers of binary formats.
fn text_form(head: &[u8]) -> Option<TextForm> {
    // Nearly any two bytes are a character of UTF-16. The BEGIN line of a key
    // with one byte for each letter says that the first two bytes are no mark.
    // OpenSSL passes over a line of odd bytes and reads the key.
    let plain_key = crate::parse::pem::may_contain(head);
    if let Some((order, start)) = utf16_text(head).filter(|_| !plain_key) {
        // What the first part decodes to has to be text: every unit a
        // character, and no control characters.
        let sample = head.get(start..head.len().min(start + 4096)).unwrap_or(&[]);
        let even = sample.get(..sample.len() / 2 * 2).unwrap_or(&[]);
        let decoded = utf16_to_utf8(even, order);
        let text = std::str::from_utf8(&decoded).ok()?;
        if text.is_empty()
            || text.contains(char::REPLACEMENT_CHARACTER)
            || !crate::parse::looks_like_text(&decoded)
        {
            return None;
        }
        return Some(TextForm::Utf16(order, start));
    }
    if let Some(rest) = head.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return (!rest.is_empty() && crate::parse::looks_like_text(rest))
            .then_some(TextForm::MarkedUtf8);
    }
    if lone_return(head, false) && crate::parse::looks_like_text(head) {
        return Some(TextForm::CarriageReturns);
    }
    ebcdic_text(head, head.len() as u64).map(TextForm::Ebcdic)
}

/// The text of a file in UTF-16, as UTF-8. A unit that is no character
/// becomes the replacement character. The buffer is reserved once, so that
/// no copy of the content is left behind by its growth.
fn utf16_to_utf8(data: &[u8], order: Utf16) -> Vec<u8> {
    let units = data.as_chunks::<2>().0.iter().map(|pair| match order {
        Utf16::Little => u16::from_le_bytes(*pair),
        Utf16::Big => u16::from_be_bytes(*pair),
    });
    // One unit of two bytes becomes at most three bytes of UTF-8.
    let mut text = String::with_capacity(data.len() / 2 * 3 + 4);
    for decoded in char::decode_utf16(units) {
        text.push(decoded.unwrap_or(char::REPLACEMENT_CHARACTER));
    }
    text.into_bytes()
}

fn marked_utf32(data: &[u8]) -> Option<TextForm> {
    match data.get(..4)? {
        [255, 254, 0, 0] => Some(TextForm::Utf32(true)),
        [0, 0, 254, 255] => Some(TextForm::Utf32(false)),
        _ => None,
    }
}

/// The text of an ignore file. Its patterns are instructions, so none is ever
/// guessed: a pattern with a byte that cannot be decoded is an error, given as
/// the number of its line. In a comment such a byte changes nothing.
pub(crate) fn ignore_text(data: &[u8]) -> std::result::Result<String, String> {
    let form = marked_utf32(data)
        .or_else(|| utf16_text(data).map(|(order, start)| TextForm::Utf16(order, start)))
        .unwrap_or(TextForm::NonUtf8);
    if matches!(form, TextForm::Utf16(..)) && !data.len().is_multiple_of(2) {
        return Err("the file is cut off inside a character".to_string());
    }
    let text = String::from_utf8(form.plain(data).0).map_err(|e| e.to_string())?;
    if text.contains('\0') {
        return Err("the file is not text".to_string());
    }
    let undecoded = text.lines().position(|line| {
        line.contains(char::REPLACEMENT_CHARACTER) && !line.trim_start().starts_with('#')
    });
    match undecoded {
        Some(index) => Err(format!("line {}: the pattern is not UTF-8", index + 1)),
        None => Ok(text),
    }
}

/// Whether a file is text in one of the old encodings with one byte for a
/// character (Latin-1, a code page of Windows): lines, no zero byte, no
/// control character, and at most half of it outside ASCII. A file that
/// starts outside ASCII is left to the readers of binary formats.
fn code_page_text(data: &[u8]) -> bool {
    let control = |b: &u8| (*b < 0x20 && !b"\t\n\r\x0C\x1B".contains(b)) || *b == 0x7F;
    let high = data.iter().filter(|b| !b.is_ascii()).count();
    data.first().is_some_and(u8::is_ascii)
        && data.contains(&b'\n')
        && !data.iter().any(control)
        && high * 2 <= data.len()
}

/// Whether a file that is no text by its bytes holds the marker of a key or a
/// certificate all the same. OpenSSL looks for the marker and passes over what
/// stands in front of it, whatever bytes that is.
fn has_a_marker(data: &[u8]) -> bool {
    !data.contains(&0) && find(data, b"-----BEGIN ").is_some()
}

/// Whether the start of a file is read as text, in one encoding or another.
pub(crate) fn is_text(head: &[u8]) -> bool {
    crate::parse::looks_like_text(head)
        || marked_utf32(head).is_some()
        || text_form(head).is_some()
        || code_page_text(first(head))
        || has_a_marker(head)
}

/// The part of a file by which its form is first judged.
fn first(head: &[u8]) -> &[u8] {
    head.get(..head.len().min(8192)).unwrap_or(head)
}

/// These file names identify a reader even when the bytes are undecodable.
fn settings(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "running-config"
            | "startup-config"
            | "ingress.yaml"
            | "ingress.yml"
            | "certificate.yaml"
            | "certificate.yml"
            | "server.properties"
            | "elasticsearch.yml"
            | "mongod.conf"
            | "rabbitmq.conf"
            | "cassandra.yaml"
            | "web.config"
            | "machine.config"
            | "server.xml"
            | "application.properties"
            | "application.yml"
            | "application.yaml"
            | "standalone.xml"
            | "security.xml"
            | "jetty-ssl.xml"
            | "snmp.conf"
            | "snmpd.conf"
            | "snmptrapd.conf"
            | "junos.conf"
            | "juniper.conf"
            | "racoon.conf"
            | "sqlnet.ora"
            | "listener.ora"
            | "cman.ora"
            | "slapd.conf"
            | "ldap.conf"
            | "named.conf"
            | "rndc.conf"
            | "rndc.key"
            | "sendmail.cf"
            | "sendmail.mc"
            | "submit.cf"
            | "submit.mc"
            | "exim.conf"
            | "exim4.conf"
            | "imapd.conf"
            | "login.defs"
            | "pg_hba.conf"
            | "smbpasswd"
            | "smb.conf"
            | "ntp.keys"
            | "ntpkeys"
            | "chrony.keys"
            | "wpa_supplicant.conf"
            | "hostapd.conf"
            | "nginx.conf"
            | "httpd.conf"
            | "apache2.conf"
            | "haproxy.cfg"
            | "openssl.cnf"
            | "ssh_config"
            | "sshd_config"
            | "authorized_keys"
            | "known_hosts"
            | "krb5.conf"
            | "ipsec.conf"
            | "swanctl.conf"
            | "shadow"
            | "htpasswd"
            | ".htpasswd"
            | "jwks.json"
            | "gnutls.config"
            | "nss.config"
            | "redis.conf"
            | "postgresql.conf"
            | "main.cf"
            | "dovecot.conf"
            | "caddyfile"
            | "caddy.json"
            | "java.security"
    ) || lower.ends_with(".nmconnection")
        || (lower.starts_with("wg") && lower.ends_with(".conf"))
        || matches!(
            lower.rsplit_once('.'),
            Some((
                _,
                "reg" | "zone" | "ovpn" | "jwk" | "jwks" | "ppk" | "pem" | "pub"
            ))
        )
}

/// The readers of settings, by their short names. A setting in a document, in
/// program code or in a script is told of there: nothing says that it is in
/// force anywhere.
const OF_SETTINGS: &[&str] = &[
    "cloud-settings",
    "stores-settings",
    "dotnet-settings",
    "java-settings",
    "database-addresses",
    "directory-settings",
    "system-settings",
    "tls-by-program",
    "firewall-settings",
    "password-settings",
    "legacy-settings",
    "snmp-settings",
    "wifi-settings",
    "windows-registry",
    "cisco-settings",
    "tls-settings",
    "tool-settings",
    "ssh-settings",
    "ipsec-settings",
    "wireguard",
    "kerberos",
    "tls-library-policy",
];

/// The readers that take from a script only what a command in it is started
/// with. `java -Dhttps.protocols=TLSv1 -jar app.jar` in a start script is the
/// place where a server in Java gets that setting, as a file of settings is
/// for another one.
const OF_START_SCRIPTS: &[&str] = &["java-settings"];

/// Those of them that take single lines, in a file of any name.
const OF_LINES: &[&str] = &[
    "tls-settings",
    "ssh-settings",
    "ipsec-settings",
    "wireguard",
    "kerberos",
];

/// Whether a line of settings in this file is told of, for the readers that
/// take single lines wherever they stand. A `.txt` file is a text to them; to
/// the readers of a whole configuration it may be the saved one of a device.
fn told_in_a_text(view: &FileView) -> bool {
    matches!(view.ext(), "txt" | "text" | "log")
        || unread::tells_of_settings(view.rel(), view.head())
}

/// Properties by which an entry for settings says something of its own, with
/// no algorithm that it names.
const SAYS_SOMETHING: &[&str] = &[
    "protocol.weakVersion",
    "protocol.noEncryption",
    "kerberos.weakCryptoAllowed",
];

/// Make what the readers of settings added since `before` a mention: the
/// settings and their algorithms, not a key beside them, which is one
/// wherever it stands. Settings in which no name was understood are words of
/// a text, and are left out.
fn only_told(found: &mut Found, before: usize) {
    let words = |asset: &Asset| {
        matches!(asset.kind, AssetKind::Protocol(_))
            && asset.references().is_empty()
            && asset
                .properties
                .keys()
                .any(|name| name.ends_with(".notRecognised"))
            && !asset
                .properties
                .keys()
                .any(|name| SAYS_SOMETHING.contains(&name.as_str()))
    };
    let mut index = 0;
    found.assets.retain(|asset| {
        index += 1;
        index <= before || !words(asset)
    });
    for asset in found.assets.iter_mut().skip(before) {
        let setting = matches!(asset.kind, AssetKind::Protocol(_) | AssetKind::Algorithm(_));
        if (setting || keylists::is_planned(asset))
            && matches!(asset.basis, Basis::Read | Basis::FamilyOnly)
        {
            asset.basis = Basis::Mentioned;
        }
    }
}

/// The readers that take an archive of `ar` as a whole: a static library is
/// one. Texts in such an archive are no single text, and are read file by
/// file where archives are opened.
const OF_LIBRARIES: &[&str] = &["deep", "programs"];

fn run_readers(view: &mut FileView, cx: &Ctx<'_>) -> (Found, Option<crate::error::Error>) {
    let mut found = Found::new();
    let mut first_error = None;
    let mut told: Option<bool> = None;
    let mut parts = Vec::new();
    let library = archive::is_ar(view.head());
    for reader in READERS {
        if library && !OF_LIBRARIES.contains(&reader.id) {
            continue;
        }
        let before = found.assets.len();
        if let Err(e) = (reader.read)(view, cx, &mut found) {
            if first_error.is_none() {
                first_error = Some(e);
            }
        }
        let in_a_text = found.assets.len() > before
            && OF_SETTINGS.contains(&reader.id)
            && (*told.get_or_insert_with(|| unread::tells_of_settings(view.rel(), view.head()))
                || (OF_LINES.contains(&reader.id) && told_in_a_text(view)))
            && !(OF_START_SCRIPTS.contains(&reader.id)
                && unread::is_script_of_a_shell(view.rel(), view.head()));
        if in_a_text {
            only_told(&mut found, before);
        }
        if found.assets.len() > before {
            let finds = before..found.assets.len();
            parts.push(places::Part::new(reader.id, finds, in_a_text));
        }
    }
    places::mark(&mut found, &parts);
    (found, first_error)
}

/// Read firmware that is written as text (Intel HEX, Motorola S-records): the
/// readers get the bytes of the memory, as they get those of any binary file.
/// Every find says its address, and its line is the one of the file.
fn read_memory(view: &mut FileView, cx: &Ctx<'_>) -> (Found, Option<crate::error::Error>) {
    let rel = view.rel().to_string();
    let most = cx.limits.max_file_bytes;
    let (memory, cut) = match view.full(most) {
        Ok(Some(data)) => (memory::Memory::read(data, most), false),
        Ok(None) => (memory::Memory::read(view.head(), most), true),
        Err(e) => return (Found::new(), Some(e)),
    };
    let Some(mut memory) = memory else {
        return run_readers(view, cx);
    };
    let name = memory.form.name();
    let mut image = FileView::from_bytes(&rel, memory.bytes.clone(), cx.limits);
    let (mut found, error) = run_readers(&mut image, cx);
    memory.damaged |= cut;
    found.partly_read |= memory.damaged;
    for asset in &mut found.assets {
        for place in &mut asset.occurrences {
            let at = place
                .offset
                .take()
                .or_else(|| memory.line(place.line.take()?))
                .and_then(|at| memory.place(at));
            place.line = None;
            if let Some((address, line)) = at {
                place.line = Some(line);
                // A key inside is named by its place: by the address too.
                if let Some((start, _)) = place.location.rsplit_once("-at-") {
                    if place.location.contains("!/embedded-") {
                        place.location = format!("{start}-at-0x{address:08X}");
                    }
                }
                let at = format!("at address 0x{address:08X} of the memory ({name})");
                place.context = Some(match place.context.take() {
                    Some(context) => format!("{context}, {at}"),
                    None => at,
                });
            }
        }
        asset
            .properties
            .entry("file.encoding".to_string())
            .or_insert_with(|| name.to_string());
    }
    if let Some(crate::model::Unread::Names { line, .. }) = &mut found.not_understood {
        let start = u32::try_from(*line).ok().and_then(|line| memory.line(line));
        if let Some((_, at)) = start.and_then(|at| memory.place(at)) {
            *line = u64::from(at);
        }
    }
    (found, error)
}

/// Run every reader over one file.
///
/// A reader that fails does not stop the others: its error is returned
/// after all have run, and what the others found is kept.
///
/// Text in another form than UTF-8 with line feeds is read as the text it
/// is: UTF-16 (Windows tools write keys, certificates and settings that
/// way), EBCDIC (mainframes do), UTF-8 behind a byte order mark, and lines
/// that end in a carriage return alone. The readers get it in UTF-8 with line feeds, under the
/// file's own name, and every asset found says which form the file has.
/// Lines are counted as in the file; a byte offset counts in the text the
/// readers got.
pub fn read_file(view: &mut FileView, cx: &Ctx<'_>) -> (Found, Option<crate::error::Error>) {
    let (mut found, error) = if archive::is_ar(view.head()) {
        run_readers(view, cx)
    } else {
        let first = read_as_it_is(view, cx);
        let (mut found, error) = zeros::read_again(view, cx, first);
        forbidden::by_folder(view, &mut found);
        (found, error)
    };
    found.partly_read |= found.assets.iter().any(was_not_read);
    withheld::clean(&mut found);
    (found, error)
}

/// Why an entry can say that it was not read although its file was read to the
/// end: a password or a drive keeps the rest, the file does not state it, or
/// it names something that this tool does not know. The start of each reason.
const READ_TO_THE_END: &[&str] = &[
    pemfile::ENCRYPTED_NOT_READ,
    vault::NOTHING_STATED,
    vault::CIPHER_NOT_KNOWN,
    kerberos::TYPE_NOT_KNOWN,
    dnssec::NO_PRIVATE_VALUE,
    containers::bitlocker::NUMBER_NOT_KNOWN,
    containers::luks::BY_THE_DRIVE,
];

/// Whether an entry stands for content that no reader could read: it is
/// damaged, cut off, or of a form that this tool does not read. A scan with
/// such an entry is not a complete one.
fn was_not_read(asset: &crate::model::Asset) -> bool {
    let said = |name: &str| asset.properties.get(name).map(String::as_str);
    said("read") == Some("false")
        && !said("read.reason")
            .is_some_and(|why| READ_TO_THE_END.iter().any(|known| why.starts_with(known)))
}

/// Whether a file with the ending of settings holds bytes of zero and is no
/// text in another form. It is damaged: nothing in it was read line by line.
/// A file of zeros alone holds nothing that could be read. Of one that is
/// larger than what is read whole nobody knows what follows its start.
fn damaged_settings(view: &mut FileView, cx: &Ctx<'_>) -> bool {
    let of_settings = matches!(
        view.ext(),
        "conf" | "cfg" | "cnf" | "ini" | "properties" | "yml" | "yaml" | "toml" | "env"
    );
    let damaged = |data: &[u8]| data.contains(&0) && data.iter().any(|b| *b != 0);
    of_settings
        && marked_utf32(view.head()).is_none()
        && text_form(view.head()).is_none()
        && (damaged(view.head())
            || match view.full(cx.limits.max_file_bytes) {
                Ok(Some(data)) => damaged(data),
                Ok(None) => true,
                Err(_) => false,
            })
}

/// The same without a second look at a text with bytes of zero in it.
fn read_as_it_is(view: &mut FileView, cx: &Ctx<'_>) -> (Found, Option<crate::error::Error>) {
    // The stored password of a key store is known by its name, and no reader
    // looks at what stands in it.
    let mut stored = Found::new();
    if legacy::stash::read(view, &mut stored) {
        return (stored, None);
    }
    if memory::form(view.head()).is_some() {
        return read_memory(view, cx);
    }
    let named = settings(view.name());
    let detected = marked_utf32(view.head()).or_else(|| text_form(view.head()));
    let code_page = !named
        && detected.is_none()
        && !crate::parse::looks_like_text(view.head())
        && (code_page_text(first(view.head())) || has_a_marker(view.head()));
    if !named && !code_page && detected.is_none() && !crate::parse::looks_like_text(view.head()) {
        return run_readers(view, cx);
    }
    let rel = view.rel().to_string();
    let size = view.size();
    let (data, cut) = match view.full(cx.limits.max_file_bytes) {
        Ok(Some(data)) => (data, false),
        Ok(None) => (view.head(), true),
        Err(e) => return (Found::new(), Some(e)),
    };
    let form = match detected {
        Some(f @ (TextForm::Utf16(..) | TextForm::Utf32(_))) => Some(f),
        // The whole file says what its brackets are and whether it has lines.
        Some(TextForm::Ebcdic(_)) => ebcdic_text(data, size).map(TextForm::Ebcdic),
        _ if data.contains(&0) || std::str::from_utf8(data).is_err() => {
            // The first letter of an old encoding can stand far down.
            if (named || code_page_text(data) || has_a_marker(data)) && !data.contains(&0) {
                Some(TextForm::NonUtf8)
            } else {
                None
            }
        }
        Some(f) => Some(f),
        None if lone_return(data, !cut) => Some(TextForm::CarriageReturns),
        None if find(data, b"\xef\xbb\xbf").is_some() => Some(TextForm::InteriorMark),
        _ => None,
    };
    let Some(form) = form else {
        let binary = data.contains(&0);
        let (mut found, err) = run_readers(view, cx);
        // A file named as a key may hold it in binary form. The names of
        // settings stand for text, which this file is not.
        let read_as_key = matches!(view.ext(), "pem" | "pub" | "ppk") && !found.is_empty();
        // Of a text above the size limit only the start was searched.
        found.partly_read |= cut || (named && binary && !read_as_key);
        return (found, err);
    };
    // A binary file can have a text prefix. Never normalise its offsets.
    let ebcdic = matches!(form, TextForm::Ebcdic(_));
    if cut && !named && !ebcdic && !matches!(form, TextForm::Utf16(..) | TextForm::Utf32(_)) {
        let (mut found, err) = run_readers(view, cx);
        found.partly_read = true;
        return (found, err);
    }
    let (text, returns) = form.plain(data);
    // Bytes of an old encoding stand in comments and in names. Everything
    // else of the text is read, so nothing is left out for them. In UTF-16
    // and UTF-32 the sign for a character that could not be read shows such a
    // place; a text in UTF-8 holds that sign itself.
    let wide = matches!(form, TextForm::Utf16(..) | TextForm::Utf32(_));
    let defective = !matches!(form, TextForm::NonUtf8)
        && ((matches!(form, TextForm::Utf16(..)) && data.len() % 2 != 0)
            || (wide && find(&text, b"\xef\xbf\xbd").is_some())
            || text.contains(&0));
    let mut plain = FileView::from_bytes(&rel, text, cx.limits);
    let (mut found, error) = run_readers(&mut plain, cx);
    let old = ebcdic || (!named && matches!(form, TextForm::NonUtf8));
    if old && found.is_empty() && !found.calls_read && error.is_none() {
        // Nothing in it as text: the readers of binary formats look too.
        // What was seen in the text without being understood is kept.
        let seen = found.not_understood;
        let language = found.code_not_read;
        let (mut found, error) = run_readers(view, cx);
        if found.assets.is_empty() {
            found.not_understood = found.not_understood.or(seen);
        }
        found.code_not_read = found.code_not_read.or(language);
        return (found, error);
    }
    found.partly_read |= cut || defective;
    let name = form.name(returns);
    for asset in &mut found.assets {
        asset
            .properties
            .entry("file.encoding".to_string())
            .or_insert_with(|| name.clone());
    }
    (found, error)
}

#[cfg(test)]
mod open_tests;
#[cfg(test)]
mod placeholder_tests;
#[cfg(test)]
mod told_tests;
#[cfg(test)]
mod tricky_tests;

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn scan(name: &str, bytes: Vec<u8>) -> Found {
        let limits = Limits::default();
        let cx = Ctx {
            limits: &limits,
            now_unix: 1_800_000_000,
        };
        let mut view = FileView::from_bytes(name, bytes, &limits);
        read_file(&mut view, &cx).0
    }

    #[test]
    fn settings_with_bytes_of_zero_in_which_nothing_was_found_are_read_in_part() {
        let damaged = b"[a]\nname = \x00\x01\x00\x00\x02\x00\xFE\x00\nother = 1\n";
        assert!(scan("app.ini", damaged.to_vec()).partly_read);
        assert!(!scan("app.ini", b"[a]\nname = 1\n".to_vec()).partly_read);
        // For another ending the bytes say nothing: a picture is no text.
        assert!(!scan("app.dat", damaged.to_vec()).partly_read);
    }

    /// A block of PEM with some lines in front of bytes that are no key.
    fn block(label: &str, lines: &str) -> Vec<u8> {
        format!("-----BEGIN {label}-----\n{lines}AQIDBAUGBwgJCgsMDQ4PEA==\n-----END {label}-----\n")
            .into_bytes()
    }

    #[test]
    fn a_file_with_content_that_no_reader_could_read_is_read_in_part() {
        for (name, bytes) in [
            // Known by the name or by the first bytes alone.
            ("revoked.krl", b"SSHKRL\n\0\0\0\0\x01".to_vec()),
            ("tls/server.key", b"nothing that is a key\n".to_vec()),
            ("dump.sql.enc", vec![0x00, 0x9F, 0x13, 0x00, 0xFF, 0xD1, 7]),
            // Damaged, cut off or empty.
            ("a.pem", block("CERTIFICATE", "")),
            ("b.pem", block("RSA PRIVATE KEY", "")),
            ("c.pem", block("PUBLIC KEY", "")),
            ("d.pem", block("OPENSSH PRIVATE KEY", "")),
            ("e.asc", block("PGP MESSAGE", "")),
            ("f.age", b"age-encryption.org/v1\n".to_vec()),
            ("g.jwk", br#"{"kty":"RSA","e":"AQAB"}"#.to_vec()),
            (
                "h.p12",
                b"\x30\x08\x01\x02\x03\x04\x05\x06\x07\x08".to_vec(),
            ),
            (
                "authorized_keys",
                b"ssh-rsa AAAAB3NzaC1yc2EAAA== a@b\n".to_vec(),
            ),
            (
                "i.key",
                b"Key: (private-key (ecc (curve \"NIST P-256\")".to_vec(),
            ),
        ] {
            let found = scan(name, bytes);
            assert!(found.assets.iter().any(was_not_read), "{name}");
            assert!(found.partly_read, "{name}");
        }
        // A key table with a key of the type 99.
        let mut table = b"\x05\x02\0\0\0\x19\0\x01\0\x01E\0\x01h\0\0\0\x01".to_vec();
        table.extend(b"\0\0\0\0\x01\0\x63\0\x04\x01\x02\x03\x04");
        // Read to the end: a password keeps the rest, the file does not state
        // it, or it names something that is not known.
        let locked =
            "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,000102030405060708090A0B0C0D0E0F\n\n";
        for (name, bytes) in [
            (
                "a.bin",
                b"Salted__\x01\x02\x03\x04\x05\x06\x07\x08sixteen of filler".to_vec(),
            ),
            (
                "vault.yml",
                b"$ANSIBLE_VAULT;1.1;FROB9\n6162636465\n".to_vec(),
            ),
            ("b.pem", block("RSA PRIVATE KEY", locked)),
            (
                "Kexample.test.+008+00001.private",
                b"Private-key-format: v1.3\nAlgorithm: 8 (RSASHA256)\n".to_vec(),
            ),
            ("krb5.keytab", table),
        ] {
            let found = scan(name, bytes);
            let unread = |a: &crate::model::Asset| a.properties.contains_key("read");
            assert!(
                found.assets.iter().any(unread),
                "{name}: {:?}",
                found.assets
            );
            assert!(!found.partly_read, "{name}");
        }
    }

    #[test]
    fn large_settings_that_begin_with_zeros_are_read_in_part() {
        let limits = Limits {
            max_file_bytes: 200_000,
            ..Limits::default()
        };
        let cx = Ctx {
            limits: &limits,
            now_unix: 1_800_000_000,
        };
        let partly = |name: &str, size: usize, text: &[u8]| {
            let mut bytes = vec![0u8; 100_000];
            bytes.extend_from_slice(text);
            bytes.resize(size, 0);
            let mut view = FileView::from_bytes(name, bytes, &limits);
            read_file(&mut view, &cx).0.partly_read
        };
        let line = b"ssl_protocols TLSv1;\n";
        for name in ["site.conf", "SITE.CONF", "app.ini", "a.properties"] {
            assert!(partly(name, 300_000, line), "{name}");
            // Read whole or not: the answer is the same.
            assert!(partly(name, 150_000, line), "{name}");
        }
        // Zeros alone, seen to the end, hold nothing. Of the rest of a larger
        // file nobody knows that.
        assert!(!partly("site.conf", 150_000, b""));
        assert!(partly("site.conf", 300_000, b""));
        // A binary file is counted as one.
        assert!(!partly("site.bin", 300_000, line));
    }

    #[test]
    fn firmware_as_text_is_read_by_its_addresses() {
        // A key between bytes that are no text, and the first table of AES.
        // The key is no whole one, so its content is not read.
        let key = crate::robustness::pem("RSA PUBLIC KEY", &[0x30, 0x03, 0x02, 0x01, 0x03]);
        let mut first = vec![0u8; 20];
        first.extend(&key);
        first.extend([0, 1, 2, 0xFE]);
        let table = [0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5];
        let table = [
            &table[..],
            &[0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76],
        ]
        .concat();
        let limits = Limits {
            deep: true,
            ..Limits::default()
        };
        let cx = Ctx {
            limits: &limits,
            now_unix: 1_800_000_000,
        };
        for form in [memory::Form::IntelHex, memory::Form::SRecords] {
            let parts: [(u32, &[u8]); 2] = [(0x0800_C000, &table), (0x0800_0000, &first)];
            let text = memory::written(form, &parts);
            let read = |text: &str| {
                let mut view = FileView::from_bytes("fw", text.as_bytes().to_vec(), &limits);
                let (found, error) = read_file(&mut view, &cx);
                assert!(error.is_none());
                found
            };
            let found = read(&text);
            assert!(found.partly_read);
            assert!(!read(&memory::written(form, &parts[..1])).partly_read);
            let place = |found: &Found, part: &str| {
                let asset = found.assets.iter().find(|asset| asset.name.contains(part));
                let asset = asset.unwrap_or_else(|| panic!("{part}: {:?}", found.assets));
                assert_eq!(asset.properties["file.encoding"], form.name());
                let place = &asset.occurrences[0];
                assert_eq!(place.offset, None);
                (place.line, place.context.clone().unwrap())
            };
            let (line, context) = place(&found, "AES");
            assert!(
                context.contains("at address 0x0800C000 of the memory"),
                "{context}"
            );
            // The table is in the first lines, though it comes last.
            assert_eq!(
                line,
                Some(if form == memory::Form::IntelHex { 2 } else { 1 })
            );
            let (line, context) = place(&found, "RSA PUBLIC KEY");
            // The text begins 20 bytes after the start, in the second line.
            assert!(
                context.contains("at address 0x08000014 of the memory"),
                "{context}"
            );
            assert_eq!(
                line,
                Some(if form == memory::Form::IntelHex { 5 } else { 3 })
            );
            // A sum that is wrong is said, and the rest is still read.
            let (start, rest) = text.split_at(text.len() - 30);
            let broken = read(&format!(
                "{start}{}",
                rest.replacen(['0', '1', '2'], "3", 1)
            ));
            assert!(broken.partly_read);
            place(&broken, "AES");
        }
    }

    /// A text in EBCDIC, with these bytes for the end of a line.
    fn ebcdic(text: &str, page_1047: bool, line_end: &[u8]) -> Vec<u8> {
        let byte = |c: char| {
            (0..=255u8)
                .find(|b| char::from(from_ebcdic(*b, page_1047)) == c)
                .unwrap()
        };
        let mut out = Vec::new();
        for c in text.chars() {
            match c {
                '\n' => out.extend(line_end),
                c => out.push(byte(c)),
            }
        }
        out
    }

    fn utf16(text: &str, order: Utf16, mark: bool) -> Vec<u8> {
        let mut out = Vec::new();
        if mark {
            out.extend(match order {
                Utf16::Little => [0xFF, 0xFE],
                Utf16::Big => [0xFE, 0xFF],
            });
        }
        for unit in text.encode_utf16() {
            out.extend(match order {
                Utf16::Little => unit.to_le_bytes(),
                Utf16::Big => unit.to_be_bytes(),
            });
        }
        out
    }

    /// The line of settings that name cryptography and that no reader knows.
    fn line_named(found: &Found) -> Option<u64> {
        match found.not_understood {
            Some(crate::model::Unread::Names { line, .. }) => Some(line),
            _ => None,
        }
    }

    /// The settings of a web server, as a tool on Windows may write them.
    const SETTINGS: &str =
        "# settings of the web server, written by a tool on Windows\nserver {\n    \
                            ssl_protocols TLSv1 TLSv1.2;\n    ssl_ciphers HIGH:!aNULL;\n}\n";

    /// The protocol settings found, each with its line.
    fn places(found: &Found) -> Vec<(String, Option<u32>)> {
        found
            .assets
            .iter()
            .filter(|a| matches!(a.kind, AssetKind::Protocol(_)))
            .map(|a| (a.name.clone(), a.occurrences.first().and_then(|o| o.line)))
            .collect()
    }

    #[test]
    fn the_two_pages_of_ebcdic_hold_every_character_of_latin_1_once() {
        for page_1047 in [false, true] {
            let mut all: Vec<u8> = (0..=255).map(|b| from_ebcdic(b, page_1047)).collect();
            all.sort_unstable();
            assert_eq!(all, (0..=255).collect::<Vec<u8>>());
            for (from, first, count) in [
                (0x81, b'a', 9),
                (0x91, b'j', 9),
                (0xA2, b's', 8),
                (0xC1, b'A', 9),
                (0xD1, b'J', 9),
                (0xE2, b'S', 8),
                (0xF0, b'0', 10),
            ] {
                for n in 0..count {
                    assert_eq!(from_ebcdic(from + n, page_1047), first + n);
                }
            }
        }
    }

    #[test]
    fn a_text_in_ebcdic_is_read_like_the_same_text_in_ascii() {
        let texts = [
            (
                "sshd_config",
                "# old host\nPort 22\nCiphers 3des-cbc,arcfour\nMACs hmac-md5\n",
            ),
            // A section in brackets, which the two pages write differently.
            (
                "krb5.conf",
                "[libdefaults]\n  default_realm = A.EXAMPLE\n  permitted_enctypes = rc4-hmac\n",
            ),
            ("web/site.txt", SETTINGS),
            (
                "Pay.java",
                "class Pay {\n  Object c = Cipher.getInstance(\"DES/ECB/PKCS5Padding\");\n}\n",
            ),
        ];
        let all = |found: &Found| -> Vec<(String, Option<u32>)> {
            let place = |a: &crate::model::Asset| a.occurrences.first().and_then(|o| o.line);
            found
                .assets
                .iter()
                .map(|a| (a.name.clone(), place(a)))
                .collect()
        };
        for (name, text) in texts {
            let want = scan(name, text.as_bytes().to_vec());
            assert!(!want.is_empty(), "{name}");
            for page_1047 in [false, true] {
                for line_end in [&b"\x15"[..], b"\x25", b"\x0D\x25"] {
                    let found = scan(name, ebcdic(text, page_1047, line_end));
                    assert_eq!(all(&found), all(&want), "{name} {page_1047} {line_end:?}");
                    assert!(!found.partly_read, "{name}");
                    for asset in &found.assets {
                        let said = &asset.properties["file.encoding"];
                        assert!(said.starts_with("EBCDIC"), "{said}");
                        let page = if page_1047 { "1047" } else { "037" };
                        assert_eq!(said.contains(page), text.contains('['), "{said}");
                    }
                }
            }
        }
        // Settings that no reader knows are named here too.
        let text = "link.cipher = RC4-MD5\nlink.minimum = SSLv3\n";
        let found = scan("link.settings", ebcdic(text, true, b"\x15"));
        assert_eq!(line_named(&found), Some(1));
    }

    #[test]
    fn records_of_80_columns_in_ebcdic_are_lines() {
        // A data set of a mainframe has records and no line ends.
        let records: String = ["# old host", "Ciphers 3des-cbc,arcfour", "MACs hmac-md5"]
            .iter()
            .map(|line| format!("{line:80}"))
            .collect();
        let found = scan("sshd_config", ebcdic(&records, true, b""));
        let want = scan(
            "sshd_config",
            b"# old host\nCiphers 3des-cbc,arcfour\nMACs hmac-md5\n".to_vec(),
        );
        let lines = |found: &Found| -> Vec<(String, Option<u32>)> {
            let place = |a: &crate::model::Asset| a.occurrences.first().and_then(|o| o.line);
            found
                .assets
                .iter()
                .map(|a| (a.name.clone(), place(a)))
                .collect()
        };
        assert!(!want.is_empty());
        assert_eq!(lines(&found), lines(&want));
    }

    #[test]
    fn what_is_not_a_text_in_ebcdic_is_not_taken_for_one() {
        // Bytes that are all characters of EBCDIC, and no text: a key.
        let mut n = 7u32;
        let key: Vec<u8> = std::iter::repeat_with(|| {
            n = n.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            0x41 + u8::try_from((n >> 16) % 190).unwrap()
        })
        .take(4096)
        .collect();
        assert_eq!(text_form(&key), None);
        for len in [16, 20, 24, 32, 64] {
            for part in key.chunks(len) {
                assert_eq!(text_form(part), None, "{part:?}");
            }
        }
        let latin = b"# G\xfcltig ab M\xe4rz\nCiphers 3des-cbc\n";
        let short = ebcdic("port 22", true, b"");
        let binary = [
            ebcdic("Ciphers 3des-cbc and more", true, b"\x15"),
            vec![0, 1, 2],
        ]
        .concat();
        for other in [
            &latin[..],
            &short,
            &binary,
            b"",
            b"plain text\n",
            &[0x40; 64],
        ] {
            assert_eq!(text_form(other), None, "{other:?}");
        }
    }

    #[test]
    fn settings_in_an_old_encoding_that_are_not_understood_are_still_named() {
        // The word before the setting is written in Latin-1.
        let text =
            b"# G\xfcltig ab M\xe4rz\nlink.cipher = RC4-MD5\nlink.minimum = SSLv3\n".to_vec();
        let found = scan("program.settings", text);
        assert!(found.assets.is_empty());
        assert_eq!(line_named(&found), Some(2));
    }

    #[test]
    fn a_non_padding_tail_after_a_der_structure_is_partial() {
        use crate::parse::derw;
        let alg = derw::sequence(&[&derw::oid("1.3.101.112").unwrap()]);
        let raw = derw::sequence(&[&alg, &derw::bit_string(&[0x44; 32])]);
        for tail in [
            vec![0x30, 5, 1],
            vec![1, 1, 1],
            vec![0x30, 0],
            vec![0, 0, 0],
            b"\r\n".to_vec(),
            b"\n".to_vec(),
        ] {
            let padding = tail.iter().all(|b| *b == 0 || b.is_ascii_whitespace());
            let found = scan("t.der", [raw.clone(), tail.clone()].concat());
            assert!(!found.is_empty());
            assert_eq!(found.partly_read, !padding, "{tail:?}");
        }
        // The same key under the names that mostly stand for text.
        for name in ["t.pub", "t.pem"] {
            let found = scan(name, raw.clone());
            assert!(!found.is_empty(), "{name}");
            assert!(!found.partly_read, "{name}");
        }
        // A file of such a name that no reader understands is said.
        assert!(scan("t.pub", vec![1, 0, 2, 0, 3]).partly_read);
    }

    #[test]
    fn text_in_an_old_encoding_is_read_under_any_name() {
        use base64::Engine;
        let mut blob = vec![0, 0, 0, 11];
        blob.extend(b"ssh-ed25519");
        blob.extend([0, 0, 0, 32]);
        blob.extend([0x33; 32]);
        let key = format!(
            "ssh-ed25519 {}\n",
            base64::engine::general_purpose::STANDARD.encode(blob)
        );
        let text = [&b"# caf\xe9 cl\xe9\n"[..], key.as_bytes(), b"# \xfcber\n"].concat();
        for name in ["note.txt", "authorized_keys"] {
            let found = scan(name, text.clone());
            let asset = found
                .assets
                .iter()
                .find(|a| a.name == "Ed25519 public key")
                .unwrap_or_else(|| panic!("{name}"));
            assert_eq!(asset.occurrences[0].line, Some(2), "{name}");
            assert!(asset.properties["file.encoding"].starts_with("not UTF-8"));
            assert!(!found.partly_read, "{name}");
        }
        // Settings with such a byte on their own line are read.
        let line = b"ssl_protocols TLSv1; # ge\xe4ndert\n".to_vec();
        assert_eq!(places(&scan("nginx.conf", line.clone())).len(), 1);
        assert_eq!(places(&scan("site", line)).len(), 1);
        // Binary data is no such text.
        assert!(!code_page_text(&[0x99, 1, 0x0D, 0x0A, 3, 4]));
        assert!(!code_page_text(b"abc\xe9def"));
    }

    #[test]
    fn an_ignore_file_is_read_as_written_or_not_at_all() {
        assert_eq!(
            ignore_text(b"# caf\xe9\n*.tmp\n").unwrap().lines().last(),
            Some("*.tmp")
        );
        assert!(ignore_text(b"*.tmp\ncaf\xe9/\n")
            .unwrap_err()
            .starts_with("line 2"));
        assert!(ignore_text(b"a\0b\n").is_err());
    }

    #[test]
    fn a_mark_in_the_middle_and_utf32_cannot_hide_settings() {
        let expected = places(&scan("nginx.conf", SETTINGS.as_bytes().to_vec()));
        assert!(!expected.is_empty());
        let marked = SETTINGS.replace("\n", "\n\u{feff}");
        let utf32 = format!("\u{feff}{SETTINGS}")
            .chars()
            .flat_map(|c| u32::from(c).to_be_bytes())
            .collect();
        let latin = [SETTINGS.as_bytes(), b"\n# caf\xe9\n"].concat();
        for bytes in [marked.into_bytes(), utf32, latin] {
            assert_eq!(places(&scan("nginx.conf", bytes)), expected);
        }
    }

    /// A setting far behind the start of a large text is found, and a text
    /// above the limit for one file is said to be read in part, whatever
    /// the name of the file is. A binary file of that size is not text.
    #[test]
    fn a_large_text_is_read_whole_or_said_to_be_read_in_part() {
        let limits = Limits {
            max_file_bytes: 3 * 1024 * 1024,
            ..Limits::default()
        };
        let read = |name: &str, bytes: Vec<u8>| {
            let cx = Ctx {
                limits: &limits,
                now_unix: 1_800_000_000,
            };
            read_file(&mut FileView::from_bytes(name, bytes, &limits), &cx).0
        };
        let filler = |bytes: usize| format!("# {}\n", "comment ".repeat(12)).repeat(bytes / 99);
        // A public key of filler bytes.
        let peer = format!(
            "[Interface]\n[Peer]\nPublicKey = {}=\n",
            "WlpaWlpa".repeat(5) + "Wlo"
        );
        for (name, text) in [
            ("sshd_config", "Ciphers aes128-cbc\nMACs hmac-md5\n"),
            ("notes", "KexAlgorithms diffie-hellman-group1-sha1\n"),
            ("wg0.conf", peer.as_str()),
            (
                "krb5.conf",
                "[libdefaults]\npermitted_enctypes = rc4-hmac\n",
            ),
            (
                "other.txt",
                "[libdefaults]\npermitted_enctypes = rc4-hmac\n",
            ),
            ("ipsec.conf", "conn a\n  ike=aes128-sha1-modp1024!\n"),
            ("nginx.conf", "server {\n  ssl_protocols TLSv1;\n}\n"),
            (
                "vault.yml",
                "a: !vault |\n  $ANSIBLE_VAULT;1.1;AES256\n  6162636465\n",
            ),
        ] {
            let small = read(name, text.as_bytes().to_vec());
            assert!(!small.is_empty(), "{name}");
            let large = read(name, format!("{}{text}", filler(5 << 19)).into_bytes());
            assert!(!large.partly_read, "{name}");
            assert_eq!(large.assets.len(), small.assets.len(), "{name}");
        }
        for name in [
            "sshd_config",
            "nginx.conf",
            "wg0.conf",
            "krb5.conf",
            "jwks.json",
            "shadow",
            "ipsec.conf",
            "dump.sql",
            "a.log",
        ] {
            assert!(read(name, vec![b' '; (3 << 20) + 1]).partly_read, "{name}");
            assert!(
                !read(name, filler(3 << 20).into_bytes()).partly_read,
                "{name}"
            );
        }
        // The same in the other forms of text.
        let long = filler((3 << 20) + 200);
        let latin = [long.as_bytes(), b"# caf\xe9\n"].concat();
        assert!(read("a.log", latin).partly_read);
        assert!(read("a.log", utf16(&long, Utf16::Little, true)).partly_read);
        assert!(!read("a.bin", vec![0u8; (3 << 20) + 1]).partly_read);
    }

    #[test]
    fn text_in_utf16_is_read_as_the_text_it_is() {
        let plain = scan("nginx.conf", SETTINGS.as_bytes().to_vec());
        assert!(places(&plain).len() >= 2, "{:?}", places(&plain));
        assert!(plain
            .assets
            .iter()
            .all(|a| !a.properties.contains_key("file.encoding")));
        for (order, mark) in [
            (Utf16::Little, true),
            (Utf16::Big, true),
            (Utf16::Little, false),
            (Utf16::Big, false),
        ] {
            let found = scan("nginx.conf", utf16(SETTINGS, order, mark));
            // The same settings, at the same lines.
            assert_eq!(places(&found), places(&plain), "{order:?}, mark {mark}");
            assert!(found.assets.iter().all(|a| a
                .properties
                .get("file.encoding")
                .map(String::as_str)
                == Some(order.name())));
        }
    }

    #[test]
    fn what_is_not_text_in_utf16_is_left_as_it_is() {
        // The mark of UTF-32.
        assert_eq!(utf16_text(&[0xFF, 0xFE, 0x00, 0x00, b'a', 0, 0, 0]), None);
        assert_eq!(
            utf16_text(b"plain text that is long enough to be judged by its first sixty-four bytes, and longer"),
            None
        );
        // Binary data with zero bytes in other places.
        let mut binary = vec![0x30, 0x82, 0x01, 0x00];
        binary.extend([0u8; 80]);
        assert_eq!(utf16_text(&binary), None);
        // Without a mark, a text of a few characters is too short to judge.
        assert_eq!(utf16_text(&utf16("short", Utf16::Little, false)), None);
        assert_eq!(
            utf16_text(&utf16("short", Utf16::Little, true)),
            Some((Utf16::Little, 2))
        );
        // An odd last byte is dropped; half of a pair becomes the
        // replacement character.
        assert_eq!(utf16_to_utf8(&[b'a', 0, b'b'], Utf16::Little), b"a");
        assert_eq!(
            utf16_to_utf8(&[0x00, 0xD8, b'a', 0], Utf16::Little),
            "\u{FFFD}a".as_bytes()
        );
        assert_eq!(utf16_to_utf8(&[0, b'a', 0, b'b'], Utf16::Big), b"ab");
    }

    #[test]
    fn a_binary_file_that_starts_like_a_mark_stays_binary() {
        // Firmware, an encrypted file: the first two bytes are those of a
        // byte order mark, and what follows is no text. It goes to the
        // readers as it is.
        for mark in [[0xFF, 0xFE], [0xFE, 0xFF]] {
            let mut binary = mark.to_vec();
            binary.extend((0u16..600).flat_map(|i| [(i % 251) as u8, (i % 7) as u8]));
            assert_eq!(text_form(&binary), None, "{mark:?}");
        }
        // Half of a surrogate pair is no character.
        let mut broken = vec![0xFF, 0xFE];
        broken.extend([0x00, 0xD8, b'a', 0x00, b'b', 0x00].repeat(8));
        assert_eq!(text_form(&broken), None);
        // The mark of UTF-8 before data that is no text.
        assert_eq!(
            text_form(&[0xEF, 0xBB, 0xBF, 0x00, 0x01, 0x02, 0x03, 0x00, 0x00]),
            None
        );
        // Plain text is left alone.
        assert_eq!(text_form(SETTINGS.as_bytes()), None);
        assert_eq!(text_form(b""), None);
    }

    #[test]
    fn a_key_behind_the_bytes_of_a_mark_is_no_text_in_utf16() {
        let key = "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n";
        let names = |data: Vec<u8>| -> Vec<String> {
            let found = scan("key", data);
            found
                .assets
                .iter()
                .map(|asset| asset.name.clone())
                .collect()
        };
        let expected = names(key.as_bytes().to_vec());
        assert_eq!(expected.len(), 1);
        for front in [
            &[0xFF, 0xFE][..],
            &[0xFE, 0xFF],
            &[0xFF, 0xFE, 0x89],
            &[0xFF, 0xFE, 0x89, b'\n'],
        ] {
            assert_eq!(names([front, key.as_bytes()].concat()), expected);
        }
        // The same key in UTF-16 is still read as that.
        for order in [Utf16::Little, Utf16::Big] {
            let wide = utf16(key, order, true);
            assert!(matches!(text_form(&wide), Some(TextForm::Utf16(..))));
            assert_eq!(names(wide), expected);
        }
    }

    #[test]
    fn a_byte_order_mark_and_old_line_ends_do_not_hide_what_a_file_holds() {
        let plain = scan("nginx.conf", SETTINGS.as_bytes().to_vec());
        // UTF-8 behind its byte order mark.
        let mut marked = vec![0xEF, 0xBB, 0xBF];
        marked.extend_from_slice(SETTINGS.as_bytes());
        assert_eq!(text_form(&marked), Some(TextForm::MarkedUtf8));
        let found = scan("nginx.conf", marked);
        assert_eq!(places(&found), places(&plain));
        assert!(found
            .assets
            .iter()
            .all(|a| a.properties["file.encoding"] == "UTF-8 with a byte order mark"));
        // Lines that end in a carriage return alone (the old Mac OS).
        let returns = SETTINGS.replace('\n', "\r").into_bytes();
        assert_eq!(text_form(&returns), Some(TextForm::CarriageReturns));
        let found = scan("nginx.conf", returns);
        assert_eq!(places(&found), places(&plain));
        // Lines that end in a carriage return and a line feed are plain
        // text and are left as they are.
        assert_eq!(text_form(SETTINGS.replace('\n', "\r\n").as_bytes()), None);
        // The first section of a WireGuard file behind a byte order mark:
        // its private key is found.
        let key = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [7u8; 32]);
        let mut wireguard = vec![0xEF, 0xBB, 0xBF];
        wireguard.extend_from_slice(
            format!("[Interface]\nPrivateKey = {key}\nAddress = 10.0.0.1/24\n").as_bytes(),
        );
        let found = scan("wg0.conf", wireguard);
        assert!(
            found.assets.iter().any(|a| a.name.contains("private key")),
            "{:?}",
            found
                .assets
                .iter()
                .map(|a| a.name.as_str())
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn a_byte_order_mark_and_carriage_returns_alone_are_undone_together() {
        let plain = scan("nginx.conf", SETTINGS.as_bytes().to_vec());
        assert!(places(&plain).len() >= 2, "{:?}", places(&plain));
        let returns = SETTINGS.replace('\n', "\r");
        // UTF-8 behind its byte order mark, lines that end in a carriage
        // return alone.
        let mut marked = vec![0xEF, 0xBB, 0xBF];
        marked.extend_from_slice(returns.as_bytes());
        assert_eq!(places(&scan("nginx.conf", marked)), places(&plain));
        // UTF-16 in both byte orders, with and without a mark.
        for (order, mark) in [
            (Utf16::Little, true),
            (Utf16::Big, true),
            (Utf16::Little, false),
            (Utf16::Big, false),
        ] {
            let found = scan("nginx.conf", utf16(&returns, order, mark));
            assert_eq!(places(&found), places(&plain), "{order:?}, mark {mark}");
        }
    }

    #[test]
    fn a_file_with_two_kinds_of_line_end_is_read_at_the_right_lines() {
        let plain = scan("nginx.conf", SETTINGS.as_bytes().to_vec());
        let Some((first, rest)) = SETTINGS.split_once('\n') else {
            panic!("the settings have more than one line");
        };
        // A line feed (or a carriage return and a line feed) first, then
        // lines that end in a carriage return alone.
        for end in ["\n", "\r\n"] {
            let mixed = format!("{first}{end}{}", rest.replace('\n', "\r"));
            let found = scan("nginx.conf", mixed.into_bytes());
            assert_eq!(places(&found), places(&plain), "{end:?}");
        }
        // The carriage returns alone start after the part of the file that
        // is judged first.
        let padding = "# a comment line of the settings of the web server\n".repeat(2000);
        let long = scan("nginx.conf", format!("{padding}{SETTINGS}").into_bytes());
        assert!(places(&long).len() >= 2, "{:?}", places(&long));
        let mixed = format!("{padding}{}", SETTINGS.replace('\n', "\r"));
        assert_eq!(
            places(&scan("nginx.conf", mixed.into_bytes())),
            places(&long)
        );
    }
}
