//! Network captures (pcap and pcapng): what two programs really agreed on.
//!
//! A settings file says what a program may use. A capture shows what it
//! used: the version, the cipher suite and the group of a TLS connection, the
//! algorithms of an SSH connection, the proposal that a VPN gateway chose.
//! This reader takes that from the clear part at the start of a connection.
//! It opens no connection itself, decrypts nothing, and writes the address
//! and the port of the answering side only: the address of the client and the
//! names it asks for stay out of the report.

mod bytes;
mod events;
#[cfg(test)]
mod events_tests;
mod ike;
mod logged;
mod ssh;
mod suricata;
#[cfg(test)]
mod tests;
mod tls;
mod zeek;

use super::{ipsec, keys, network, x509, Ctx};
use crate::error::Result;
use crate::fsio::FileView;
use crate::knowledge::{iana, names, ssh_names, tls_names};
use crate::model::{
    AlgorithmSpec, Asset, AssetKind, Basis, CipherSuite, Family, Found, IkeTransform, Ikev2,
    MaterialAsset, MaterialType, Occurrence, ProtocolAsset, ProtocolType, Related,
};
use bytes::{Read, Rest};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use zeroize::Zeroizing;

/// What it looks for.
pub const ABOUT: &str = "Network captures (pcap, pcapng): what the two sides of a TLS, DTLS, SSH \
     or IKE connection agreed on, the certificates a server sent in clear text, WireGuard, QUIC \
     and IPsec traffic by its form, and the secrets of sessions that a capture holds";

/// The property that says how an entry was found, and its value.
pub const FOUND_BY: &str = "found.by";
/// See [`FOUND_BY`].
pub const CAPTURE: &str = "network capture";
/// See [`FOUND_BY`].
pub const ZEEK_LOG: &str = "log of Zeek";
/// See [`FOUND_BY`].
pub const SURICATA_LOG: &str = "log of Suricata";

/// The most bytes of a capture that are gone through.
const MOST_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// How much is read at once.
const PIECE: usize = 1024 * 1024;
/// The largest packet. A larger number is no length.
const LARGEST_PACKET: usize = 512 * 1024;
/// The most bytes kept of one side of a connection. A chain of certificates
/// with post-quantum signatures takes more than 100 KB.
const MOST_OF_SIDE: usize = 1024 * 1024;
/// How much more is kept of a connection when all is known but how its
/// handshake ends. A client can send a chain of certificates before that.
const MOST_AFTER_ANSWER: usize = 256 * 1024;
/// The most bytes kept of all connections together.
const MOST_HELD: usize = 192 * 1024 * 1024;
/// The most connections.
const MOST_CONNECTIONS: usize = 400_000;
/// The most segments of one side that wait for one before them.
const MOST_WAITING: usize = 64;
/// How often the start of one side is read before the end of the capture.
const MOST_TRIES: u8 = 40;
/// The most different agreements, and the most servers named for one.
const MOST_TALKS: usize = 2_000;
const MOST_SERVERS: usize = 100;
/// The most certificates.
const MOST_CERTIFICATES: usize = 2_000;

/// A file, read piece by piece from front to back.
struct Window<'v> {
    view: &'v mut FileView,
    start: u64,
    data: Zeroizing<Vec<u8>>,
}

impl Window<'_> {
    /// The bytes at a place, `None` when the file ends before them.
    fn get(&mut self, at: u64, len: usize) -> Result<Option<&[u8]>> {
        let held = |start: u64, data: &[u8]| {
            let from = usize::try_from(at.checked_sub(start)?).ok()?;
            let to = from.checked_add(len)?;
            (to <= data.len()).then_some(from..to)
        };
        if held(self.start, &self.data).is_none() {
            self.data = self.view.read_at(at, len.max(PIECE))?;
            self.start = at;
        }
        Ok(held(self.start, &self.data).and_then(|range| self.data.get(range)))
    }
}

/// The order of the bytes in the numbers of a file.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Order {
    Big,
    Little,
}

impl Order {
    fn u16(self, bytes: &[u8], at: usize) -> Option<u16> {
        let bytes: [u8; 2] = bytes.get(at..at + 2)?.try_into().ok()?;
        Some(match self {
            Self::Big => u16::from_be_bytes(bytes),
            Self::Little => u16::from_le_bytes(bytes),
        })
    }

    fn u32(self, bytes: &[u8], at: usize) -> Option<u32> {
        let bytes: [u8; 4] = bytes.get(at..at + 4)?.try_into().ok()?;
        Some(match self {
            Self::Big => u32::from_be_bytes(bytes),
            Self::Little => u32::from_le_bytes(bytes),
        })
    }

    fn length(self, bytes: &[u8], at: usize) -> Option<usize> {
        usize::try_from(self.u32(bytes, at)?).ok()
    }
}

/// The two forms of capture files.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Form {
    Pcap(Order),
    PcapNg,
}

fn form(head: &[u8]) -> Option<Form> {
    Some(match head {
        [0xa1, 0xb2, 0xc3, 0xd4, ..] | [0xa1, 0xb2, 0x3c, 0x4d, ..] => Form::Pcap(Order::Big),
        [0xd4, 0xc3, 0xb2, 0xa1, ..] | [0x4d, 0x3c, 0xb2, 0xa1, ..] => Form::Pcap(Order::Little),
        [0x0a, 0x0d, 0x0d, 0x0a, _, _, _, _, 0x1a, 0x2b, 0x3c, 0x4d, ..]
        | [0x0a, 0x0d, 0x0d, 0x0a, _, _, _, _, 0x4d, 0x3c, 0x2b, 0x1a, ..] => Form::PcapNg,
        _ => return None,
    })
}

/// Read a capture.
///
/// # Errors
///
/// When the file cannot be read.
pub fn read(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    let Some(form) = form(view.head()) else {
        if let Some(form) = zeek::form(view.head()) {
            return zeek::read(view, form, cx, out);
        }
        if suricata::is_log(view.head()) {
            return suricata::read(view, cx, out);
        }
        return key_log(view, cx, out);
    };
    let rel = view.rel().to_string();
    let size = view.size();
    let mut seen = Traffic::new(rel);
    let mut window = Window {
        view,
        start: 0,
        data: Zeroizing::new(Vec::new()),
    };
    let whole = match form {
        Form::Pcap(order) => pcap(&mut window, order, size, &mut seen)?,
        Form::PcapNg => pcapng(&mut window, size, &mut seen, out)?,
    };
    seen.finish();
    out.partly_read |= !whole || seen.cut;
    seen.report(cx, out);
    Ok(())
}

/// The names of the secrets in a key log, as browsers and libraries write it
/// when `SSLKEYLOGFILE` is set.
const KEY_LOG: [&str; 9] = [
    "CLIENT_RANDOM",
    "RSA",
    "CLIENT_EARLY_TRAFFIC_SECRET",
    "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
    "SERVER_HANDSHAKE_TRAFFIC_SECRET",
    "CLIENT_TRAFFIC_SECRET_0",
    "SERVER_TRAFFIC_SECRET_0",
    "EARLY_EXPORTER_SECRET",
    "EXPORTER_SECRET",
];

/// Whether a line is one of a key log: a name, what the connection is known
/// by, and the secret.
fn is_key_line(line: &[u8]) -> bool {
    let mut parts = line.trim_ascii_end().split(|byte| *byte == b' ');
    let hex = |part: Option<&[u8]>, least: usize| {
        part.is_some_and(|part| {
            part.len() >= least && part.len() % 2 == 0 && part.iter().all(u8::is_ascii_hexdigit)
        })
    };
    let Some(name) = parts.next() else {
        return false;
    };
    KEY_LOG.iter().any(|known| known.as_bytes() == name)
        // The key exchange of RSA has 8 bytes in the first place, the others
        // have the 32 random bytes of the client.
        && hex(parts.next(), if name == b"RSA" { 16 } else { 64 })
        && hex(parts.next(), 32)
        && parts.next().is_none()
}

/// A file with the secrets of TLS sessions: with it and a recording of the
/// traffic, anyone reads the traffic.
fn key_log(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    let first = view
        .head()
        .split(|byte| *byte == b'\n')
        .find(|line| !line.is_empty() && !line.starts_with(b"#"));
    if !first.is_some_and(is_key_line) {
        return Ok(());
    }
    let place = Occurrence::at(view.rel()).context("a key log of TLS sessions");
    let Some(bytes) = view.full(cx.limits.max_file_bytes)? else {
        out.partly_read = true;
        return Ok(());
    };
    let lines = bytes
        .split(|byte| *byte == b'\n')
        .filter(|line| is_key_line(line))
        .count();
    let asset = secrets_of_sessions("TLS", place, bytes, out);
    out.add(asset.with("keylog.secrets", lines.to_string()));
    Ok(())
}

/// Secrets of sessions as an asset, without anything of them in it.
fn secrets_of_sessions(what: &str, place: Occurrence, bytes: &[u8], out: &mut Found) -> Asset {
    let mut material = MaterialAsset::new(MaterialType::SecretKey);
    material.format = Some("key log".to_string());
    let (reference, mark) = keys::secret_ref(out, "secret-key", &place, bytes);
    Asset::new(
        reference,
        format!("{what} session secrets"),
        AssetKind::Material(Box::new(material)),
        Basis::Read,
        place,
    )
    .holding_secret(mark)
    .with("kind", "secret-key")
    .with("protection", "none")
}

/// Go through the packets of the older form. Returns whether the file was
/// read to its end.
fn pcap(window: &mut Window<'_>, order: Order, size: u64, seen: &mut Traffic) -> Result<bool> {
    let Some(link) = window
        .get(0, 24)?
        .and_then(|head| order.u32(head, 20))
        // The upper bits say something about check sums.
        .map(|link| link & 0xffff)
    else {
        return Ok(false);
    };
    let mut at = 24u64;
    while at < size {
        if at > MOST_BYTES {
            return Ok(false);
        }
        let Some(head) = window.get(at, 16)? else {
            return Ok(false);
        };
        let Some(kept) = order.length(head, 8).filter(|len| *len <= LARGEST_PACKET) else {
            return Ok(false);
        };
        let Some(packet) = window.get(at + 16, kept)? else {
            return Ok(false);
        };
        seen.packet(at, link, packet);
        at += 16 + kept as u64;
    }
    Ok(true)
}

/// Go through the blocks of the newer form.
fn pcapng(window: &mut Window<'_>, size: u64, seen: &mut Traffic, out: &mut Found) -> Result<bool> {
    let mut order = Order::Little;
    // The kind of network of each interface.
    let mut links: Vec<u32> = Vec::new();
    let mut at = 0u64;
    while at < size {
        if at > MOST_BYTES {
            return Ok(false);
        }
        let Some(head) = window.get(at, 12)? else {
            return Ok(false);
        };
        if head.starts_with(&[0x0a, 0x0d, 0x0d, 0x0a]) {
            order = match head.get(8..12) {
                Some([0x1a, 0x2b, 0x3c, 0x4d]) => Order::Big,
                Some([0x4d, 0x3c, 0x2b, 0x1a]) => Order::Little,
                _ => return Ok(false),
            };
            links.clear();
        }
        let (Some(kind), Some(length)) = (order.u32(head, 0), order.length(head, 4)) else {
            return Ok(false);
        };
        // Head and tail take 12 bytes, and a block fills whole words.
        if length < 12 || length % 4 != 0 {
            return Ok(false);
        }
        let body = length - 12;
        let known = matches!(kind, 1 | 2 | 3 | 6 | 10);
        if known && body <= LARGEST_PACKET + 1024 {
            let Some(block) = window.get(at + 8, body)? else {
                return Ok(false);
            };
            // The interface, and where the packet begins and how long it is.
            let packet: Option<(usize, usize, usize)> = match kind {
                1 => {
                    if let Some(link) = order.u16(block, 0) {
                        if links.len() < 4096 {
                            links.push(u32::from(link));
                        }
                    }
                    None
                }
                6 => order
                    .length(block, 0)
                    .zip(order.length(block, 12))
                    .map(|(interface, kept)| (interface, 20, kept)),
                2 => order
                    .u16(block, 0)
                    .zip(order.length(block, 12))
                    .map(|(interface, kept)| (usize::from(interface), 20, kept)),
                3 => order
                    .length(block, 0)
                    .map(|length| (0, 4, length.min(body.saturating_sub(4)))),
                _ => {
                    session_secrets(&seen.rel, at, order.u32(block, 0), block, out);
                    None
                }
            };
            if let Some((interface, from, kept)) = packet {
                match (
                    links.get(interface),
                    block.get(from..from.saturating_add(kept)),
                ) {
                    (Some(link), Some(packet)) => seen.packet(at, *link, packet),
                    _ => seen.cut = true,
                }
            }
        } else if known {
            seen.cut = true;
        }
        at += length as u64;
    }
    Ok(true)
}

/// A capture can hold the secrets that open its sessions: whoever has the
/// file reads the traffic.
fn session_secrets(rel: &str, at: u64, kind: Option<u32>, block: &[u8], out: &mut Found) {
    let what = match kind {
        Some(0x544c_534b) => "TLS",
        Some(0x5747_4b4c) => "WireGuard",
        Some(0x5353_484b) => "SSH",
        _ => return,
    };
    let place = Occurrence::at(rel).offset(at).context(format!(
        "the secrets of {what} sessions, kept in the capture"
    ));
    let asset = secrets_of_sessions(what, place, block, out);
    out.add(asset.with(FOUND_BY, CAPTURE));
}

/// An address with a port.
type End = (IpAddr, u16);
/// Stands for a server in a log that does not say which side it is.
const NO_SERVER: End = (IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);

/// One side of a connection.
#[derive(Default)]
struct Half {
    /// The number of the byte that comes next
    next: Option<u32>,
    data: Vec<u8>,
    /// Segments that came before one that is still missing
    waiting: BTreeMap<u32, Vec<u8>>,
    /// The number of the first byte in `data`
    start: Option<u32>,
    /// Whether the capture shows by a SYN that this is the first one sent
    opened: bool,
    /// Without a SYN: segments that lie before `start`, with a gap between
    before: BTreeMap<u32, Vec<u8>>,
    /// How often something was put in front of the data
    joins: usize,
    /// Whether bytes were let go that had no place
    lost: bool,
    /// The number behind its last byte, where it closed the connection or
    /// broke it off
    end: Option<u32>,
    datagrams: tls::Datagrams,
    /// How long the data was when it was last read, and how often it was
    tried: usize,
    tries: u8,
}

/// One connection.
struct Connection {
    first: u64,
    halves: [Half; 2],
    /// Which side opened it, where the capture shows that
    opener: Option<usize>,
    held: usize,
    /// How much was held when the answer of the server was there
    answered: Option<usize>,
    done: bool,
}

impl Connection {
    fn new(first: u64) -> Self {
        Self {
            first,
            halves: Default::default(),
            opener: None,
            held: 0,
            answered: None,
            done: false,
        }
    }

    fn sides(&self) -> (&Half, &Half) {
        let [one, two] = &self.halves;
        (one, two)
    }

    /// Whether nothing more can come: each side closed the connection, or one
    /// did and the other is not in the capture at all.
    fn over(&self) -> bool {
        self.halves.iter().any(Half::closed)
            && self
                .halves
                .iter()
                .all(|half| half.closed() || !half.spoke())
    }

    /// Everything is known, or nothing will be: let go of the bytes.
    fn close(&mut self) {
        self.done = true;
        self.halves = Default::default();
    }
}

/// What is there of a handshake of TLS.
#[derive(Default)]
struct Handshake {
    datagrams: bool,
    /// Which side asked, and how it went on
    asked: Option<(usize, tls::Client, tls::Course)>,
    /// Which side answered, and how it went on
    answered: Option<(usize, tls::Server, tls::Course)>,
    /// What the other side said where that is no answer
    instead: Option<Answer>,
}

/// What a server says to a client without agreeing on anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Answer {
    /// Something that cannot be read
    Unread,
    /// That it refuses, with this alert
    Refused(u8),
    /// That the client is to say hello again
    Again,
}

/// What was agreed on in one or more connections.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Talk {
    Tls {
        datagrams: bool,
        version: u16,
        suite: Option<u16>,
        group: Option<u16>,
        modulus: Option<u32>,
        scheme: Option<u16>,
        resumed: bool,
        /// The handshake came to its end, as far as the source says so
        whole: bool,
    },
    /// A client asked, and the server agreed on nothing
    TlsAsked {
        datagrams: bool,
        version: u16,
        /// What the server said, where the capture has something of it
        answer: Option<Answer>,
    },
    Ssh {
        agreed: [Option<String>; 6],
        /// The server says that it takes version 1 too
        old_too: bool,
    },
    /// Version 1 of SSH, or one side alone
    SshOther {
        version: String,
        one_side: bool,
        /// As above
        old_too: bool,
    },
    Ike(ike::Choice),
    WireGuard,
    Quic(u32),
    Esp,
    Ah,
    /// The server chose a version and a suite, and the handshake did not come
    /// to its end: one side broke it off, or the log says so
    TlsAborted {
        datagrams: bool,
        version: u16,
        suite: Option<u16>,
    },
    /// An answer of Kerberos and the ticket in it, by the numbers of their
    /// encryption types
    Ticket {
        answer: Option<u16>,
        ticket: Option<u16>,
    },
}

impl Talk {
    /// What the identifier of an entry rests on. Two scans are compared by
    /// their identifiers, so these words stay as they are. What a later version
    /// of this tool reads besides is put in only where it says something: then
    /// the identifiers of all the others stay the same.
    fn key(&self) -> String {
        let key = match self {
            Self::Tls {
                datagrams,
                version,
                suite,
                group,
                modulus,
                scheme,
                resumed,
                whole,
            } => Key::of("tls")
                .when("datagrams", *datagrams)
                .number("version", Some(*version))
                .number("suite", *suite)
                .number("group", *group)
                .number("modulus", *modulus)
                .number("scheme", *scheme)
                .when("resumed", *resumed)
                .when("not whole", !*whole),
            Self::TlsAsked {
                datagrams,
                version,
                answer,
            } => {
                let key = Key::of("tls asked")
                    .when("datagrams", *datagrams)
                    .number("version", Some(*version));
                match answer {
                    None => key,
                    Some(Answer::Unread) => key.when("unread", true),
                    Some(Answer::Refused(alert)) => key.number("refused", Some(*alert)),
                    Some(Answer::Again) => key.when("again", true),
                }
            }
            Self::TlsAborted {
                datagrams,
                version,
                suite,
            } => Key::of("tls aborted")
                .when("datagrams", *datagrams)
                .number("version", Some(*version))
                .number("suite", *suite),
            Self::Ssh { agreed, old_too } => {
                let [kex, host_key, to_server, to_client, mac_to_server, mac_to_client] = agreed;
                Key::of("ssh")
                    .text("kex", kex.as_deref())
                    .text("host key", host_key.as_deref())
                    .text("cipher to server", to_server.as_deref())
                    .text("cipher to client", to_client.as_deref())
                    .text("mac to server", mac_to_server.as_deref())
                    .text("mac to client", mac_to_client.as_deref())
                    .when("old too", *old_too)
            }
            Self::SshOther {
                version,
                one_side,
                old_too,
            } => Key::of("ssh other")
                .text("version", Some(version))
                .when("one side", *one_side)
                .when("old too", *old_too),
            Self::Ike(ike::Choice {
                old,
                encryption,
                prf,
                integrity,
                group,
                more_groups,
                authentication,
            }) => {
                let key = Key::of("ike")
                    .when("old", *old)
                    .number("encryption", encryption.map(|(cipher, _)| cipher))
                    .number("bits", encryption.and_then(|(_, bits)| bits))
                    .number("prf", *prf)
                    .number("integrity", *integrity)
                    .number("group", *group);
                more_groups
                    .iter()
                    .fold(key, |key, group| key.number("another group", Some(*group)))
                    .number("authentication", *authentication)
            }
            Self::WireGuard => Key::of("wireguard"),
            Self::Quic(version) => Key::of("quic").number("version", Some(*version)),
            Self::Esp => Key::of("esp"),
            Self::Ah => Key::of("ah"),
            Self::Ticket { answer, ticket } => Key::of("ticket")
                .number("answer", *answer)
                .number("ticket", *ticket),
        };
        key.0
    }
}

/// Parts with a name each, for an identifier. One that says nothing is left out.
struct Key(String);

impl Key {
    fn of(kind: &str) -> Self {
        Self(kind.to_string())
    }

    fn when(mut self, name: &str, holds: bool) -> Self {
        if holds {
            self.0.push('\0');
            self.0.push_str(name);
        }
        self
    }

    fn number(self, name: &str, value: Option<impl Into<u32>>) -> Self {
        let Some(value) = value else {
            return self;
        };
        let part = format!("{name}={}", value.into());
        self.when(&part, true)
    }

    /// With its length: a name that came over the network can hold any sign.
    fn text(self, name: &str, value: Option<&str>) -> Self {
        let Some(value) = value else {
            return self;
        };
        let part = format!("{name}={}:{value}", value.len());
        self.when(&part, true)
    }
}

/// How often and where something was agreed on.
#[derive(Debug, Default)]
struct Seen {
    connections: u64,
    /// For each server the first place in the file, and how often
    servers: BTreeMap<End, (u64, u64)>,
    more_servers: bool,
    /// In how many of the connections the client offered a post-quantum key
    /// exchange that was not taken
    offered: u64,
    software: BTreeSet<String>,
}

/// Everything seen in a capture, or in a log of Zeek or Suricata.
struct Traffic {
    rel: String,
    /// The log that it comes from ([`ZEEK_LOG`], [`SURICATA_LOG`]). The places
    /// are then lines
    log: Option<&'static str>,
    connections: HashMap<(End, End), Connection>,
    talks: BTreeMap<Talk, Seen>,
    /// Certificates by their bytes, with the server that sent them
    certificates: BTreeMap<Vec<u8>, (u64, End)>,
    held: usize,
    cut: bool,
    /// In how many tunnels the packet lies that is read now
    depth: u8,
}

/// The most tunnels in one another that are opened.
const MOST_TUNNELS: u8 = 4;
/// The kind of a whole Ethernet frame inside a tunnel (RFC 1701).
const ETHERNET_INSIDE: u16 = 0x6558;
/// The kind of a frame that MACsec encrypts (IEEE 802.1AE).
const MACSEC: u16 = 0x88e5;
/// The number of PPP for packets that are encrypted or compressed (RFC 3078).
const PPP_ENCRYPTED: u16 = 0x00fd;

const FIN: u8 = 1;
const SYN: u8 = 2;
const RST: u8 = 4;
const ACK: u8 = 16;

impl Traffic {
    fn new(rel: String) -> Self {
        Self {
            rel,
            log: None,
            connections: HashMap::new(),
            talks: BTreeMap::new(),
            certificates: BTreeMap::new(),
            held: 0,
            cut: false,
            depth: 0,
        }
    }

    /// One packet, by the kind of network it was taken from.
    fn packet(&mut self, at: u64, link: u32, packet: &[u8]) {
        let mut rest = Rest(packet);
        let kind = match link {
            // Ethernet: two addresses, then what is in it.
            1 => rest.take(12).and_then(|_| rest.u16()),
            // Loopback of BSD: a number for the family. The address family of
            // IPv6 differs from system to system, so the packet itself says.
            0 | 108 => rest.take(4).map(|_| 0),
            // IP without anything in front.
            12 | 14 | 101 | 228 | 229 => Some(0),
            // The two forms of "any interface" on Linux.
            113 => rest.take(14).and_then(|_| rest.u16()),
            276 => {
                let kind = rest.u16();
                rest.take(18).and(kind)
            }
            // PPP, and PPP on a serial line.
            9 | 50 => {
                if rest.0.starts_with(&[0xff, 3]) {
                    rest.take(2);
                }
                rest.u16().map(|kind| match kind {
                    0x0021 | 0x0057 => 0,
                    other => other,
                })
            }
            _ => {
                // Wi-Fi with its own frames, buses, and others.
                self.cut = true;
                return;
            }
        };
        if let Some(kind) = kind {
            self.frame(at, kind, rest);
        }
    }

    /// What a tunnel carries, by the kind it states: a packet or a whole
    /// frame. It is read like a packet of the capture itself.
    fn inside(&mut self, at: u64, kind: u16, rest: Rest<'_>) {
        if self.depth >= MOST_TUNNELS {
            self.cut = true;
            return;
        }
        self.depth += 1;
        self.frame(at, kind, rest);
        self.depth -= 1;
    }

    /// The content of a frame, by its EtherType. 0 stands for a packet that
    /// says itself which version of IP it has.
    fn frame(&mut self, at: u64, mut kind: u16, mut rest: Rest<'_>) {
        if kind == ETHERNET_INSIDE {
            let (Some(_), Some(next)) = (rest.take(12), rest.u16()) else {
                return;
            };
            kind = next;
        }
        // Tags of virtual networks, and labels.
        for _ in 0..4 {
            match kind {
                0x8100 | 0x88a8 | 0x9100 => {
                    rest.take(2);
                    let Some(next) = rest.u16() else { return };
                    kind = next;
                }
                0x8847 | 0x8848 => {
                    while let Some(label) = rest.u32() {
                        if label & 0x100 != 0 {
                            break;
                        }
                    }
                    kind = 0;
                }
                0x8864 => {
                    // PPP over Ethernet.
                    rest.take(6);
                    kind = match rest.u16() {
                        Some(0x0021 | 0x0057) => 0,
                        Some(next) => {
                            self.cut |= next == PPP_ENCRYPTED;
                            return;
                        }
                        None => return,
                    };
                }
                _ => break,
            }
        }
        if !matches!(kind, 0 | 0x0800 | 0x86dd) {
            // Frames that are encrypted as a whole hide what they carry.
            // Others, such as those of ARP, have nothing to say here.
            self.cut |= kind == MACSEC || kind == PPP_ENCRYPTED;
            return;
        }
        // A packet that is too short for what it says is left out.
        let _ = match rest.0.first().map(|byte| byte >> 4) {
            Some(4) => self.ip_4(at, rest),
            Some(6) => self.ip_6(at, rest),
            _ => None,
        };
    }

    fn ip_4(&mut self, at: u64, packet: Rest<'_>) -> Option<()> {
        let bytes = packet.0;
        let head = usize::from(bytes.first()? & 15) * 4;
        let stated = usize::from(u16::from_be_bytes([*bytes.get(2)?, *bytes.get(3)?]));
        let fragment = u16::from_be_bytes([*bytes.get(6)?, *bytes.get(7)?]);
        let protocol = *bytes.get(9)?;
        let address = |at: usize| {
            let four: [u8; 4] = bytes.get(at..at + 4)?.try_into().ok()?;
            Some(IpAddr::V4(Ipv4Addr::from(four)))
        };
        let (from, to) = (address(12)?, address(16)?);
        // The packet can be followed by filling, or be cut. A length of 0
        // stands in packets that the network card was to divide.
        let end = if stated == 0 { bytes.len() } else { stated };
        let missing = end.saturating_sub(bytes.len());
        let body = bytes.get(head..end.min(bytes.len()))?;
        if fragment & 0x1fff != 0 {
            // The rest of a packet that was divided is not put together.
            self.cut = true;
            return None;
        }
        self.transport(at, protocol, from, to, body, missing);
        Some(())
    }

    fn ip_6(&mut self, at: u64, packet: Rest<'_>) -> Option<()> {
        let bytes = packet.0;
        let stated = usize::from(u16::from_be_bytes([*bytes.get(4)?, *bytes.get(5)?]));
        let mut protocol = *bytes.get(6)?;
        let address = |at: usize| {
            let sixteen: [u8; 16] = bytes.get(at..at + 16)?.try_into().ok()?;
            Some(IpAddr::V6(Ipv6Addr::from(sixteen)))
        };
        let (from, to) = (address(8)?, address(24)?);
        let end = if stated == 0 {
            bytes.len()
        } else {
            40 + stated
        };
        let missing = end.saturating_sub(bytes.len());
        let mut rest = Rest(bytes.get(40..end.min(bytes.len()))?);
        for _ in 0..8 {
            match protocol {
                // Options, routing: the next kind, and a length in words of
                // eight bytes.
                0 | 43 | 60 => {
                    protocol = rest.u8()?;
                    let more = usize::from(rest.u8()?);
                    rest.take(6 + more * 8)?;
                }
                44 => {
                    protocol = rest.u8()?;
                    rest.u8()?;
                    if rest.u16()? & 0xfff8 != 0 {
                        self.cut = true;
                        return None;
                    }
                    rest.take(4)?;
                }
                _ => break,
            }
        }
        self.transport(at, protocol, from, to, rest.0, missing);
        Some(())
    }

    fn transport(
        &mut self,
        at: u64,
        protocol: u8,
        from: IpAddr,
        to: IpAddr,
        body: &[u8],
        missing: usize,
    ) {
        match protocol {
            6 => {
                self.tcp(at, from, to, body, missing);
            }
            17 => {
                self.udp(at, from, to, body);
            }
            50 => {
                self.saw(Talk::Esp, at, (to, 0), None);
            }
            51 => {
                self.saw(Talk::Ah, at, (to, 0), None);
                self.behind_ah(at, from, to, body, missing);
            }
            // IPv4 and IPv6 as they are, inside IP (RFC 2003, RFC 4213).
            4 | 41 => self.inside(at, 0, Rest(body)),
            47 => {
                self.gre(at, Rest(body));
            }
            // Ethernet inside IP (RFC 3378), L2TP and SCTP are not opened.
            97 | 115 | 132 => self.cut = true,
            _ => {}
        }
    }

    /// AH signs a packet and leaves it readable: the kind of what follows,
    /// and the length of the header in words of four bytes less two (RFC
    /// 4302, section 2).
    fn behind_ah(
        &mut self,
        at: u64,
        from: IpAddr,
        to: IpAddr,
        body: &[u8],
        missing: usize,
    ) -> Option<()> {
        let mut rest = Rest(body);
        let next = rest.u8()?;
        let words = usize::from(rest.u8()?);
        let inner = body.get((words + 2) * 4..)?;
        // One header alone is usual. More of them would only cost time.
        if matches!(next, 4 | 6 | 17 | 41 | 47) {
            self.transport(at, next, from, to, inner, missing);
        }
        Some(())
    }

    /// GRE (RFC 2784 and RFC 2890): four bytes, then what the first bits
    /// announce. Version 1 carries PPP (RFC 2637).
    fn gre(&mut self, at: u64, mut rest: Rest<'_>) -> Option<()> {
        let flags = rest.u16()?;
        let kind = rest.u16()?;
        let version = flags & 7;
        // A list of routes, from the first form of GRE (RFC 1701).
        if version > 1 || flags & 0x4000 != 0 {
            self.cut = true;
            return None;
        }
        // The check sum with two empty bytes, the key and the number.
        for bit in [0x8000, 0x2000, 0x1000] {
            if flags & bit != 0 {
                rest.take(4)?;
            }
        }
        if version == 1 {
            if flags & 0x0080 != 0 {
                rest.take(4)?;
            }
            if rest.is_empty() {
                return Some(());
            }
            if rest.0.starts_with(&[0xff, 3]) {
                rest.take(2);
            }
            // The number of the protocol, in one byte where it is odd.
            let protocol = match rest.u8()? {
                odd if odd & 1 == 1 => u16::from(odd),
                even => u16::from(even) << 8 | u16::from(rest.u8()?),
            };
            match protocol {
                0x0021 | 0x0057 => self.inside(at, 0, rest),
                PPP_ENCRYPTED => self.cut = true,
                _ => {}
            }
            return Some(());
        }
        match kind {
            0x0800 | 0x86dd | 0x8847 | 0x8848 | ETHERNET_INSIDE => self.inside(at, kind, rest),
            // The copies of a switch (ERSPAN) and anything else stay closed.
            _ => self.cut = true,
        }
        Some(())
    }

    /// The tunnels in UDP that networks of virtual machines and the copies of
    /// their traffic use: VXLAN (RFC 7348, section 5: a flag, a number of the
    /// network, and a whole frame; the port 8472 is the one that Linux takes
    /// unless it is told another, `vxlan_core.c`) and Geneve (RFC 8926,
    /// section 3.4: options, and the kind of what follows). Returns whether
    /// the datagram is one.
    fn tunnel(&mut self, at: u64, port: u16, data: &[u8]) -> bool {
        match (port, data) {
            (4789 | 8472, [8, 0, 0, 0, _, _, _, 0, frame @ ..]) => {
                self.inside(at, ETHERNET_INSIDE, Rest(frame));
                true
            }
            (6081, [first, _, high, low, _, _, _, 0, rest @ ..]) if *first >> 6 == 0 => {
                let options = usize::from(first & 0x3f) * 4;
                match rest.get(options..) {
                    Some(inner) => {
                        let kind = u16::from_be_bytes([*high, *low]);
                        self.inside(at, kind, Rest(inner));
                    }
                    None => self.cut = true,
                }
                true
            }
            // Of these ports, but in a form that is not read.
            (4789 | 6081, _) => {
                self.cut = true;
                true
            }
            _ => false,
        }
    }

    fn tcp(
        &mut self,
        at: u64,
        from: IpAddr,
        to: IpAddr,
        body: &[u8],
        missing: usize,
    ) -> Option<()> {
        let mut rest = Rest(body);
        let (from, to) = ((from, rest.u16()?), (to, rest.u16()?));
        let number = rest.u32()?;
        rest.u32()?;
        let head = usize::from(rest.u8()? >> 4) * 4;
        let flags = rest.u8()?;
        let mut data = body.get(head..)?;
        let (key, side) = if from <= to {
            ((from, to), 0)
        } else {
            ((to, from), 1)
        };
        if flags & SYN != 0 {
            // A new connection between the same two ends.
            // One with the number that this side began with is the same SYN
            // sent again or seen late (RFC 9293, section 3.8.1).
            let again = self
                .connections
                .get(&key)
                .and_then(|old| old.halves.get(side))
                .is_some_and(|half| half.start == Some(number.wrapping_add(1)));
            if flags & ACK == 0 && !again {
                if let Some(mut old) = self.connections.remove(&key) {
                    self.held = self.held.saturating_sub(old.held);
                    self.read_connection(&key, &mut old, true);
                }
            }
            let connection = self.connection(key, at)?;
            connection.opener = Some(if flags & ACK == 0 { side } else { 1 - side });
            connection
                .halves
                .get_mut(side)?
                .open(number.wrapping_add(1));
            return Some(());
        }
        if flags & RST != 0 {
            // Data in it is a remark on the reason (RFC 9293, section 3.5.3).
            data = &[];
        }
        let ends = flags & (FIN | RST) != 0;
        if data.is_empty() && !(ends && self.connections.contains_key(&key)) {
            return None;
        }
        let connection = self.connection(key, at)?;
        if connection.done {
            return None;
        }
        let half = connection.halves.get_mut(side)?;
        let (was_closed, joins) = (half.closed(), half.joins);
        let before = half.held();
        if !data.is_empty() {
            half.take(number, data, missing);
        }
        // Where the capture kept only the front of the packet, what it held is
        // not known.
        if ends && (missing == 0 || flags & RST != 0) {
            let length = u32::try_from(data.len()).unwrap_or(0);
            half.end = Some(number.wrapping_add(length));
        }
        let closes = half.closed() && (!was_closed || half.joins != joins);
        // It can be less as well: two copies of the same bytes became one.
        let after = half.held();
        connection.held = (connection.held + after).saturating_sub(before);
        self.held = (self.held + after).saturating_sub(before);
        self.advance(&key, side, closes);
        Some(())
    }

    /// The connection between two ends, made where there is none yet.
    fn connection(&mut self, key: (End, End), at: u64) -> Option<&mut Connection> {
        if !self.connections.contains_key(&key)
            && (self.connections.len() >= MOST_CONNECTIONS || self.held >= MOST_HELD)
        {
            self.cut = true;
            return None;
        }
        Some(
            self.connections
                .entry(key)
                .or_insert_with(|| Connection::new(at)),
        )
    }

    /// Read what is there of a connection when enough came since the last
    /// time, or when a side `closes` it.
    fn advance(&mut self, key: &(End, End), side: usize, closes: bool) {
        let Some(connection) = self.connections.get_mut(key) else {
            return;
        };
        // The end of the handshake got lost, and the data goes on. Where much
        // is held already, nobody waits for it.
        let late = connection.answered.is_some_and(|held| {
            self.held >= MOST_HELD || connection.held > held.saturating_add(MOST_AFTER_ANSWER)
        });
        // The start of a side can still come where only what follows it is
        // there. Such a connection is kept for the end of the capture.
        let over = closes
            && connection.over()
            && (self.held >= MOST_HELD / 2 || !connection.halves.iter().any(Half::lacks_start));
        let mut due = late || over;
        for (index, half) in connection.halves.iter_mut().enumerate() {
            let len = half.data.len();
            // This side has more by a good part, or the other side answers
            // and so this one has said what it had to say.
            let more = if index == side {
                closes || len > half.tried + half.tried / 4
            } else {
                len > half.tried
            };
            if more && half.tries < MOST_TRIES {
                half.tried = len;
                half.tries += 1;
                due = true;
            }
            due |= len >= MOST_OF_SIDE;
        }
        if !due {
            return;
        }
        let Some(mut connection) = self.connections.remove(key) else {
            return;
        };
        let full = late
            || over
            || connection
                .halves
                .iter()
                .any(|half| half.data.len() >= MOST_OF_SIDE);
        if self.read_connection(key, &mut connection, full) || full {
            self.held = self.held.saturating_sub(connection.held);
            connection.held = 0;
            connection.close();
        }
        self.connections.insert(*key, connection);
    }

    /// Read a connection. Returns whether nothing more is to be learned from
    /// it. With `last` nothing more will come.
    fn read_connection(&mut self, key: &(End, End), c: &mut Connection, last: bool) -> bool {
        if c.done {
            return true;
        }
        if last {
            c.halves.iter_mut().for_each(Half::settle);
        }
        let (one, two) = c.sides();
        if ssh::starts(&one.data) || ssh::starts(&two.data) {
            return self.read_ssh(key, c, last);
        }
        // TLS: the side with a ServerHello is the server.
        let mut hopeless = 0;
        let mut begun = false;
        let mut seen = Handshake::default();
        for (side, half) in c.halves.iter().enumerate() {
            let at = match tls::start(&half.data) {
                Read::Done(at) => at,
                Read::No => {
                    hopeless += 1;
                    continue;
                }
                Read::More => continue,
            };
            begun = true;
            let Some(stream) = half.data.get(at..) else {
                continue;
            };
            // The handshake says by its first message who speaks.
            let from_server = matches!(stream, [22, _, _, _, _, 2, ..])
                || matches!(stream, [high, _, 4, ..] if high & 0x80 != 0);
            let closed = half.closed();
            if from_server {
                match tls::server(stream) {
                    Read::Done((server, course)) => {
                        let course = tls::Course { closed, ..course };
                        seen.answered = Some((side, server, course));
                    }
                    Read::No => hopeless += 1,
                    Read::More => {}
                }
            } else {
                match tls::client(stream) {
                    Read::Done((client, course)) => {
                        let course = tls::Course { closed, ..course };
                        seen.asked = Some((side, client, course));
                    }
                    Read::No => hopeless += 1,
                    Read::More => {}
                }
            }
        }
        if let (None, Some((side, ..))) = (&seen.answered, &seen.asked) {
            let other = c.halves.get(1 - side);
            seen.instead = other.and_then(|half| {
                tls::refusal(&half.data)
                    .map(Answer::Refused)
                    .or_else(|| half.spoke().then_some(Answer::Unread))
            });
        }
        // Not the server is to blame where bytes of the capture have no place.
        self.cut |= last && begun && seen.answered.is_none() && c.halves.iter().any(Half::unplaced);
        self.saw_handshake(key, c, seen, last) || hopeless == 2
    }

    /// Say what came of a handshake of TLS. Returns whether that is known.
    /// With `last` nothing more will come.
    fn saw_handshake(
        &mut self,
        key: &(End, End),
        c: &mut Connection,
        seen: Handshake,
        last: bool,
    ) -> bool {
        let end = |side: usize| if side == 0 { key.0 } else { key.1 };
        let datagrams = seen.datagrams;
        if let Some((side, server, said)) = seen.answered {
            let (client, course) = seen
                .asked
                .map_or_else(Default::default, |(_, client, course)| {
                    (Some(client), course)
                });
            let early = client.as_ref().is_some_and(|client| client.early);
            let reached = tls::reached(&server, said, course, early);
            if reached == tls::Reached::Open && !last {
                if server.whole {
                    c.answered.get_or_insert(c.held);
                }
                return false;
            }
            self.saw_tls(datagrams, c.first, end(side), server, reached, client);
            return true;
        }
        let Some((side, client, _)) = seen.asked else {
            return false;
        };
        // Without its start a side may have said something before the alert.
        let refused = matches!(seen.instead, Some(Answer::Refused(_)))
            && (datagrams || c.halves.get(1 - side).is_some_and(|half| half.opened));
        if !last && !refused {
            return false;
        }
        let talk = Talk::TlsAsked {
            datagrams,
            version: client.version,
            answer: seen.instead,
        };
        self.saw(talk, c.first, end(1 - side), None);
        true
    }

    fn read_ssh(&mut self, key: &(End, End), c: &Connection, last: bool) -> bool {
        let end = |side: usize| if side == 0 { key.0 } else { key.1 };
        let (one, two) = c.sides();
        // Without the start of the connection the lower port is the server.
        let server = c
            .opener
            .map_or(usize::from(key.1 .1 < key.0 .1), |opener| 1 - opener);
        let sides = [ssh::side(&one.data, last), ssh::side(&two.data, last)];
        let whole = |side: &Read<ssh::Side>| match side {
            Read::Done(side) => side.lists.is_some() || ssh::is_old(&side.version),
            _ => false,
        };
        self.cut |= last && !sides.iter().all(whole) && c.halves.iter().any(Half::unplaced);
        let [first, second] = &sides;
        let (server_side, client_side) = if server == 0 {
            (first, second)
        } else {
            (second, first)
        };
        let (talk, software) = match (client_side, server_side) {
            (Read::Done(client), Read::Done(server)) => {
                let (version, old_too) = ssh::spoken(Some(&client.version), Some(&server.version));
                let talk = match ssh::agreed(client, server) {
                    Some(agreed) => Talk::Ssh { agreed, old_too },
                    None => Talk::SshOther {
                        version,
                        one_side: false,
                        old_too,
                    },
                };
                (talk, Some(server.software.clone()))
            }
            (Read::More, _) | (_, Read::More) if !last => return false,
            (_, Read::Done(server)) => {
                let (version, old_too) = ssh::spoken(None, Some(&server.version));
                let talk = Talk::SshOther {
                    version,
                    one_side: true,
                    old_too,
                };
                (talk, Some(server.software.clone()))
            }
            (Read::Done(client), _) => {
                let (version, old_too) = ssh::spoken(Some(&client.version), None);
                let talk = Talk::SshOther {
                    version,
                    one_side: true,
                    old_too,
                };
                (talk, None)
            }
            _ => {
                // A line with the version that is cut off, or names none that
                // is known here.
                self.cut = true;
                return true;
            }
        };
        if let Some(seen) = self.saw(talk, c.first, end(server), None) {
            if let Some(software) = software.filter(|s| !s.is_empty()) {
                if seen.software.len() < 8 {
                    seen.software.insert(software);
                }
            }
        }
        true
    }

    fn udp(&mut self, at: u64, from: IpAddr, to: IpAddr, body: &[u8]) -> Option<()> {
        let mut rest = Rest(body);
        let (from, to) = ((from, rest.u16()?), (to, rest.u16()?));
        rest.u32()?;
        let data = rest.0;
        if [from.1, to.1].iter().any(|port| matches!(port, 500 | 4500)) {
            if let Some(choice) = ike::answer(data) {
                self.saw(Talk::Ike(choice), at, from, None);
            } else if from.1 == 4500 && to.1 == 4500 && !data.starts_with(&[0, 0, 0, 0]) {
                // Encrypted packets inside UDP. One byte alone keeps a
                // connection open.
                if data.len() > 1 {
                    self.saw(Talk::Esp, at, to, None);
                }
            }
            return Some(());
        }
        if self.tunnel(at, to.1, data) {
            return Some(());
        }
        if tls::Datagrams::is_one(data) || self.connections.contains_key(&ends(from, to).0) {
            return self.dtls(at, from, to, data);
        }
        match data {
            // The answer to a first message of WireGuard.
            [2, 0, 0, 0, ..] if data.len() == 92 => {
                self.saw(Talk::WireGuard, at, from, None);
            }
            // The first packet of QUIC, with its version. The one of the
            // client fills up to 1,200 bytes (RFC 9000, section 14.1).
            [first, a, b, c, d, ..] if first & 0xc0 == 0xc0 && data.len() >= 1200 => {
                let version = u32::from_be_bytes([*a, *b, *c, *d]);
                if matches!(version, 1 | 0x6b33_43cf) && to.1 < from.1 {
                    self.saw(Talk::Quic(version), at, to, None);
                }
            }
            _ => {}
        }
        Some(())
    }

    fn dtls(&mut self, at: u64, from: End, to: End, data: &[u8]) -> Option<()> {
        let (key, side) = ends(from, to);
        let connection = self.connection(key, at)?;
        if connection.done {
            return None;
        }
        let half = connection.halves.get_mut(side)?;
        let before = half.datagrams.held();
        let news = half.datagrams.add(data);
        let grown = half.datagrams.held().saturating_sub(before);
        connection.held += grown;
        self.held += grown;
        if !news {
            return None;
        }
        let mut connection = self.connections.remove(&key)?;
        if self.read_datagrams(&key, &mut connection, false) {
            self.held = self.held.saturating_sub(connection.held);
            connection.held = 0;
            connection.close();
        }
        self.connections.insert(key, connection);
        Some(())
    }

    /// Read a connection of DTLS. Returns whether nothing more is to be
    /// learned from it. With `last` nothing more will come.
    fn read_datagrams(&mut self, key: &(End, End), c: &mut Connection, last: bool) -> bool {
        let mut seen = Handshake {
            datagrams: true,
            ..Handshake::default()
        };
        for (side, half) in c.halves.iter().enumerate() {
            if let Read::Done((server, course)) = half.datagrams.server() {
                seen.answered = Some((side, server, course));
            } else if let Some((client, course)) = half.datagrams.client() {
                seen.asked = Some((side, client, course));
            }
        }
        if let (None, Some((side, ..))) = (&seen.answered, &seen.asked) {
            let other = c.halves.get(1 - side).map(|half| &half.datagrams);
            seen.instead = other.and_then(|said| {
                said.alert.map(Answer::Refused).or_else(|| {
                    if said.asks_again() {
                        Some(Answer::Again)
                    } else {
                        (said.held() > 0).then_some(Answer::Unread)
                    }
                })
            });
        }
        self.saw_handshake(key, c, seen, last)
    }

    /// Count something that was agreed on.
    fn saw(
        &mut self,
        talk: Talk,
        at: u64,
        server: End,
        offered: Option<bool>,
    ) -> Option<&mut Seen> {
        if !self.talks.contains_key(&talk) && self.talks.len() >= MOST_TALKS {
            self.cut = true;
            return None;
        }
        let seen = self.talks.entry(talk).or_default();
        seen.connections += 1;
        seen.offered += u64::from(offered == Some(true));
        if let Some((first, count)) = seen.servers.get_mut(&server) {
            *first = at.min(*first);
            *count += 1;
        } else if seen.servers.len() < MOST_SERVERS {
            seen.servers.insert(server, (at, 1));
        } else {
            seen.more_servers = true;
        }
        Some(seen)
    }

    fn saw_tls(
        &mut self,
        datagrams: bool,
        at: u64,
        server: End,
        answer: tls::Server,
        reached: tls::Reached,
        asked: Option<tls::Client>,
    ) {
        for certificate in answer.certificates {
            if self.certificates.len() >= MOST_CERTIFICATES {
                self.cut = true;
                break;
            }
            let place = self.certificates.entry(certificate).or_insert((at, server));
            *place = (*place).min((at, server));
        }
        // A handshake that did not come to its end agrees on nothing.
        let nothing = if reached == tls::Reached::BrokenOff {
            Some(Talk::TlsAborted {
                datagrams,
                version: answer.version,
                suite: answer.suite,
            })
        } else {
            answer.retry.then_some(Talk::TlsAsked {
                datagrams,
                version: answer.version,
                answer: Some(Answer::Again),
            })
        };
        if let Some(talk) = nothing {
            self.saw(talk, at, server, None);
            return;
        }
        // The client offered a post-quantum group and the server took
        // another.
        let post_quantum = |group: u16| {
            group_name(group)
                .and_then(tls_names::group)
                .is_some_and(|spec| spec.class() != crate::model::Class::ClassicalPublicKey)
        };
        let not_taken = asked
            .is_some_and(|client| client.groups.iter().any(|group| post_quantum(*group)))
            && !answer.group.is_some_and(post_quantum);
        let talk = Talk::Tls {
            datagrams,
            version: answer.version,
            suite: answer.suite,
            group: answer.group,
            modulus: answer.modulus,
            scheme: answer.scheme,
            resumed: answer.resumed,
            whole: reached == tls::Reached::End,
        };
        self.saw(talk, at, server, Some(not_taken));
    }

    /// The end of the capture: read what is left of every connection.
    fn finish(&mut self) {
        let connections = std::mem::take(&mut self.connections);
        for (key, mut connection) in connections {
            if connection.done {
                continue;
            }
            if !self.read_connection(&key, &mut connection, true) {
                self.read_datagrams(&key, &mut connection, true);
            }
        }
    }
}

/// The key of a connection, and on which side of it the sender stands.
fn ends(from: End, to: End) -> ((End, End), usize) {
    if from <= to {
        ((from, to), 0)
    } else {
        ((to, from), 1)
    }
}

impl Half {
    /// Whether this side said anything.
    fn spoke(&self) -> bool {
        !self.data.is_empty() || !self.waiting.is_empty()
    }

    /// Whether this side closed the connection or broke it off, and nothing
    /// that it sent before is missing.
    fn closed(&self) -> bool {
        self.end.is_some()
            && self.end == self.next
            && self.waiting.is_empty()
            && (self.opened || self.before.is_empty())
    }

    /// How many bytes are kept.
    fn held(&self) -> usize {
        let parts = self.waiting.values().chain(self.before.values());
        self.data.len() + parts.map(Vec::len).sum::<usize>()
    }

    /// A SYN says the number of the first byte.
    fn open(&mut self, first: u32) {
        if let Some(start) = self.start.filter(|_| !self.data.is_empty()) {
            let behind = usize::try_from(start.wrapping_sub(first)).unwrap_or(usize::MAX);
            if behind == 0 || (!self.opened && behind <= MOST_OF_SIDE) {
                // It came late or twice, and what is there stays.
                self.opened = behind == 0;
                return;
            }
        }
        self.start = Some(first);
        self.next = Some(first);
        self.opened = true;
    }

    /// Whether the data is seen to begin with a handshake.
    fn begins(data: &[u8]) -> bool {
        matches!(tls::start(data), Read::Done(_)) || matches!(ssh::side(data, true), Read::Done(_))
    }

    /// Whether there may be something before what this side said.
    fn lacks_start(&self) -> bool {
        !self.opened && self.spoke() && !Self::begins(&self.data)
    }

    /// Whether there are bytes that have no place, because others between
    /// them are missing.
    fn unplaced(&self) -> bool {
        self.lost || !self.waiting.is_empty() || (!self.opened && !self.before.is_empty())
    }

    /// Put a segment in its place.
    fn take(&mut self, number: u32, data: &[u8], missing: usize) {
        let start = *self.start.get_or_insert(number);
        // Without a SYN the first segment in the capture need not be the first
        // one sent (RFC 9293, section 3.10.7.4).
        let behind = start.wrapping_sub(number);
        if self.opened || behind == 0 || behind >= 0x8000_0000 {
            self.place(number, data, missing);
            return;
        }
        let behind = usize::try_from(behind).unwrap_or(usize::MAX);
        if behind > MOST_OF_SIDE {
            // So far behind it is of an older connection.
            self.lost = true;
            return;
        }
        let (front, tail) = data.split_at(behind.min(data.len()));
        if !tail.is_empty() {
            self.place(start, tail, missing);
        }
        self.place_before(number, front);
        self.join(start);
    }

    /// Keep a segment that lies before the start.
    fn place_before(&mut self, number: u32, front: &[u8]) {
        if self
            .before
            .get(&number)
            .is_some_and(|known| known.len() >= front.len())
        {
            return;
        }
        if self.before.len() >= MOST_WAITING
            || self.joins >= MOST_WAITING
            || self.held() + front.len() > MOST_OF_SIDE
        {
            self.lost = true;
            return;
        }
        self.before.insert(number, front.to_vec());
    }

    /// Put in front of the data what reaches up to it.
    fn join(&mut self, mut start: u32) {
        let behind = |start: u32, number: u32| {
            usize::try_from(start.wrapping_sub(number)).unwrap_or(usize::MAX)
        };
        let mut parts = Vec::new();
        loop {
            let reaches = self
                .before
                .iter()
                .find(|(number, part)| part.len() >= behind(start, **number))
                .map(|(number, _)| *number);
            let Some(number) = reaches else {
                break;
            };
            let Some(mut part) = self.before.remove(&number) else {
                break;
            };
            part.truncate(behind(start, number));
            parts.push(part);
            start = number;
            // What lies behind the start by now is there already.
            self.before
                .retain(|number, _| (1..=MOST_OF_SIDE).contains(&behind(start, *number)));
        }
        if parts.is_empty() {
            return;
        }
        parts.reverse();
        self.data.splice(..0, parts.concat());
        self.start = Some(start);
        self.joins += 1;
        // It begins in another way, so it is worth another look.
        self.tried = 0;
        self.tries = self.tries.min(MOST_TRIES - 1);
    }

    /// Nothing more will come. Where no handshake begins in the data, but one
    /// does in what lies before a gap, that is what is read.
    fn settle(&mut self) {
        let Some(start) = self.start.filter(|_| !self.opened) else {
            return;
        };
        if self.before.is_empty() || Self::begins(&self.data) {
            return;
        }
        self.lost = true;
        let mut parts: Vec<(usize, Vec<u8>)> = std::mem::take(&mut self.before)
            .into_iter()
            .map(|(number, part)| {
                let behind = usize::try_from(start.wrapping_sub(number));
                (behind.unwrap_or(usize::MAX), part)
            })
            .collect();
        parts.sort_by_key(|part| std::cmp::Reverse(part.0));
        // Each run with how far its end lies behind the start.
        let mut runs: Vec<(usize, Vec<u8>)> = Vec::new();
        for (behind, part) in parts {
            let end = behind.saturating_sub(part.len());
            match runs.last_mut() {
                Some((until, run)) if behind >= *until => {
                    if let Some(more) = part.get(behind - *until..) {
                        run.extend_from_slice(more);
                        *until = end;
                    }
                }
                _ => runs.push((end, part)),
            }
        }
        if let Some((_, run)) = runs.into_iter().find(|(_, run)| Self::begins(run)) {
            self.data = run;
            self.end = None;
        }
    }

    /// Put a segment in its place that does not lie before the start.
    fn place(&mut self, number: u32, data: &[u8], missing: usize) {
        let next = *self.next.get_or_insert(number);
        // The numbers go round: half of them lie ahead.
        let ahead = number.wrapping_sub(next);
        if ahead == 0 {
            self.append(data);
        } else if ahead < 0x8000_0000 {
            let known = self.waiting.get(&number).map(Vec::len);
            if known.is_some_and(|known| known >= data.len()) {
                return;
            }
            let waits = (known.is_some() || self.waiting.len() < MOST_WAITING)
                && self.data.len() + data.len() <= MOST_OF_SIDE
                && usize::try_from(ahead).is_ok_and(|ahead| ahead <= MOST_OF_SIDE);
            if waits {
                self.waiting.insert(number, data.to_vec());
            } else {
                self.lost = true;
            }
            return;
        } else {
            // Sent again. What is new in it is taken.
            let known = usize::try_from(next.wrapping_sub(number)).unwrap_or(usize::MAX);
            match data.get(known..) {
                Some(new) if !new.is_empty() => self.append(new),
                _ => return,
            }
        }
        if missing > 0 {
            // The capture kept only the front of the packet: what follows has
            // no place any more.
            self.next = Some(next.wrapping_add(0x7fff_ffff));
            self.waiting.clear();
            return;
        }
        // Those that reach up to here can begin before it: what was sent again
        // may be divided in another way (RFC 9293, section 3.10.7.4).
        while let Some(next) = self.next {
            let behind = |number: u32| next.wrapping_sub(number);
            let reaches = self
                .waiting
                .keys()
                .copied()
                .find(|number| behind(*number) < 0x8000_0000);
            let Some(number) = reaches else {
                break;
            };
            let data = self.waiting.remove(&number).unwrap_or_default();
            let known = usize::try_from(behind(number)).unwrap_or(usize::MAX);
            if let Some(more) = data.get(known..) {
                self.append(more);
            }
        }
    }

    fn append(&mut self, data: &[u8]) {
        let room = MOST_OF_SIDE.saturating_sub(self.data.len());
        self.data
            .extend_from_slice(data.get(..room.min(data.len())).unwrap_or(data));
        let length = u32::try_from(data.len()).unwrap_or(0);
        self.next = self.next.map(|next| next.wrapping_add(length));
    }
}

/// The registered name of a TLS group.
fn group_name(number: u16) -> Option<&'static str> {
    iana::tls_groups()
        .find(|(n, ..)| *n == number)
        .map(|(_, name, _)| name)
}

/// An address with its port, as it is written in a report.
fn server_words(server: &End) -> String {
    match server {
        (address, 0) => address.to_string(),
        (address, port) => format!("{address}, port {port}"),
    }
}

/// The parts of an entry that is being made.
struct Entry {
    name: String,
    protocol: ProtocolAsset,
    notes: Vec<(&'static str, String)>,
    /// Role and algorithm
    algorithms: Vec<(&'static str, AlgorithmSpec)>,
    basis: Basis,
}

impl Entry {
    fn new(name: String, kind: ProtocolType, version: Option<&str>) -> Self {
        Self {
            name,
            protocol: ProtocolAsset::new(kind, version),
            notes: Vec::new(),
            algorithms: Vec::new(),
            basis: Basis::Read,
        }
    }

    fn note(&mut self, name: &'static str, value: impl Into<String>) {
        self.notes.push((name, value.into()));
    }

    /// An algorithm by its name. A name that is not known is said to be so.
    fn named(&mut self, role: &'static str, name: &str, spec: Option<AlgorithmSpec>) {
        let spec = spec.unwrap_or_else(|| AlgorithmSpec::unknown(name));
        self.algorithms.push((role, spec));
    }
}

impl Traffic {
    /// Write what was seen into the result.
    fn report(self, cx: &Ctx<'_>, out: &mut Found) {
        let (rel, log) = (self.rel, self.log);
        let depth = cx.limits.der_max_depth;
        for (der, (at, server)) in &self.certificates {
            let place = Occurrence::at(&rel).offset(*at).context(format!(
                "sent in clear text by the server {}",
                server_words(server)
            ));
            // What is not one is left out: it only stood in the place of one.
            if x509::certificate(der, "X.509 (DER)", "", cx.now_unix, depth, &place, out).is_none()
            {
                out.partly_read = true;
            }
        }
        for (talk, seen) in &self.talks {
            let mut entry = match talk {
                Talk::Tls { .. } => tls_entry(talk, seen, log),
                Talk::TlsAsked {
                    datagrams,
                    version,
                    answer,
                } => asked_entry(*datagrams, *version, *answer),
                Talk::Ssh { agreed, .. } => ssh_entry(agreed),
                Talk::SshOther {
                    version, one_side, ..
                } => ssh_other(version, *one_side, log),
                Talk::Ike(choice) => ike_entry(choice, log),
                Talk::TlsAborted {
                    datagrams,
                    version,
                    suite,
                } => logged::aborted(*datagrams, *version, *suite),
                Talk::Ticket { answer, ticket } => logged::ticket(*answer, *ticket),
                Talk::WireGuard => {
                    let mut entry = Entry::new(
                        "WireGuard, seen in a capture".to_string(),
                        ProtocolType::Other,
                        None,
                    );
                    for (role, name) in [
                        ("keyExchange", "X25519"),
                        ("encryption", "ChaCha20-Poly1305"),
                        ("hash", "BLAKE2s-256"),
                    ] {
                        entry.named(role, name, names::parse(name));
                    }
                    entry
                }
                Talk::Quic(version) => {
                    let mut entry = Entry::new(
                        "QUIC, seen in a capture".to_string(),
                        ProtocolType::Quic,
                        Some(if *version == 1 { "1" } else { "2" }),
                    );
                    entry.basis = Basis::Mentioned;
                    entry.note(
                        "capture.notSeen",
                        "its TLS 1.3 handshake, which is not in clear text",
                    );
                    entry
                }
                Talk::Esp | Talk::Ah => {
                    let name = if *talk == Talk::Esp { "ESP" } else { "AH" };
                    let mut entry = Entry::new(
                        format!("IPsec traffic ({name}), seen in a capture"),
                        ProtocolType::Ipsec,
                        None,
                    );
                    entry.basis = Basis::Mentioned;
                    entry.note(
                        "capture.notSeen",
                        if *talk == Talk::Esp {
                            "its algorithms, which are agreed on inside IKE, and what the \
                             packets carry"
                        } else {
                            "its algorithms, which are agreed on inside IKE"
                        },
                    );
                    entry
                }
            };
            if let Talk::Ssh { old_too: true, .. } | Talk::SshOther { old_too: true, .. } = talk {
                entry.note(
                    "protocol.weakVersion",
                    "The server says that it also takes SSH protocol 1 (version 1.99)",
                );
            }
            if !seen.software.is_empty() {
                let list: Vec<&str> = seen.software.iter().map(String::as_str).collect();
                entry.note("ssh.software", list.join(", "));
            }
            emit(&rel, log, talk, seen, entry, out);
        }
    }
}

fn emit(
    rel: &str,
    log: Option<&'static str>,
    talk: &Talk,
    seen: &Seen,
    entry: Entry,
    out: &mut Found,
) {
    let words = |text: &str| {
        if let Some(log) = log {
            text.replace("seen in a capture", &format!("in a {log}"))
                .replace("in this capture", "in this log")
        } else {
            text.to_string()
        }
    };
    let id = keys::public_id(format!("network capture\0{rel}\0{}", talk.key()).as_bytes());
    let reference = format!("crypto/protocol/capture/{id}");
    let mut places = seen.servers.iter().map(|(server, (at, count))| {
        let many = match (talk, count) {
            (Talk::Esp | Talk::Ah, 1) => "1 packet".to_string(),
            (Talk::Esp | Talk::Ah, n) => format!("{n} packets"),
            (Talk::Ticket { .. }, 1) => "1 ticket".to_string(),
            (Talk::Ticket { .. }, n) => format!("{n} tickets"),
            (Talk::TlsAborted { .. }, 1) => "1 handshake".to_string(),
            (Talk::TlsAborted { .. }, n) => format!("{n} handshakes"),
            (_, 1) => "1 connection".to_string(),
            (_, n) => format!("{n} connections"),
        };
        let place = Occurrence::at(rel);
        let place = if log.is_some() {
            place.line(u32::try_from(*at).unwrap_or(u32::MAX))
        } else {
            place.offset(*at)
        };
        place.context(if *server == NO_SERVER {
            format!("{many}; the log does not say which side is the server")
        } else {
            format!("server {}: {many}", server_words(server))
        })
    });
    let Some(first) = places.next() else {
        return;
    };
    let mut protocol = entry.protocol;
    for (role, spec) in entry.algorithms {
        let basis = match spec.family {
            Family::Unknown => Basis::Assumed,
            _ if log.is_some() => Basis::Reported,
            Family::Rsa | Family::Dh | Family::Aes if spec.key_bits.is_none() => Basis::FamilyOnly,
            _ => Basis::Read,
        };
        let target = keys::emit_algorithm(out, &spec, basis, &first, &[], None);
        out.uses(&reference, &target);
        let link = Related::new(role, &target);
        if !protocol.related.contains(&link) {
            protocol.related.push(link);
        }
    }
    // What a log says is reported: this tool did not see the packets.
    let basis = match entry.basis {
        Basis::Read if log.is_some() => Basis::Reported,
        basis => basis,
    };
    let mut asset = Asset::new(
        reference,
        words(&entry.name),
        AssetKind::Protocol(Box::new(protocol)),
        basis,
        first,
    )
    .with("kind", "observed-connection")
    .with(FOUND_BY, log.unwrap_or(CAPTURE));
    if !matches!(
        talk,
        Talk::Esp | Talk::Ah | Talk::Ticket { .. } | Talk::TlsAborted { .. }
    ) {
        asset = asset.with("capture.connections", seen.connections.to_string());
    }
    if seen.more_servers {
        asset = asset.with(
            "capture.servers",
            format!("more than {MOST_SERVERS}, the first of them are listed"),
        );
    }
    for (name, value) in entry.notes {
        asset = asset.with(name, words(&value));
    }
    let more: Vec<Occurrence> = places.collect();
    out.add(asset.clone());
    for place in more {
        let mut again = asset.clone();
        again.occurrences = vec![place];
        again.occurrence_total = 1;
        out.add(again);
    }
}

/// Whether a suite has no key exchange group: its client encrypts a secret to
/// the RSA key of the server, or both sides hold one.
fn encrypts_to_the_certificate(suite: Option<u16>) -> bool {
    suite.is_some_and(|suite| {
        let [high, low] = suite.to_be_bytes();
        iana::tls_suite_by_id(high, low).is_some_and(|known| {
            ["TLS_RSA_", "TLS_PSK_"]
                .iter()
                .any(|start| known.name.starts_with(start))
        })
    })
}

/// A client asked, and the server agreed on nothing. The version is the
/// highest that the client offered, or the one that the server named.
fn asked_entry(datagrams: bool, version: u16, answer: Option<Answer>) -> Entry {
    let unknown = "the answer of the server, and so what was agreed on";
    let (what, not_seen) = match answer {
        None => ("without an answer".to_string(), unknown),
        Some(Answer::Unread) => ("the answer could not be read".to_string(), unknown),
        Some(Answer::Refused(alert)) => (
            format!("refused by the server ({})", tls::alert_name(alert)),
            "a connection: the server refused it, so nothing was agreed on",
        ),
        Some(Answer::Again) => (
            "the server asked the client to start again".to_string(),
            "the next answer of the server, and so what was agreed on",
        ),
    };
    let kind = if datagrams {
        ProtocolType::Dtls
    } else {
        ProtocolType::Tls
    };
    let name = tls::version_name(version);
    let mut entry = Entry::new(format!("{name} asked for in a capture, {what}"), kind, None);
    entry.basis = Basis::Mentioned;
    entry.note("capture.notSeen", not_seen);
    entry
}

fn tls_entry(talk: &Talk, seen: &Seen, log: Option<&'static str>) -> Entry {
    let Talk::Tls {
        datagrams,
        version,
        suite,
        group,
        modulus,
        scheme,
        resumed,
        whole,
    } = talk
    else {
        return Entry::new(String::new(), ProtocolType::Unknown, None);
    };
    let version_words = tls::version_name(*version);
    let kind = if *datagrams {
        ProtocolType::Dtls
    } else {
        ProtocolType::Tls
    };
    let number = version_words.split(' ').nth(1).map(str::to_string);
    let mut entry = Entry::new(String::new(), kind, number.as_deref());
    let mut words = vec![version_words.clone()];
    let mut not_seen: Vec<&str> = Vec::new();
    if let Some(suite) = suite {
        let [high, low] = suite.to_be_bytes();
        let registered = iana::tls_suite_by_id(high, low);
        // From TLS 1.2 on the message says how the server signed. Where it was
        // not read, the word of the suite is all there is.
        if log.is_none()
            && !resumed
            && scheme.is_none()
            && matches!(*version, 0x0303 | 0xfefd)
            && registered.as_ref().is_some_and(|suite| {
                let exchange = suite.name.split("_WITH_").next().unwrap_or_default();
                exchange.contains("DHE_") && !exchange.contains("_PSK")
            })
        {
            not_seen.push("how the server signed, of which the suite names only the kind of key");
        }
        let read = registered
            .as_ref()
            .and_then(|suite| tls_names::suite(suite.name));
        let code = vec![format!("0x{high:02X}"), format!("0x{low:02X}")];
        if let (Some(registered), Some((_, mut parts))) = (registered, read) {
            words.push(registered.name.to_string());
            // The name of a suite says only which kind of key signs. The
            // signature itself stands in the message of the key exchange
            // (RFC 5246, section 7.4.3), and with an RSA key it can be PSS
            // (RFC 8446, section 4.2.3). Where it was read, the word of the
            // suite is no second signature, on the entry and in the suite's
            // own list: each algorithm in that list counts as relied on.
            if scheme.is_some() {
                parts.authentication = None;
            }
            let mut listed = CipherSuite {
                name: Some(registered.name.to_string()),
                identifiers: code,
                ..CipherSuite::default()
            };
            for spec in parts.algorithms() {
                listed.algorithms.push(Asset::algorithm_ref(spec));
                entry.algorithms.push(("algorithm", spec.clone()));
            }
            let why = format!("{} was agreed on in this capture", registered.name);
            if parts.null_cipher {
                entry.note("protocol.noEncryption", why.clone());
                if parts.tls13 {
                    entry.note(network::INTEGRITY_ONLY, network::SUITES_OF_RFC_9150);
                }
            }
            if parts.anonymous {
                entry.note("tls.permits.anonymous", why.clone());
            }
            if parts.export {
                entry.note("tls.permits.export", why);
            }
            entry.protocol.cipher_suites.push(listed);
        } else {
            let name = format!("cipher suite 0x{suite:04X}");
            words.push(name.clone());
            entry.named("algorithm", &name, None);
        }
    } else if log == Some(SURICATA_LOG) {
        not_seen.push("the cipher suite, which this log does not state");
    } else if log.is_some() {
        not_seen.push("the cipher suite, whose name this tool does not know");
    } else {
        not_seen.push("the cipher, which the client chooses after the part that is read here");
    }
    if let Some(group) = group {
        let name = group_name(*group);
        let shown = name.map_or_else(|| format!("group 0x{group:04X}"), str::to_string);
        entry.named("keyExchange", &shown, name.and_then(tls_names::group));
        entry.note("tls.groups", shown.clone());
        words.push(shown);
    } else if log == Some(SURICATA_LOG) && !resumed && !encrypts_to_the_certificate(*suite) {
        not_seen.push("the group of the key exchange, which this log does not state");
    }
    if let Some(bits) = modulus.filter(|bits| *bits > 0) {
        let export = suite.is_some_and(|suite| {
            let [high, low] = suite.to_be_bytes();
            iana::tls_suite_by_id(high, low).is_some_and(|s| s.name.starts_with("TLS_RSA_EXPORT"))
        });
        let family = if export { Family::Rsa } else { Family::Dh };
        words.push(format!("{bits} bits"));
        entry
            .algorithms
            .push(("keyExchange", AlgorithmSpec::new(family).bits(bits)));
    }
    if let Some(scheme) = scheme {
        let (name, spec) = signature_scheme(*scheme);
        entry.named("signature", &name, spec);
    }
    if *resumed {
        entry.note(
            "capture.resumed",
            "a session or a key agreed on before was taken up again",
        );
        if group.is_none() {
            not_seen.push("the key exchange, which came before");
        }
    } else if tls::is_13(*version) {
        not_seen.push("the certificate and the signature, which TLS 1.3 encrypts");
    }
    if !whole {
        not_seen.push(if log.is_some() {
            "whether the handshake came to its end, which this log does not state"
        } else {
            "the end of the handshake"
        });
    }
    if !not_seen.is_empty() {
        entry.note("capture.notSeen", not_seen.join("; "));
    }
    if seen.offered > 0 {
        entry.note(
            "capture.postQuantumNotTaken",
            if seen.connections == 1 {
                "the client offered a post-quantum key exchange, and the server took another"
                    .to_string()
            } else {
                format!(
                    "in {} of {} connections the client offered a post-quantum key exchange, and \
                     the server took another",
                    seen.offered, seen.connections
                )
            },
        );
    }
    if matches!(*version, tls::SSL2 | 0x0300..=0x0302 | 0xfeff) {
        entry.note(
            "protocol.weakVersion",
            format!("{version_words} was agreed on in this capture"),
        );
    }
    let first = words.remove(0);
    entry.name = if words.is_empty() {
        format!("{first}, seen in a capture")
    } else {
        format!("{first}, seen in a capture: {}", words.join(", "))
    };
    entry
}

/// A signature of TLS 1.2 by its two numbers: the hash and the kind of key.
/// Newer ones have one number for both, in the registry.
fn signature_scheme(number: u16) -> (String, Option<AlgorithmSpec>) {
    let [hash, kind] = number.to_be_bytes();
    let hash = match hash {
        1 => Some("MD5"),
        2 => Some("SHA1"),
        3 => Some("SHA224"),
        4 => Some("SHA256"),
        5 => Some("SHA384"),
        6 => Some("SHA512"),
        _ => None,
    };
    let kind = match kind {
        1 => Some("RSA"),
        2 => Some("DSA"),
        3 => Some("ECDSA"),
        _ => None,
    };
    if let (Some(hash), Some(kind)) = (hash, kind) {
        let name = format!("{kind}+{hash}");
        let spec = tls_names::signature_scheme(&name);
        return (name, spec);
    }
    let registered = iana::tls_signature_schemes()
        .find(|(n, _)| *n == number)
        .map(|(_, name)| name);
    match registered {
        Some(name) => (name.to_string(), tls_names::signature_scheme(name)),
        None => (format!("signature scheme 0x{number:04X}"), None),
    }
}

fn ssh_entry(agreed: &[Option<String>; 6]) -> Entry {
    let mut entry = Entry::new(String::new(), ProtocolType::Ssh, Some("2.0"));
    let [kex, host_key, ciphers @ ..] = agreed;
    let mut words: Vec<&str> = Vec::new();
    if let Some(name) = kex {
        entry.named("keyExchange", name, ssh_names::kex(name));
        if let Some(hash) = ssh_names::kex_with_sha1(name) {
            entry.algorithms.push(("keyExchange", hash));
        }
        entry.note("ssh.kex", name.clone());
        words.push(name);
    }
    if let Some(name) = host_key {
        entry.named("hostKey", name, ssh_names::key_algorithm(name));
        entry.note("ssh.hostKey", name.clone());
        words.push(name);
    }
    let [to_server, to_client, mac_to_server, mac_to_client] = ciphers;
    let mut list = |name: &'static str,
                    role,
                    both: [&Option<String>; 2],
                    read: fn(&str) -> Option<AlgorithmSpec>| {
        let different: BTreeSet<&str> = both.iter().filter_map(|n| n.as_deref()).collect();
        // `none` is no algorithm. What it means is said below.
        for word in different.iter().filter(|word| **word != "none") {
            entry.named(role, word, read(word));
        }
        if !different.is_empty() {
            let list: Vec<&str> = different.into_iter().collect();
            entry.note(name, list.join(", "));
        }
    };
    list(
        "ssh.ciphers",
        "encryption",
        [to_server, to_client],
        ssh_names::cipher,
    );
    list(
        "ssh.macs",
        "mac",
        [mac_to_server, mac_to_client],
        ssh_names::mac,
    );
    let is_none = |name: &Option<String>| name.as_deref() == Some("none");
    if is_none(to_server) || is_none(to_client) {
        let words = if is_none(to_server) && is_none(to_client) {
            "the two sides agreed on none as the cipher"
        } else {
            "in one direction the two sides agreed on none as the cipher"
        };
        entry.note("protocol.noEncryption", words);
    }
    let open = |cipher: &Option<String>, mac: &Option<String>| {
        is_none(mac) && !cipher.as_deref().is_some_and(ssh_names::protects_itself)
    };
    if open(to_server, mac_to_server) || open(to_client, mac_to_client) {
        entry.note(
            "protocol.noIntegrity",
            "the two sides agreed on none as the MAC",
        );
    }
    words.extend(to_server.as_deref());
    if agreed.iter().take(4).any(Option::is_none) {
        entry.note(
            "capture.notSeen",
            "an algorithm that both sides have: the connection failed",
        );
    }
    entry.name = format!("SSH 2.0, seen in a capture: {}", words.join(", "));
    entry
}

fn ssh_other(version: &str, one_side: bool, log: Option<&'static str>) -> Entry {
    let old = ssh::is_old(version);
    let shown = if old { "1" } else { "2.0" };
    let mut entry = Entry::new(
        format!("SSH {shown}, seen in a capture"),
        ProtocolType::Ssh,
        Some(if old { version } else { "2.0" }),
    );
    if old {
        entry.note(
            "protocol.weakVersion",
            "SSH protocol 1 was spoken in this capture",
        );
    } else {
        entry.basis = Basis::Mentioned;
        entry.note(
            "capture.notSeen",
            if one_side {
                "the other side, and so what was agreed on"
            } else if log == Some(SURICATA_LOG) {
                "what was agreed on, which this log does not state"
            } else {
                "the lists of algorithms, and so what was agreed on"
            },
        );
    }
    entry
}

fn ike_entry(choice: &ike::Choice, log: Option<&'static str>) -> Entry {
    let version = if choice.old { "1.0" } else { "2.0" };
    let mut entry = Entry::new(String::new(), ProtocolType::Ike, Some(version));
    let mut words: Vec<String> = Vec::new();
    let mut parts = Ikev2::default();
    let transform = |entry: &mut Entry,
                     role: &'static str,
                     name: String,
                     spec: Option<AlgorithmSpec>,
                     bits: Option<u16>,
                     group: Option<u16>| {
        let spec = spec.unwrap_or_else(|| AlgorithmSpec::unknown(name.clone()));
        let algorithm = Some(Asset::algorithm_ref(&spec));
        entry.algorithms.push((role, spec));
        IkeTransform {
            name,
            key_length: bits.map(u32::from),
            group: group.map(u32::from),
            algorithm,
        }
    };
    if let Some((number, bits)) = choice.encryption {
        let name = if choice.old {
            ike::old_cipher(number).map(str::to_string)
        } else {
            iana::ikev2(iana::IkeTransformType::Encr, number).map(|(name, _)| name.to_string())
        };
        let shown = name.unwrap_or_else(|| format!("encryption transform {number}"));
        if number == 11 && !choice.old {
            entry.note(
                "protocol.noEncryption",
                "ENCR_NULL was agreed on in this capture",
            );
        }
        if log.is_some() && bits.is_none() && ike::has_sizes(choice.old, number) {
            entry.note(
                "capture.notSeen",
                "the size of the key of the cipher, which this log does not state",
            );
        }
        let spec = names::parse(&shown).map(|spec| match (spec.key_bits, bits) {
            (None, Some(bits)) if bits > 0 => spec.bits(u32::from(bits)),
            _ => spec,
        });
        words.push(match bits {
            Some(bits) => format!("{shown} with {bits} bits"),
            None => shown.clone(),
        });
        parts.encr.push(if number == 11 && !choice.old {
            // It stands for no encryption (RFC 7296, section 3.3.2), not for
            // a cipher that is not known.
            IkeTransform {
                name: shown,
                key_length: None,
                group: None,
                algorithm: None,
            }
        } else {
            transform(&mut entry, "encryption", shown, spec, bits, None)
        });
    }
    for (kind, role, number) in [
        (iana::IkeTransformType::Prf, "prf", choice.prf),
        (iana::IkeTransformType::Integ, "integrity", choice.integrity),
    ] {
        let Some(number) = number else { continue };
        let name = if choice.old {
            ike::old_hash(number).map(str::to_string)
        } else {
            iana::ikev2(kind, number).map(|(name, _)| name.to_string())
        };
        let shown = name.unwrap_or_else(|| format!("{role} transform {number}"));
        words.push(shown.clone());
        let spec = names::parse(&shown);
        let part = transform(&mut entry, role, shown, spec, None, None);
        if role == "prf" {
            parts.prf.push(part);
        } else {
            parts.integ.push(part);
        }
    }
    for number in choice.group.iter().chain(&choice.more_groups) {
        let shown = iana::ikev2(iana::IkeTransformType::Ke, *number)
            .map_or_else(|| format!("group {number}"), |(name, _)| name.to_string());
        words.push(shown.clone());
        let spec = ipsec::numbered_group(u32::from(*number));
        let part = transform(&mut entry, "keyExchange", shown, spec, None, Some(*number));
        parts.ke.push(part);
    }
    if let Some(name) = choice.authentication.and_then(ike::old_authentication) {
        entry.note("ike.authentication", name);
    }
    if choice.old {
        entry.note(
            "protocol.weakVersion",
            "IKEv1 was agreed on in this capture",
        );
    }
    entry.protocol.ikev2 = Some(parts);
    entry.name = format!(
        "IKEv{}, seen in a capture: {}",
        if choice.old { 1 } else { 2 },
        words.join(", ")
    );
    entry
}
