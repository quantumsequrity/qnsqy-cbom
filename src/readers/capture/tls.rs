//! The clear part of a TLS handshake: SSL 2.0 to TLS 1.3, and DTLS.

use super::bytes::{bits, Read, Rest};
use crate::knowledge::iana;

/// How far into a connection a TLS handshake may begin (mail, directory and
/// database servers speak in clear text first).
const LATEST_START: usize = 16 * 1024;
/// The most certificates taken from one connection.
const MOST_CERTIFICATES: usize = 16;

const CHANGE_CIPHER_SPEC: u8 = 20;
const ALERT: u8 = 21;
const HANDSHAKE: u8 = 22;
const APPLICATION_DATA: u8 = 23;
/// The least that a client of TLS 1.3 encrypts to finish its handshake: the
/// head of a Finished and a hash of 32 bytes, one byte for the kind, and the
/// shortest tag (RFC 8446, sections 4.4.4 and 5.2). An alert takes less.
const LEAST_FINISHED: usize = 4 + 32 + 1 + 8;

/// The random value by which a ServerHello says that it asks the client to
/// start again (RFC 8446, section 4.1.3).
const RETRY: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// SSL 2.0 as it stands in a record.
pub(super) const SSL2: u16 = 0x0002;
pub(super) const TLS13: u16 = 0x0304;

/// What a client asked for.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Client {
    /// The highest version it offers
    pub version: u16,
    /// The groups it offers
    pub groups: Vec<u16>,
    /// Whether it sends data before the server answers (`early_data`, RFC
    /// 8446, section 4.2.10)
    pub early: bool,
}

/// What a server answered.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Server {
    pub version: u16,
    /// The number of the cipher suite. SSL 2.0 has none
    pub suite: Option<u16>,
    /// The number of the group of the key exchange
    pub group: Option<u16>,
    /// The size of the prime of a Diffie-Hellman exchange, or of the RSA key
    /// of an export suite
    pub modulus: Option<u32>,
    /// The signature over the key exchange (TLS 1.2)
    pub scheme: Option<u16>,
    /// The certificates it sent in clear text (before TLS 1.3)
    pub certificates: Vec<Vec<u8>>,
    /// Whether a session or a key agreed on before was taken up again
    pub resumed: bool,
    /// Whether the clear part of the answer was seen to its end
    pub whole: bool,
    /// Whether it only asks the client to start again, with another key.
    /// Then nothing is agreed on before the next answer (RFC 8446, section
    /// 2.1)
    pub retry: bool,
}

/// How one side goes on after its hello, as far as that can be seen without
/// its keys.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Course {
    /// It went over to encryption. In TLS 1.3 the same message has no meaning
    pub changed: bool,
    /// The bytes in the largest of its records of application data. From TLS
    /// 1.3 on the rest of the handshake is in them
    pub sealed: usize,
    /// It said by an alert in clear text that it ends the connection
    pub ended: bool,
    /// It closed the connection, and nothing that it sent is missing
    pub closed: bool,
}

/// How far a handshake came.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Reached {
    /// What is there does not say it
    Open,
    /// Its end
    End,
    /// One side broke it off before
    BrokenOff,
}

/// How far a handshake came, by the answer of the server and by how the two
/// sides went on after it.
///
/// Up to TLS 1.2 each side says when it goes over to encryption. The server
/// does so last, when it has checked what the client sent, and first where it
/// takes up an older session (RFC 5246, section 7.3). A client of TLS 1.3
/// encrypts what it sends after the answer. Where it sent `early` data, that is
/// encrypted as well, and nobody can tell the one from the other: the end then
/// stays open.
pub(super) fn reached(server: &Server, said: Course, client: Course, early: bool) -> Reached {
    let tls_13 = is_13(server.version);
    let end = if server.retry {
        false
    } else if tls_13 {
        !early && client.sealed >= LEAST_FINISHED
    } else if server.resumed || server.version == SSL2 {
        said.changed && client.changed
    } else {
        said.changed || (server.whole && client.changed && client.sealed > 0 && !early)
    };
    if end {
        return Reached::End;
    }
    // A server of TLS 1.3 that closes may have been told so in an encrypted
    // alert, or the last word of the client is not in the capture.
    let broken_off = said.ended
        || client.ended
        || (client.closed && !early && (tls_13 || !client.changed))
        || (said.closed && (server.retry || (!tls_13 && !said.changed)));
    if broken_off {
        Reached::BrokenOff
    } else {
        Reached::Open
    }
}

/// Where the handshake begins in a stream.
pub(super) fn start(stream: &[u8]) -> Read<usize> {
    let hello = |at: usize| {
        let head = stream.get(at..at + 11)?;
        let [HANDSHAKE, 3, minor, high, low, kind, long, _, _, 3, _] = *head else {
            return Some(false);
        };
        let length = usize::from(high) * 256 + usize::from(low);
        Some(minor <= 4 && (4..=16_640).contains(&length) && matches!(kind, 1 | 2) && long == 0)
    };
    if hello(0) == Some(true) || is_ssl2(stream) {
        return Read::Done(0);
    }
    let until = stream.len().min(LATEST_START);
    for at in 1..until {
        if stream.get(at) == Some(&HANDSHAKE) && hello(at) == Some(true) {
            return Read::Done(at);
        }
    }
    if stream.len() >= LATEST_START {
        Read::No
    } else {
        Read::More
    }
}

/// A hello of SSL 2.0, of a client (1) or of a server (4).
fn is_ssl2(stream: &[u8]) -> bool {
    match stream {
        // The version that the client asks for follows. A client of SSL 3.0
        // or TLS may begin in this form as well.
        [high, _, 1, major, minor, ..] if high & 0x80 != 0 => {
            (*major == 0 && *minor == 2) || (*major == 3 && *minor <= 3)
        }
        // Session known, form of the certificate, version.
        [high, _, 4, 0 | 1, 0 | 1, 0, 2, ..] => high & 0x80 != 0,
        _ => false,
    }
}

/// Whether an alert ends the connection: a fatal one does, and the one that
/// says that no more is coming (RFC 5246, section 7.2). After any other
/// warning the handshake can go on: a server may say so that it does not know
/// the name it was asked for (RFC 6066, section 3), and a client of SSL 3.0
/// that it has no certificate (RFC 6101, section 5.6.6).
fn ends_it(level: u8, what: u8) -> bool {
    level == 2 || (level == 1 && what == 0)
}

/// The handshake messages in clear text at the start of a stream of records,
/// and how the side goes on.
fn messages(stream: &[u8]) -> (Vec<(u8, Vec<u8>)>, Course) {
    let mut rest = Rest(stream);
    let mut joined: Vec<u8> = Vec::new();
    let mut course = Course::default();
    while !rest.is_empty() {
        let mut record = rest;
        let (Some(kind), Some(_version)) = (record.u8(), record.u16()) else {
            break;
        };
        let Some(body) = record.list(2) else {
            // The end of the record is not there. The messages before the cut
            // are whole all the same.
            if let (HANDSHAKE, false, Some(part)) = (kind, course.changed, rest.0.get(5..)) {
                joined.extend_from_slice(part);
            }
            break;
        };
        rest = record;
        match (kind, body.0) {
            (HANDSHAKE, part) if !course.changed => joined.extend_from_slice(part),
            // TLS 1.3 sends one for the sake of old devices on the path, also
            // after it has asked the client to start again.
            (CHANGE_CIPHER_SPEC, _) => course.changed |= !retried(&joined),
            (APPLICATION_DATA, part) => course.sealed = course.sealed.max(part.len()),
            // An alert that is encrypted takes more than its two bytes.
            (ALERT, [level, what]) if ends_it(*level, *what) => {
                course.ended = true;
                break;
            }
            // Warnings, what is encrypted, and heartbeats.
            (ALERT..=HANDSHAKE | 24, _) => {}
            _ => break,
        }
    }
    (split(&joined), course)
}

/// How a side goes on behind a hello in the form of SSL 2.0: with records of
/// that version, or with those of the later one that the server took.
fn behind_ssl2(stream: &[u8]) -> Course {
    let mut course = Course::default();
    let mut rest = Rest(stream);
    let length = rest.u16().map(|length| usize::from(length & 0x7fff));
    if length.and_then(|length| rest.take(length)).is_none() {
        return course;
    }
    match rest.0 {
        [CHANGE_CIPHER_SPEC..=APPLICATION_DATA, 3, ..] => return messages(rest.0).1,
        // An error in the place of the next message: who sends it closes the
        // connection (section 5.7.1 of the draft of SSL 2.0).
        [high, 3, 0, ..] if high & 0x80 != 0 => course.ended = true,
        [_, _, _, ..] => course.changed = true,
        _ => {}
    }
    course
}

/// The alert of a server that refuses the client: the first thing that it
/// says, or the first after some clear text.
pub(super) fn refusal(stream: &[u8]) -> Option<u8> {
    let front = stream.get(..LATEST_START).unwrap_or(stream);
    front.windows(7).find_map(|part| match part {
        [ALERT, 3, 0..=4, 0, 2, level, what] if ends_it(*level, *what) => Some(*what),
        _ => None,
    })
}

/// The name of an alert (IANA, "TLS Alerts").
pub(super) fn alert_name(what: u8) -> String {
    let name = match what {
        0 => "close_notify",
        10 => "unexpected_message",
        20 => "bad_record_mac",
        21 => "decryption_failed",
        22 => "record_overflow",
        30 => "decompression_failure",
        40 => "handshake_failure",
        41 => "no_certificate",
        42 => "bad_certificate",
        43 => "unsupported_certificate",
        44 => "certificate_revoked",
        45 => "certificate_expired",
        46 => "certificate_unknown",
        47 => "illegal_parameter",
        48 => "unknown_ca",
        49 => "access_denied",
        50 => "decode_error",
        51 => "decrypt_error",
        52 => "too_many_cids_requested",
        60 => "export_restriction",
        70 => "protocol_version",
        71 => "insufficient_security",
        80 => "internal_error",
        86 => "inappropriate_fallback",
        90 => "user_canceled",
        100 => "no_renegotiation",
        109 => "missing_extension",
        110 => "unsupported_extension",
        111 => "certificate_unobtainable",
        112 => "unrecognized_name",
        113 => "bad_certificate_status_response",
        114 => "bad_certificate_hash_value",
        115 => "unknown_psk_identity",
        116 => "certificate_required",
        117 => "general_error",
        120 => "no_application_protocol",
        121 => "ech_required",
        other => return format!("alert {other}"),
    };
    name.to_string()
}

/// Handshake messages one after the other, each with its kind.
fn split(joined: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut rest = Rest(joined);
    let mut out = Vec::new();
    while let (Some(kind), Some(body)) = (rest.u8(), rest.list(3)) {
        out.push((kind, body.0.to_vec()));
    }
    out
}

/// Whether the only message so far is the one that asks for a new start.
fn retried(joined: &[u8]) -> bool {
    let mut rest = Rest(joined);
    let (kind, body) = (rest.u8(), rest.list(3));
    let random = body.and_then(|body| body.0.get(2..34));
    kind == Some(2) && random == Some(&RETRY[..]) && rest.is_empty()
}

/// What the client asks for, and how it goes on.
pub(super) fn client(stream: &[u8]) -> Read<(Client, Course)> {
    if is_ssl2(stream) {
        let version = match stream {
            [_, _, 1, 0, 2, ..] => SSL2,
            [_, _, 1, major, minor, ..] => u16::from(*major) * 256 + u16::from(*minor),
            _ => return Read::No,
        };
        let client = Client {
            version,
            ..Client::default()
        };
        return Read::Done((client, behind_ssl2(stream)));
    }
    let (messages, course) = messages(stream);
    match messages.first() {
        Some((1, body)) => match client_hello(body) {
            Some(client) => Read::Done((client, course)),
            None => Read::No,
        },
        Some(_) => Read::No,
        None if course != Course::default() => Read::No,
        None => Read::More,
    }
}

fn client_hello(body: &[u8]) -> Option<Client> {
    let mut rest = Rest(body);
    let mut client = Client {
        version: rest.u16()?,
        ..Client::default()
    };
    rest.take(32)?;
    rest.list(1)?;
    // DTLS puts a cookie here.
    if client.version >= 0xfe00 {
        rest.list(1)?;
    }
    rest.list(2)?;
    rest.list(1)?;
    let Some(mut extensions) = rest.list(2) else {
        return Some(client);
    };
    while let (Some(kind), Some(mut body)) = (extensions.u16(), extensions.list(2)) {
        match kind {
            // supported_groups
            10 => {
                if let Some(mut groups) = body.list(2) {
                    while let Some(group) = groups.u16() {
                        client.groups.push(group);
                    }
                }
            }
            // supported_versions
            43 => {
                if let Some(mut versions) = body.list(1) {
                    while let Some(version) = versions.u16() {
                        if version == TLS13 || version == 0xfefc {
                            client.version = version;
                        }
                    }
                }
            }
            // early_data
            42 => client.early = true,
            _ => {}
        }
    }
    Some(client)
}

/// What there is of the answer of the server, and how it goes on.
pub(super) fn server(stream: &[u8]) -> Read<(Server, Course)> {
    if let [high, _, 4, _, _, 0, 2, ..] = stream {
        if high & 0x80 != 0 {
            return Read::Done((ssl2_server(stream), behind_ssl2(stream)));
        }
    }
    let (messages, course) = messages(stream);
    from_messages(&messages, course)
}

/// The answer of a server from its handshake messages.
fn from_messages(messages: &[(u8, Vec<u8>)], course: Course) -> Read<(Server, Course)> {
    let mut found: Option<Server> = None;
    for (kind, body) in messages {
        match (kind, &mut found) {
            // HelloVerifyRequest of DTLS, HelloRequest.
            (3 | 0, None) => {}
            (2, found) => {
                let Some(hello) = server_hello(body) else {
                    return Read::No;
                };
                *found = Some(hello);
            }
            (_, None) => return Read::No,
            (11, Some(server)) if server.certificates.is_empty() => {
                certificates(body, &mut server.certificates);
            }
            (12, Some(server)) => {
                // A part that is not read leaves the fields empty, and that
                // is said.
                let _ = key_exchange(body, server);
            }
            (14, Some(server)) => server.whole = true,
            _ => {}
        }
        if found.as_ref().is_some_and(|server| server.whole) {
            break;
        }
    }
    let Some(mut server) = found else {
        return if course == Course::default() {
            Read::More
        } else {
            Read::No
        };
    };
    if !is_13(server.version) && course.changed && !server.whole {
        server.whole = true;
        // Without a certificate and a key exchange the server took up a
        // session that was there.
        server.resumed |=
            server.certificates.is_empty() && !messages.iter().any(|(kind, _)| *kind == 12);
    }
    Read::Done((server, course))
}

pub(super) fn is_13(version: u16) -> bool {
    version == TLS13 || version == 0xfefc || version & 0xff00 == 0x7f00
}

fn server_hello(body: &[u8]) -> Option<Server> {
    let mut rest = Rest(body);
    let version = rest.u16()?;
    let random = rest.take(32)?;
    rest.list(1)?;
    let suite = rest.u16()?;
    rest.u8()?;
    let mut server = Server {
        version,
        suite: Some(suite),
        retry: random == &RETRY[..],
        ..Server::default()
    };
    let mut shared = false;
    if let Some(mut extensions) = rest.list(2) {
        while let (Some(kind), Some(mut body)) = (extensions.u16(), extensions.list(2)) {
            match kind {
                // supported_versions, key_share, pre_shared_key
                43 => server.version = body.u16()?,
                51 => {
                    server.group = body.u16();
                    shared = true;
                }
                41 => server.resumed = true,
                _ => {}
            }
        }
    }
    if !shared && is_13(server.version) {
        server.group = None;
    }
    // All that follows in TLS 1.3 is encrypted.
    server.whole = is_13(server.version) && !server.retry;
    Some(server)
}

fn certificates(body: &[u8], out: &mut Vec<Vec<u8>>) {
    let mut rest = Rest(body);
    let Some(mut list) = rest.list(3) else {
        return;
    };
    while let Some(certificate) = list.list(3) {
        if out.len() >= MOST_CERTIFICATES {
            return;
        }
        out.push(certificate.0.to_vec());
    }
}

/// The key exchange of the server before TLS 1.3. Its form follows from the
/// cipher suite.
fn key_exchange(body: &[u8], server: &mut Server) -> Option<()> {
    let [high, low] = server.suite?.to_be_bytes();
    let name = iana::tls_suite_by_id(high, low)?.name;
    let mut rest = Rest(body);
    let exchange = name.split("_WITH_").next()?;
    if exchange.contains("_PSK") {
        // A hint which key is meant.
        rest.list(2)?;
    }
    if exchange.contains("_ECDH") {
        // 3: a group with a number. Curves written out are not used.
        if rest.u8()? != 3 {
            return None;
        }
        server.group = Some(rest.u16()?);
        rest.list(1)?;
    } else if exchange.contains("_DH") {
        server.modulus = Some(bits(rest.list(2)?.0));
        rest.list(2)?;
        rest.list(2)?;
    } else if exchange.contains("_RSA_EXPORT") {
        server.modulus = Some(bits(rest.list(2)?.0));
        rest.list(2)?;
    } else {
        return None;
    }
    if exchange.contains("anon") || exchange.contains("_PSK") {
        return Some(());
    }
    if server.version == 0x0303 || server.version == 0xfefd {
        server.scheme = Some(rest.u16()?);
    }
    Some(())
}

/// The hello of a server of SSL 2.0 with its certificate.
fn ssl2_server(stream: &[u8]) -> Server {
    let mut server = Server {
        version: SSL2,
        ..Server::default()
    };
    let mut rest = Rest(stream);
    let length = rest.u16().map(|length| usize::from(length & 0x7fff));
    let Some(body) = length.and_then(|length| rest.take(length)) else {
        return server;
    };
    server.whole = true;
    let mut rest = Rest(body);
    let mut read = || {
        rest.take(5)?;
        let length = usize::from(rest.u16()?);
        rest.take(4)?;
        rest.take(length)
    };
    if let Some(certificate) = read().filter(|certificate| !certificate.is_empty()) {
        server.certificates.push(certificate.to_vec());
    }
    server
}

/// The handshake messages of one side of a DTLS connection, put together
/// from its datagrams.
#[derive(Debug, Default)]
pub(super) struct Datagrams {
    /// For each message its number, its kind, its length and what is there
    messages: Vec<(u16, u8, usize, Vec<u8>)>,
    course: Course,
    /// The first alert in clear text that ends the connection
    pub alert: Option<u8>,
}

impl Datagrams {
    /// The most messages kept for one side.
    const MOST: usize = 32;
    /// The most bytes of one message.
    const LONGEST: usize = 64 * 1024;

    /// Whether a datagram begins like a record of DTLS 1.0 or 1.2 with a
    /// handshake in it.
    pub fn is_one(datagram: &[u8]) -> bool {
        matches!(datagram, [HANDSHAKE, 0xfe, 0xff | 0xfd, 0, 0, ..]) && datagram.len() > 25
    }

    pub fn held(&self) -> usize {
        self.messages.iter().map(|(_, _, _, body)| body.len()).sum()
    }

    /// Take what a datagram holds. Returns whether it says anything new.
    pub fn add(&mut self, datagram: &[u8]) -> bool {
        let known = |held: &Self| (held.messages.len(), held.held(), held.course, held.alert);
        let before = known(self);
        self.records(Rest(datagram));
        before != known(self)
    }

    fn records(&mut self, mut rest: Rest<'_>) {
        while let Some(first) = rest.0.first() {
            // An encrypted record of DTLS 1.3 begins with the bits 001. Three
            // more say whether a connection ID, whose length is not known here,
            // a number of two bytes and the length follow (RFC 9147, section 4).
            if first & 0xe0 == 0x20 {
                let mut record = rest;
                record.take(if first & 0x08 == 0 { 2 } else { 3 });
                if let (0x04, Some(body)) = (first & 0x14, record.list(2)) {
                    self.seal(body.0.len());
                    rest = record;
                    continue;
                }
                self.seal(rest.0.len().saturating_sub(5));
                return;
            }
            let (Some(kind), Some(0xfeff | 0xfefd), Some(epoch), Some(_), Some(body)) = (
                rest.u8(),
                rest.u16(),
                rest.u16(),
                rest.take(6),
                rest.list(2),
            ) else {
                // Something else on the same ports, such as sound.
                return;
            };
            match (kind, body.0) {
                (APPLICATION_DATA, part) if epoch != 0 => {
                    self.course.changed = true;
                    self.seal(part.len());
                }
                (CHANGE_CIPHER_SPEC..=26, _) if epoch != 0 => self.course.changed = true,
                (CHANGE_CIPHER_SPEC, _) => self.course.changed = true,
                (ALERT, [level, what]) if ends_it(*level, *what) => {
                    self.course.ended = true;
                    self.alert.get_or_insert(*what);
                }
                (HANDSHAKE, _) => self.fragments(body),
                _ => {}
            }
        }
    }

    /// More than a Finished takes is not counted: it says nothing more.
    fn seal(&mut self, bytes: usize) {
        self.course.sealed = self.course.sealed.max(bytes.min(LEAST_FINISHED));
    }

    fn fragments(&mut self, mut rest: Rest<'_>) {
        while let (Some(kind), Some(length), Some(number), Some(at), Some(part)) =
            (rest.u8(), rest.u24(), rest.u16(), rest.u24(), rest.list(3))
        {
            if length > Self::LONGEST {
                return;
            }
            if !self.messages.iter().any(|(n, ..)| *n == number) {
                if self.messages.len() >= Self::MOST {
                    return;
                }
                self.messages.push((number, kind, length, Vec::new()));
            }
            let Some(message) = self.messages.iter_mut().find(|(n, ..)| *n == number) else {
                return;
            };
            // Parts come in order nearly always. One that does not is left
            // out, and the message then stays short.
            if message.3.len() == at && at + part.0.len() <= message.2 {
                message.3.extend_from_slice(part.0);
            }
        }
    }

    fn whole(&self) -> Vec<(u8, Vec<u8>)> {
        let mut list: Vec<&(u16, u8, usize, Vec<u8>)> = self
            .messages
            .iter()
            .filter(|(_, _, length, body)| body.len() == *length)
            .collect();
        list.sort_by_key(|(number, ..)| *number);
        list.into_iter()
            .map(|(_, kind, _, body)| (*kind, body.clone()))
            .collect()
    }

    pub fn client(&self) -> Option<(Client, Course)> {
        self.whole()
            .iter()
            .filter(|(kind, _)| *kind == 1)
            .find_map(|(_, body)| client_hello(body))
            .map(|client| (client, self.course))
    }

    pub fn server(&self) -> Read<(Server, Course)> {
        from_messages(&self.whole(), self.course)
    }

    /// Whether the server only asks the client to say hello again, with a
    /// cookie (RFC 6347, section 4.2.1).
    pub fn asks_again(&self) -> bool {
        !self.messages.is_empty() && self.messages.iter().all(|(_, kind, ..)| *kind == 3)
    }
}

/// The name of a version.
pub(super) fn version_name(version: u16) -> String {
    match version {
        SSL2 => "SSL 2.0".to_string(),
        0x0300 => "SSL 3.0".to_string(),
        0x0301 => "TLS 1.0".to_string(),
        0x0302 => "TLS 1.1".to_string(),
        0x0303 => "TLS 1.2".to_string(),
        TLS13 => "TLS 1.3".to_string(),
        0xfeff => "DTLS 1.0".to_string(),
        0xfefd => "DTLS 1.2".to_string(),
        0xfefc => "DTLS 1.3".to_string(),
        draft if draft & 0xff00 == 0x7f00 => format!("TLS 1.3 (draft {})", draft & 0xff),
        other => format!("TLS (version 0x{other:04x})"),
    }
}
