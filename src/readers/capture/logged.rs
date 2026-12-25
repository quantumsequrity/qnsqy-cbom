//! A handshake of TLS that was aborted, from a capture or a log, and a ticket
//! of Kerberos, which only a log gives.

use super::super::kerberos;
use super::{tls, Entry};
use crate::knowledge::iana;
use crate::model::{Basis, ProtocolType};

/// A handshake that did not come to its end. The server chose a version and
/// a suite, and no data went over the connection: neither is in use, and the
/// entry is a mention without algorithms.
pub(super) fn aborted(datagrams: bool, version: u16, suite: Option<u16>) -> Entry {
    let kind = if datagrams {
        ProtocolType::Dtls
    } else {
        ProtocolType::Tls
    };
    let mut name = format!(
        "{} handshake that was aborted, seen in a capture",
        tls::version_name(version)
    );
    if let Some(suite) = suite {
        let [high, low] = suite.to_be_bytes();
        let known = iana::tls_suite_by_id(high, low);
        name.push_str(&known.map_or_else(
            || format!(": cipher suite 0x{suite:04X}"),
            |known| format!(": {}", known.name),
        ));
    }
    let mut entry = Entry::new(name, kind, None);
    entry.basis = Basis::Mentioned;
    entry.note(
        "capture.notSeen",
        "a connection: the handshake was aborted, so nothing was agreed on",
    );
    entry
}

/// The encryption types of an answer of Kerberos and of the ticket in it.
pub(super) fn ticket(answer: Option<u16>, ticket: Option<u16>) -> Entry {
    let name = |number: u16| kerberos::registered(number).map_or("", |(name, _)| name);
    let mut entry = Entry::new(String::new(), ProtocolType::Other, None);
    let mut words: Vec<String> = Vec::new();
    for (what, number) in [("the answer", answer), ("the ticket", ticket)] {
        let Some(number) = number else { continue };
        words.push(format!("{what} with {}", name(number)));
        entry.named("encryption", name(number), kerberos::cipher(number));
    }
    entry.name = format!("Kerberos, seen in a capture: {}", words.join(", "));
    entry
}
