//! The event log of Suricata (`eve.json`): one JSON object on each line.
//!
//! An event of the type `tls` says what two programs agreed on, as Suricata
//! saw it: the version, and in `server_handshake`, where the log is set to
//! have it, the number of the cipher suite. The names of the fields are those
//! of "EVE JSON Format" in the user guide of Suricata, the names of the
//! versions those of its `rust/src/tls_version.rs` (branch 8.0). The key
//! exchange group is in no field, and neither is whether the handshake came to
//! its end: the entry says so.
//!
//! The events `ike` (up to version 6.0 `ikev2`), `krb5`, `ssh` and `quic` are
//! read by [`events`].

use super::super::Ctx;
use super::events::{self, Chosen};
use super::{tls, Talk, Traffic, MOST_BYTES, NO_SERVER, SURICATA_LOG};
use crate::error::Result;
use crate::fsio::FileView;
use crate::model::Found;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

/// How much is read at once. A longer line is no event.
const PIECE: usize = 1024 * 1024;
/// The most connections remembered of which a log has several events.
const MOST_KNOWN: usize = 200_000;

/// What was counted before.
#[derive(Default)]
struct Known {
    /// Connections of which a log has several events
    connections: HashSet<String>,
    /// For a flow with IKE: the exchange whose choice Suricata remembers, and
    /// the address that answered
    flows: HashMap<String, (String, Option<String>)>,
}

/// Whether a file is such a log, by its first line. Each event starts with
/// its time, whatever its type is.
pub(super) fn is_log(head: &[u8]) -> bool {
    let first = head.split(|byte| *byte == b'\n').next().unwrap_or_default();
    let has = |name: &[u8]| first.windows(name.len()).any(|part| part == name);
    first.starts_with(b"{") && has(b"\"timestamp\":") && has(b"\"event_type\":")
}

/// Read a log.
///
/// # Errors
///
/// When the file cannot be read.
pub(super) fn read(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    let mut seen = Traffic::new(view.rel().to_string());
    seen.log = Some(SURICATA_LOG);
    let size = view.size();
    let (mut at, mut number) = (0u64, 0u32);
    let mut whole = true;
    let mut known = Known::default();
    while at < size {
        let piece = view.read_at(at, PIECE)?;
        let length = piece.len() as u64;
        let last = length == 0 || at.saturating_add(length) >= size;
        let end = if last {
            piece.len()
        } else {
            // A line goes on in the next piece.
            piece
                .iter()
                .rposition(|byte| *byte == b'\n')
                .map_or(0, |end| end.saturating_add(1))
        };
        if end == 0 || at > MOST_BYTES {
            whole = false;
            break;
        }
        let lines = piece.get(..end).unwrap_or_default();
        for line in lines.split_inclusive(|byte| *byte == b'\n') {
            number = number.saturating_add(1);
            let line = line.trim_ascii();
            // The end of the line is missing, and with it perhaps the type.
            whole &= line.is_empty() || line.ends_with(b"}");
            // Most events are of other types: they are not taken apart.
            let kind = kind(line);
            if !matches!(
                kind,
                b"tls" | b"ike" | b"ikev2" | b"krb5" | b"ssh" | b"quic"
            ) {
                continue;
            }
            match serde_json::from_slice::<Value>(line) {
                Ok(event) if kind == b"tls" => whole &= connection(&event, number, &mut seen),
                Ok(event) => whole &= other(&event, number, &mut known, &mut seen),
                Err(_) => whole = false,
            }
        }
        at = at.saturating_add(end as u64);
    }
    out.partly_read |= !whole || seen.cut;
    seen.report(cx, out);
    Ok(())
}

/// The type of the event on a line, from its first field of that name. It
/// stands in front of what the event says.
fn kind(line: &[u8]) -> &[u8] {
    const NAME: &[u8] = b"\"event_type\":";
    line.windows(NAME.len())
        .position(|part| part == NAME)
        .and_then(|at| line.get(at + NAME.len()..))
        .and_then(|rest| rest.trim_ascii_start().strip_prefix(b"\""))
        .and_then(|rest| rest.split(|byte| *byte == b'"').next())
        .unwrap_or_default()
}

/// One event of another type than `tls`. `false` when it says something that
/// is not known here.
fn other(event: &Value, number: u32, known: &mut Known, seen: &mut Traffic) -> bool {
    let kind = event
        .get("event_type")
        .and_then(Value::as_str)
        .unwrap_or("");
    let Some(said) = event.get(kind) else {
        return true;
    };
    // Up to version 6.0 Suricata knows version 2 of IKE alone, and names its
    // events for it. The fields are the same.
    let kind = if kind == "ikev2" { "ike" } else { kind };
    let read = match kind {
        "ike" => events::ike(said),
        "krb5" => events::ticket(said),
        "ssh" => events::shell(said),
        "quic" => events::quic(said),
        _ => return true,
    };
    let talk = match read {
        Some(Some(talk)) => talk,
        Some(None) => return true,
        None => return false,
    };
    let message = (kind == "ike").then(|| events::message(said)).flatten();
    if let Some((chosen, answers)) = message {
        match counts(event, said, (chosen, answers), known, seen) {
            Some(true) => {}
            Some(false) => return true,
            None => return false,
        }
    }
    // Each message of IKE and each packet with a hello of QUIC is an event.
    // A connection counts once.
    let same = match kind {
        "ike" if message.is_some_and(|(chosen, _)| chosen == Chosen::Before) => {
            event.get("flow_id")
        }
        "ike" => said.get("init_spi").or_else(|| event.get("flow_id")),
        "quic" => event.get("flow_id"),
        _ => None,
    };
    if let Some(same) = same {
        if known.connections.len() >= MOST_KNOWN {
            seen.cut = true;
        } else if !known.connections.insert(format!("{kind} {same}")) {
            return true;
        }
    }
    let end = |address: &str, port: &str| {
        let address = event.get(address)?.as_str()?.parse::<IpAddr>().ok()?;
        let port = event.get(port).and_then(Value::as_u64)?;
        Some((address, u16::try_from(port).ok()?))
    };
    let (Some(from), Some(to)) = (end("src_ip", "src_port"), end("dest_ip", "dest_port")) else {
        return false;
    };
    // The address of a client stays out of the report. Only an event of SSH
    // names the client first; the others name the sender of the packet first,
    // whichever side it is.
    let server = match kind {
        "ssh" => Some(to),
        "ike" => message.is_some_and(|(_, answers)| answers).then_some(from),
        _ => match (from.1 < 1024, to.1 < 1024) {
            (true, false) => Some(from),
            (false, true) => Some(to),
            _ => None,
        },
    };
    let server = server.unwrap_or(NO_SERVER);
    let software = (kind == "ssh").then(|| events::software(said)).flatten();
    if let Some(entry) = seen.saw(talk, u64::from(number), server, None) {
        if let Some(software) = software.filter(|_| entry.software.len() < 8) {
            entry.software.insert(software);
        }
    }
    true
}

/// Whether the choice beside a message of IKE is one of its own exchange, or
/// one that was not counted. A flow can have several exchanges, and Suricata
/// goes on writing the last choice beside messages of the next one. `None`
/// when the log does not have the choice.
fn counts(
    event: &Value,
    said: &Value,
    (chosen, answers): (Chosen, bool),
    known: &mut Known,
    seen: &mut Traffic,
) -> Option<bool> {
    let Some(flow) = event.get("flow_id").map(ToString::to_string) else {
        return Some(chosen != Chosen::Before);
    };
    let word = |of: &Value, name: &str| of.get(name).and_then(Value::as_str).map(str::to_string);
    let exchange = match chosen {
        // Which exchange it was is not in the log.
        Chosen::Before => String::new(),
        _ => word(said, "init_spi").unwrap_or_default(),
    };
    let mut server = word(event, "src_ip").filter(|_| answers && chosen == Chosen::Here);
    if let Some((last, first)) = known.flows.get(&flow) {
        match chosen {
            Chosen::Before => return Some(false),
            Chosen::Repeated => return Some(*last == exchange),
            Chosen::Here => {}
        }
        // Of version 2 Suricata remembers what is sent to the side that
        // opened the flow. When that side answers, it is a list of proposals.
        let other = first.is_some() && server.is_some() && *first != server;
        if other && *last != exchange {
            return None;
        }
        server = first.clone().or(server);
    } else if known.flows.len() >= MOST_KNOWN {
        seen.cut = true;
        return Some(true);
    }
    known.flows.insert(flow, (exchange, server));
    Some(true)
}

/// One event. `false` when it is one of the type `tls` and states a version
/// that is not known here.
fn connection(event: &Value, number: u32, seen: &mut Traffic) -> bool {
    if event.get("event_type").and_then(Value::as_str) != Some("tls") {
        return true;
    }
    let Some(said) = event.get("tls") else {
        return true;
    };
    let text = |value: Option<&Value>| value.and_then(Value::as_str).map(str::to_string);
    let answer = said.get("server_handshake");
    // Without the fields of the longer form an event names no version.
    let Some(name) =
        text(answer.and_then(|a| a.get("version"))).or_else(|| text(said.get("version")))
    else {
        return true;
    };
    let address = text(event.get("dest_ip")).and_then(|ip| ip.parse::<IpAddr>().ok());
    let port = event.get("dest_port").and_then(Value::as_u64);
    let (Some(address), Some(port)) = (address, port.and_then(|port| u16::try_from(port).ok()))
    else {
        return false;
    };
    let version = match name.as_str() {
        // The handshake was not seen, so nothing was agreed on.
        "UNDETERMINED" | "Unknown" => return true,
        "SSLv2" => tls::SSL2,
        "SSLv3" => 0x0300,
        "TLSv1" | "TLS 1.0" => 0x0301,
        "TLS 1.1" => 0x0302,
        "TLS 1.2" => 0x0303,
        // With the drafts: `TLS 1.3 draft-28`.
        name if name.starts_with("TLS 1.3") => tls::TLS13,
        _ => return false,
    };
    let suite = answer
        .and_then(|a| a.get("cipher"))
        .and_then(Value::as_u64)
        .and_then(|suite| u16::try_from(suite).ok());
    let talk = Talk::Tls {
        datagrams: false,
        version,
        suite,
        group: None,
        modulus: None,
        scheme: None,
        resumed: said.get("session_resumed").and_then(Value::as_bool) == Some(true),
        // No field says it.
        whole: false,
    };
    seen.saw(talk, u64::from(number), (address, port), None);
    true
}

#[cfg(test)]
mod tests {
    use super::super::FOUND_BY;
    use super::*;
    use crate::model::{Asset, AssetKind, Basis};
    use crate::readers::tests::scan;

    /// An event as Suricata writes it, between addresses for documentation.
    fn event(kind: &str, server: &str, said: &str) -> String {
        format!(
            "{{\"timestamp\":\"2026-01-01T00:00:00.000000+0000\",\"flow_id\":1,\
             \"event_type\":\"{kind}\",\"src_ip\":\"192.0.2.9\",\"src_port\":50000,\
             \"dest_ip\":\"{server}\",\"dest_port\":443,\"proto\":\"TCP\",\"tls\":{said}}}\n"
        )
    }

    const NEW: &str = r#"{"sni":"a.example","version":"TLS 1.3","client_handshake":{"version":"TLS 1.3","ciphers":[4865,5],"sig_algs":[1027]},"server_handshake":{"version":"TLS 1.3","cipher":4865,"exts":[43,51]}}"#;
    const OLD: &str = r#"{"subject":"CN=b.example","version":"TLSv1","server_handshake":{"version":"TLSv1","cipher":5}}"#;
    const CURVE: &str =
        r#"{"version":"TLS 1.2","server_handshake":{"version":"TLS 1.2","cipher":49199}}"#;
    const SHORT: &str =
        r#"{"subject":"CN=c.example","issuerdn":"CN=c.example","version":"TLS 1.2"}"#;

    fn protocols(found: &Found) -> Vec<&Asset> {
        found
            .assets
            .iter()
            .filter(|a| matches!(a.kind, AssetKind::Protocol(_)))
            .collect()
    }

    #[test]
    fn the_tls_events_of_suricata_say_what_was_agreed_on() {
        let mut text = String::from(
            "{\"timestamp\":\"2026-01-01T00:00:00.000000+0000\",\"event_type\":\"stats\",\
             \"stats\":{\"uptime\":1,\"app_layer\":{\"flow\":{\"tls\":4}}}}\n",
        );
        text.push_str(&event("tls", "192.0.2.1", NEW));
        text.push_str(&event("tls", "192.0.2.2", OLD));
        text.push_str(&event("tls", "192.0.2.1", NEW));
        text.push_str(&event("tls", "192.0.2.3", CURVE));
        text.push_str(&event("tls", "192.0.2.4", SHORT));
        // The same fields stand beside an alert, and count once.
        text.push_str(&event("alert", "192.0.2.2", OLD));
        // The short form names no version, and one handshake was not seen.
        text.push_str(&event("tls", "192.0.2.5", r#"{"subject":"CN=d.example"}"#));
        text.push_str(&event("tls", "192.0.2.5", r#"{"version":"UNDETERMINED"}"#));
        let found = scan("eve.json", text.into_bytes());
        assert!(!found.partly_read);
        let mut seen: Vec<(&str, &str, u32)> = protocols(&found)
            .iter()
            .map(|a| {
                let place = &a.occurrences[0];
                (
                    a.name.as_str(),
                    place.context.as_deref().unwrap(),
                    place.line.unwrap(),
                )
            })
            .collect();
        seen.sort_unstable();
        assert_eq!(
            seen,
            [
                (
                    "TLS 1.0, in a log of Suricata: TLS_RSA_WITH_RC4_128_SHA",
                    "server 192.0.2.2, port 443: 1 connection",
                    3
                ),
                (
                    "TLS 1.2, in a log of Suricata",
                    "server 192.0.2.4, port 443: 1 connection",
                    6
                ),
                (
                    "TLS 1.2, in a log of Suricata: TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
                    "server 192.0.2.3, port 443: 1 connection",
                    5
                ),
                (
                    "TLS 1.3, in a log of Suricata: TLS_AES_128_GCM_SHA256",
                    "server 192.0.2.1, port 443: 2 connections",
                    2
                ),
            ]
        );
        let group = "the group of the key exchange, which this log does not state";
        for asset in protocols(&found) {
            assert_eq!(asset.basis, Basis::Reported);
            assert_eq!(asset.properties[FOUND_BY], SURICATA_LOG);
            assert_eq!(crate::plan::evidence(asset), "observed");
            let not_seen = asset.properties.get("capture.notSeen");
            assert_eq!(
                not_seen.is_some_and(|text| text.contains(group)),
                !asset.name.contains("TLS_RSA_"),
                "{}: {not_seen:?}",
                asset.name
            );
        }
        // The names of servers and of the subjects stay out of the report.
        for asset in &found.assets {
            assert!(!format!("{asset:?}").contains(".example"), "{}", asset.name);
            assert!(!asset.name.starts_with("Unknown"), "{}", asset.name);
        }
    }

    #[test]
    fn a_session_taken_up_again_is_said() {
        let again = r#"{"session_resumed":true,"version":"TLS 1.2"}"#;
        let found = scan("eve.json", event("tls", "192.0.2.1", again).into_bytes());
        let protocols = protocols(&found);
        assert_eq!(protocols.len(), 1);
        assert!(protocols[0].properties.contains_key("capture.resumed"));
    }

    #[test]
    fn what_is_not_understood_in_a_log_is_said() {
        let good = event("tls", "192.0.2.1", NEW);
        for bad in [
            event("tls", "192.0.2.1", r#"{"version":"0x7e01"}"#),
            event("tls", "a.example", NEW),
            "{\"timestamp\":\"2026\",\"event_type\":\"tls\",\"tls\":{\"version\":\n".to_string(),
        ] {
            let found = scan("eve.json", format!("{good}{bad}").into_bytes());
            assert!(found.partly_read, "{bad}");
            assert_eq!(protocols(&found).len(), 1, "{bad}");
        }
        // A last line without its end is read.
        let found = scan(
            "eve.json",
            format!("{good}{}", good.trim_end()).into_bytes(),
        );
        assert!(!found.partly_read);
        let count = &protocols(&found)[0].properties["capture.connections"];
        assert_eq!(count, "2");
        // Another list of events is no such log.
        let other = good.replace("\"timestamp\"", "\"time\"");
        assert!(protocols(&scan("eve.json", other.into_bytes())).is_empty());
    }
}
