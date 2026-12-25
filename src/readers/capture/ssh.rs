//! The clear part of an SSH connection: the version line and the lists of
//! algorithms (RFC 4253, sections 4.2 and 7.1).

use super::bytes::{Read, Rest};

/// How far into a stream the version line may stand. A server may send other
/// lines before it.
const LATEST_START: usize = 8 * 1024;
/// The longest name and the most names that are read of one list.
const LONGEST_NAME: usize = 128;
const MOST_NAMES: usize = 256;

/// One side of a connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Side {
    /// The version of the protocol: `2.0`, `1.99`, `1.5`
    pub version: String,
    /// The program, as it calls itself
    pub software: String,
    /// The lists of key exchange, host key, cipher and MAC for both
    /// directions. `None` where version 1 is spoken
    pub lists: Option<[Vec<String>; 6]>,
}

/// Whether a stream begins like one. The byte 0 in front is not of the stream:
/// a segment that keeps a silent connection alive can hold one byte with the
/// number before the next one (RFC 9293, section 3.8.4).
pub(super) fn starts(stream: &[u8]) -> bool {
    stream
        .strip_prefix(&[0])
        .unwrap_or(stream)
        .starts_with(b"SSH-")
}

/// The version that a side names when it has both 1 and 2.
pub(super) const BOTH: &str = "1.99";

/// Whether a side speaks version 1 only.
pub(super) fn is_old(version: &str) -> bool {
    version.starts_with("1.") && version != BOTH
}

/// Whether a version is one that is known here.
pub(super) fn is_known(version: &str) -> bool {
    version == "2.0" || version.starts_with("1.")
}

/// Which version two sides speak, by the versions that they name, and whether
/// the server says that it takes version 1 besides version 2.
///
/// A server names 1.99 when it is set to be compatible with old clients
/// (RFC 4253, section 5.1). It speaks the version of its client, so 1.99 does
/// not say that version 1 was used. From a client it says nothing about the
/// server.
pub(super) fn spoken(client: Option<&str>, server: Option<&str>) -> (String, bool) {
    let old = [client, server].into_iter().flatten().find(|v| is_old(v));
    let old_too = old.is_none() && server == Some(BOTH);
    (old.unwrap_or("2.0").to_string(), old_too)
}

/// The version in the line of a side: `1.99` in `SSH-1.99-OpenSSH_3.9`.
pub(super) fn version_of(line: &str) -> Option<&str> {
    let version = line.strip_prefix("SSH-")?.split('-').next()?.trim_end();
    is_known(version).then_some(version)
}

/// Read one side.
/// With `last` nothing more will come: then the first line counts alone.
pub(super) fn side(stream: &[u8], last: bool) -> Read<Side> {
    let mut rest = stream;
    let mut before = 0;
    let line = loop {
        let Some(end) = rest.iter().position(|byte| *byte == b'\n') else {
            return if before + rest.len() > LATEST_START {
                Read::No
            } else {
                Read::More
            };
        };
        let (line, after) = rest.split_at(end + 1);
        rest = after;
        before += line.len();
        if starts(line) {
            break line;
        }
        if before > LATEST_START {
            return Read::No;
        }
    };
    let shown: String = String::from_utf8_lossy(line)
        .trim_end()
        .chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .take(LONGEST_NAME)
        .collect();
    let mut parts = shown.splitn(3, '-').skip(1);
    let version = parts.next().unwrap_or("").to_string();
    // What stands after a space is a remark.
    let software = parts
        .next()
        .and_then(|text| text.split(' ').next())
        .unwrap_or("")
        .to_string();
    if is_old(&version) || !is_known(&version) {
        return if is_old(&version) {
            Read::Done(Side {
                version,
                software,
                lists: None,
            })
        } else {
            Read::No
        };
    }
    let mut packet = Rest(rest);
    let length = packet.u32().and_then(|n| usize::try_from(n).ok());
    if length.is_some_and(|length| length > 256 * 1024) {
        return Read::No;
    }
    let Some(body) = length.and_then(|length| packet.take(length)) else {
        return if last {
            Read::Done(Side {
                version,
                software,
                lists: None,
            })
        } else {
            Read::More
        };
    };
    let mut body = Rest(body);
    // The length of the filling, and the number of the message.
    if body.u8().is_none() || body.u8() != Some(20) || body.take(16).is_none() {
        // Version 1 follows on a line that names both.
        return if version == BOTH {
            Read::Done(Side {
                version,
                software,
                lists: None,
            })
        } else {
            Read::No
        };
    }
    let mut lists: [Vec<String>; 6] = Default::default();
    let mut too_many = false;
    for list in &mut lists {
        let Some(names) = body.list(4) else {
            return Read::No;
        };
        *list = names
            .0
            .split(|byte| *byte == b',')
            .filter(|name| {
                !name.is_empty()
                    && name.len() <= LONGEST_NAME
                    && name.iter().all(u8::is_ascii_graphic)
            })
            .map(|name| String::from_utf8_lossy(name).into_owned())
            .take(MOST_NAMES + 1)
            .collect();
        too_many |= list.len() > MOST_NAMES;
    }
    // Of a list that was not read to its end nothing is said to be agreed.
    Read::Done(Side {
        version,
        software,
        lists: (!too_many).then_some(lists),
    })
}

/// An authenticated cipher does not use a separately negotiated MAC.
pub(super) fn authenticates(name: &str) -> bool {
    name.contains("-gcm") || name.starts_with("chacha20-poly1305")
}

/// What the two sides agree on: for each list the first name of the client
/// that the server has too (RFC 4253, section 7.1). `None` for a list
/// without one.
pub(super) fn agreed(client: &Side, server: &Side) -> Option<[Option<String>; 6]> {
    let (client, server) = (client.lists.as_ref()?, server.lists.as_ref()?);
    let mut out: [Option<String>; 6] = Default::default();
    for ((slot, client), server) in out.iter_mut().zip(client).zip(server) {
        *slot = client
            .iter()
            .filter(|name| !crate::knowledge::ssh_names::is_kex_marker(name))
            .find(|name| server.contains(name))
            .cloned();
    }
    // A cipher that authenticates by itself needs no MAC.
    for (cipher, mac) in [(2, 4), (3, 5)] {
        let own = out
            .get(cipher)
            .and_then(Option::as_deref)
            .is_some_and(authenticates);
        if own {
            if let Some(slot) = out.get_mut(mac) {
                *slot = None;
            }
        }
    }
    Some(out)
}
