//! Debian binary packages. The ar member lengths are decimal and the
//! padding after an odd-length member is outside its declared length.

use super::out::Out;
use super::passing::Blocks;
use super::CLOSED_START;

/// The first bytes of an archive of `ar`.
const START: &[u8] = b"!<arch>\n";
/// The length of the header of a member.
const HEADER: usize = 60;

/// The name of a member and the length of its content, from its header.
fn member(header: &[u8]) -> Option<(&str, u64)> {
    let header = header.get(..HEADER)?;
    if !header.ends_with(b"`\n") {
        return None;
    }
    let name = std::str::from_utf8(header.get(..16)?).ok()?.trim_end();
    let name = name.strip_suffix('/').unwrap_or(name);
    let size = std::str::from_utf8(header.get(48..58)?).ok()?.trim_end();
    if !size.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((name, size.parse().ok()?))
}

/// Where the header of the next member stands, and the end of the archive when
/// there is none. `None` when something else is there.
fn next(data: &mut dyn Blocks, content: u64, size: u64) -> Option<u64> {
    let end = content.checked_add(size)?;
    // Some programs leave out the padding behind the last member.
    if size & 1 == 0 || data.up_to(end, 1).is_empty() {
        return Some(end);
    }
    (data.get(end, 1)? == b"\n").then_some(end + 1)
}

/// The place behind the version, which the first member holds.
fn after_version(data: &mut dyn Blocks) -> Option<u64> {
    let first = START.len();
    let content = first + HEADER;
    let head = data.up_to(0, content + 2);
    let ("debian-binary", size) = member(head.strip_prefix(START)?)? else {
        return None;
    };
    // deb(5): the number behind the dot may grow, and lines may follow.
    if !head.get(content..)?.starts_with(b"2.") || size < 2 {
        return None;
    }
    let content = content as u64;
    data.can_hold(content, size)
        .then(|| next(data, content, size))
        .flatten()
}

pub(super) fn is(data: &[u8]) -> bool {
    after_version(&mut super::Held(data)).is_some()
}

pub(super) fn read(data: &mut dyn Blocks, out: &mut Out<'_>) -> bool {
    let Some(mut at) = after_version(data) else {
        return false;
    };
    let mut payload = false;
    let mut whole = true;
    while !data.up_to(at, 1).is_empty() {
        let Some((name, size)) = data.get(at, HEADER).and_then(member) else {
            return false;
        };
        let (name, content) = (name.to_string(), at.saturating_add(HEADER as u64));
        if !data.can_hold(content, size) {
            return false;
        }
        // deb(5): more members may follow the data, and a program that
        // installs passes over them. A signature is one (`_gpgorigin`). They
        // are files like those of other archives.
        let mut handed_on = !name.is_empty();
        let suffix = if let Some(suffix) = name.strip_prefix("data.tar") {
            if payload {
                return false;
            }
            payload = true;
            Some(suffix)
        } else {
            name.strip_prefix("control.tar")
        };
        if let Some(suffix) = suffix {
            // Only hand on the advertised encoding. Unsupported streams are
            // counted once, by their signature, by the ordinary scan.
            let start = usize::try_from(size).unwrap_or(usize::MAX);
            let start = data.up_to(content, start.min(CLOSED_START));
            handed_on = match suffix {
                "" => super::kind(start) == Some(super::Kind::Tar),
                ".gz" => super::kind(start) == Some(super::Kind::Gzip),
                ".zst" => super::kind(start) == Some(super::Kind::Zstandard),
                ".xz" => super::not_opened(start) == Some("xz"),
                ".bz2" => super::not_opened(start) == Some("bzip2"),
                _ => false,
            };
            whole &= handed_on;
        }
        if handed_on {
            let Some(read) = out.file(&name, data, content, size) else {
                return false;
            };
            whole &= read;
        }
        let Some(next) = next(data, content, size) else {
            return false;
        };
        at = next;
    }
    payload && whole
}
