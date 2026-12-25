//! Debian binary packages. The ar member lengths are decimal and the
//! padding after an odd-length member is outside its declared length.

use super::old::Out;

fn member(data: &[u8]) -> Option<(&str, &[u8], &[u8])> {
    let header = data.get(..60)?;
    if !header.ends_with(b"`\n") {
        return None;
    }
    let name = std::str::from_utf8(header.get(..16)?).ok()?.trim_end();
    let name = name.strip_suffix('/').unwrap_or(name);
    let size = std::str::from_utf8(header.get(48..58)?).ok()?.trim_end();
    if !size.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let size = size.parse::<usize>().ok()?;
    let end = 60usize.checked_add(size)?;
    let content = data.get(60..end)?;
    let mut rest = data.get(end..)?;
    // Some programs leave out the padding behind the last member.
    if size & 1 != 0 && !rest.is_empty() {
        rest = rest.strip_prefix(b"\n")?;
    }
    Some((name, content, rest))
}

fn after_version(data: &[u8]) -> Option<&[u8]> {
    let ("debian-binary", version, rest) = member(data.strip_prefix(b"!<arch>\n")?)? else {
        return None;
    };
    // deb(5): the number behind the dot may grow, and lines may follow.
    version.starts_with(b"2.").then_some(rest)
}

pub(super) fn is(data: &[u8]) -> bool {
    after_version(data).is_some()
}

pub(super) fn read(data: &[u8], out: &mut Out<'_>) -> bool {
    let Some(mut rest) = after_version(data) else {
        return false;
    };
    let mut payload = false;
    let mut whole = true;
    while !rest.is_empty() {
        let Some((name, content, next)) = member(rest) else {
            return false;
        };
        rest = next;
        let suffix = if let Some(suffix) = name.strip_prefix("data.tar") {
            if payload {
                return false;
            }
            payload = true;
            suffix
        } else if let Some(suffix) = name.strip_prefix("control.tar") {
            suffix
        } else {
            // deb(5): more members may follow the data, and a program that
            // installs passes over them. A signature is one
            // (`_gpgorigin`). They are files like those of other archives.
            if !name.is_empty() {
                let Some(read) = out.file(name, content) else {
                    return false;
                };
                whole &= read;
            }
            continue;
        };
        // Only hand on the advertised encoding. Unsupported streams are
        // counted once, by their signature, by the ordinary scan.
        let valid = match suffix {
            "" => super::kind(content) == Some(super::Kind::Tar),
            ".gz" => super::kind(content) == Some(super::Kind::Gzip),
            ".zst" => super::kind(content) == Some(super::Kind::Zstandard),
            ".xz" => super::not_opened(content) == Some("xz"),
            ".bz2" => super::not_opened(content) == Some("bzip2"),
            _ => false,
        };
        if !valid {
            whole = false;
            continue;
        }
        let Some(read) = out.file(name, content) else {
            return false;
        };
        whole &= read;
    }
    payload && whole
}
