//! Texts with bytes of zero in them: the padding behind the last line that a
//! crash or an editor of another system leaves, and a single one between the
//! letters. The readers of text take such a file for a binary one and pass
//! it over. So the text is read once more without the zeros, and the scan
//! says that the file was read in part, because a program that stops at the
//! first zero sees less of it.
//!
//! A script with an archive behind it is the same case: its text is read by
//! itself. The archive is opened or named elsewhere.

use crate::archive;
use crate::error::{Error, Result};
use crate::fsio::FileView;
use crate::model::Found;
use zeroize::Zeroizing;

use super::Ctx;

/// So many bytes of zero between the letters are no sign of a binary file,
/// and of a long text one in a hundred.
const FEW: usize = 3;

/// Whether a byte stands in no text, also not in one with zeros in it.
fn no_text(b: &u8) -> bool {
    (*b < 0x20 && !b"\0\t\n\r\x0C\x1B".contains(b)) || *b == 0x7F
}

/// The text of a file without its zeros. The ones between the letters become
/// blanks, so that everything keeps its place. `None` for a file without any,
/// and for one that is no text without them.
fn text(data: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    if !data.contains(&0) {
        return None;
    }
    let end = data.iter().rposition(|b| *b != 0)?.checked_add(1)?;
    let kept = data.get(..end)?;
    let inside = kept.iter().filter(|b| **b == 0).count();
    let few = inside <= FEW || inside.saturating_mul(100) <= kept.len();
    if !few || kept.iter().any(no_text) || !kept.iter().any(|b| b"\n\r".contains(b)) {
        return None;
    }
    let mut plain = Zeroizing::new(kept.to_vec());
    for b in plain.iter_mut().filter(|b| **b == 0) {
        *b = b' ';
    }
    std::str::from_utf8(&plain).is_ok().then_some(plain)
}

/// Read a text with bytes of zero in it once more, without them. What was
/// found the first time stands unless the second time finds more.
pub(super) fn read_again(
    view: &mut FileView,
    cx: &Ctx<'_>,
    mut first: (Found, Option<Error>),
) -> (Found, Option<Error>) {
    let Ok(Some((mut plain, in_part))) = plain(view, cx) else {
        first.0.partly_read |= first.0.is_empty() && super::damaged_settings(view, cx);
        return first;
    };
    let plain = std::mem::take(&mut *plain);
    let mut plain = FileView::from_bytes(view.rel(), plain, cx.limits);
    let (mut again, error) = super::read_as_it_is(&mut plain, cx);
    let (found, _) = &first;
    let silent = found.is_empty() && found.not_understood.is_none();
    if again.assets.len() > found.assets.len() || (silent && again.not_understood.is_some()) {
        again.partly_read |= in_part || found.partly_read;
        return (again, first.1.or(error));
    }
    first
}

/// The text to read once more, and whether something of the file is left
/// that nobody reads or names.
fn plain(view: &mut FileView, cx: &Ctx<'_>) -> Result<Option<(Zeroizing<Vec<u8>>, bool)>> {
    // Files without a zero in their first part are read as text already.
    if !view.head().contains(&0) && view.size() <= view.head().len() as u64 {
        return Ok(None);
    }
    if view.head().starts_with(b"#!") {
        let start = view.read_at(0, 1 << 20)?;
        if let Some((script, known)) = archive::script_in_front(view, &start) {
            return Ok(Some((Zeroizing::new(script.to_vec()), !known)));
        }
    }
    // Nearly every binary file ends here, before it is read whole.
    if view.head().iter().take(8192).any(no_text) {
        return Ok(None);
    }
    let Some(plain) = view.full(cx.limits.max_file_bytes)?.and_then(text) else {
        return Ok(None);
    };
    // The head of a tar file is text and zeros too.
    Ok(archive::detect(view)?.is_none().then_some((plain, true)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::readers::tests::scan;

    const SITE: &str =
        "server {\n  listen 443 ssl;\n  ssl_protocols SSLv3;\n  ssl_ciphers RC4-MD5;\n}\n";
    const CODE: &str = "import hashlib\nh = hashlib.md5(b\"x\")\n";

    fn names(found: &Found) -> Vec<String> {
        let mut names: Vec<String> = found.assets.iter().map(|a| a.name.clone()).collect();
        names.sort();
        names
    }

    #[test]
    fn a_text_with_a_zero_in_it_is_read_and_said_to_be_read_in_part() {
        for (name, plain) in [
            ("site.conf", SITE),
            ("nginx.conf", SITE),
            ("my.cnf", "[mysqld]\nssl-cipher = RC4-SHA\n"),
            ("a.py", CODE),
        ] {
            let whole = scan(name, plain.as_bytes().to_vec());
            assert!(!whole.assets.is_empty() && !whole.partly_read, "{name}");
            let behind = format!("{plain}{}", "\0".repeat(700));
            let inside = plain.replacen('\n', "\0\n", 1);
            for text in [format!("{plain}\0"), behind, inside] {
                let found = scan(name, text.into_bytes());
                assert_eq!(names(&found), names(&whole), "{name}");
                // Code with a single zero was read in full before.
                assert!(found.partly_read || name == "a.py", "{name}");
                // Nothing moved.
                let line = |found: &Found| found.assets[0].occurrences[0].line;
                assert_eq!(line(&found), line(&whole), "{name}");
            }
        }
        let padded = scan("a.py", [CODE.as_bytes(), &[0; 700]].concat());
        assert!(padded.partly_read);
        // Settings that no reader knows are listed as those.
        let found = scan("x.conf", b"port = 1\0\nmy.protocol = SSLv3\n".to_vec());
        assert!(found.not_understood.is_some() && found.partly_read);
    }

    #[test]
    fn the_text_of_a_script_in_front_of_an_archive_is_read() {
        let script = b"#!/bin/sh\nopenssl enc -des3 -in a\nexit 0\n";
        let whole = scan("a.sh", script.to_vec());
        assert!(!whole.assets.is_empty());
        for (behind, in_part) in [
            (&[0xFD, b'7', b'z', b'X', b'Z', 0, 0, 4][..], false),
            (&[0x1F, 0x8B, 8, 0, 0, 0, 0, 0, 0, 3, 3, 0][..], false),
            (&[1, 2, 3, 0, 4][..], true),
        ] {
            let found = scan("a.sh", [&script[..], behind].concat());
            assert_eq!(names(&found), names(&whole));
            assert_eq!(found.partly_read, in_part, "{behind:?}");
        }
    }

    #[test]
    fn a_binary_file_and_a_text_that_names_nothing_stay_what_they_were() {
        for (bytes, in_part) in [
            (b"port = 1\0\nhost = a\n".to_vec(), false),
            // Values between zeros, as the memory of a process has them.
            (b"A=1\0SSL_VERSION=SSLv3\0B=2\0C=3\0D=4\0\n".to_vec(), true),
            ([SITE.as_bytes(), &[0, 1, 2, 3]].concat(), true),
            ([0; 900].to_vec(), false),
            (Vec::new(), false),
        ] {
            // Settings that nobody could read are said to be read in part.
            for (name, says) in [("x.conf", in_part), ("x.bin", false)] {
                let found = scan(name, bytes.clone());
                assert!(found.assets.is_empty(), "{name}: {bytes:?}");
                assert_eq!(found.partly_read, says, "{name}: {bytes:?}");
            }
        }
        let plain = |data: &[u8]| text(data).map(|text| text.to_vec());
        assert_eq!(plain(b"a\0b\nc\0"), Some(b"a b\nc".to_vec()));
        assert_eq!(plain(b"a b\nc"), None);
        assert_eq!(plain("a\0é\n".as_bytes()), Some("a é\n".into()));
        assert_eq!(plain(b"a\0\xE9\n"), None);
    }
}
