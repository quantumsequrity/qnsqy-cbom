//! The words around the version text of OpenSSL in a program.
//!
//! A program that was compiled for OpenSSL can write its version text into a
//! text of its own (nginx: "built with OpenSSL 1.1.1w  11 Sep 2023"). Another
//! one only speaks of a version: it asks for it, was tested with it or warns
//! of it, and that says nothing of what is in the file. So a version text
//! counts where nothing else stands in the text, and where the words around
//! it say themselves that the program was made with this version. All other
//! words count for nothing, in whatever language they are.

use std::sync::LazyLock;

use regex::bytes::{Regex, RegexBuilder};

/// How many bytes in front of a version text are looked at.
pub(super) const IN_FRONT: usize = 200;
/// How many bytes behind it are looked at.
pub(super) const BEHIND: usize = 64;

fn words(pattern: &str) -> Option<Regex> {
    RegexBuilder::new(pattern)
        .unicode(false)
        .case_insensitive(true)
        .build()
        .ok()
}

/// Words that speak of a version without having it: a wish, a condition, a
/// comparison, a warning, or what another program did.
const NOT_OF_THIS_FILE: &[&str] = &[
    "affected",
    "after",
    "another",
    "before",
    "broken",
    "bugs?",
    "can",
    "cannot",
    "[a-z]*compatib[a-z]*",
    "could",
    "created",
    r"e\.g",
    "earlier",
    "encrypted",
    "examples?",
    "expect[a-z]*",
    "fix[a-z]*",
    "formerly",
    "generated",
    "has to",
    "have to",
    "if",
    "instead",
    "later",
    "latest",
    "least",
    "may",
    "might",
    "minim[a-z]*",
    "must",
    "[a-z]+n't",
    "needed",
    "needs?",
    "never",
    "newer",
    "no",
    "not",
    "old",
    "older",
    "only",
    "originally",
    "other",
    "[a-z]*patch(?:ed|es)?",
    "please",
    "previous(?:ly)?",
    "prior",
    "produced",
    "recommend[a-z]*",
    "replaced",
    "requir[a-z]*",
    "shall",
    "should",
    "signed",
    "since",
    "superseded",
    "supported",
    "supports",
    "tested",
    "testing",
    "tests (?:against|with)",
    "than",
    "to be",
    "unless",
    "unsupported",
    "until",
    "[a-z]*vulnerab[a-z]*",
    "wanted",
    "wants?",
    "when",
    "whether",
    "without",
    "workarounds?",
    "would",
];

static SPEAKS_OF: LazyLock<Option<Regex>> = LazyLock::new(|| {
    let all = NOT_OF_THIS_FILE.join("|");
    words(&format!("(?:^|[^a-z0-9])(?:{all})(?:[^a-z0-9]|$)"))
});

/// Words that say that a program was made with what they name: "built with",
/// "statically linked", "Compile: ", "Library build, ", "This app uses".
static MADE_WITH: LazyLock<Option<Regex>> = LazyLock::new(|| {
    words(concat!(
        r"(?:^|[^a-z0-9])(?:(?:built|bundled|compiled|linked)(?:[^a-z0-9]|$)",
        r"|(?:build|compile)(?:[:=,]|[ -]time))",
        r"|^[^a-z0-9]*(?:this [a-z]+ (?:[a-z]+ )?)?(?:contains|includes|uses|using)[^a-z0-9]*$",
    ))
});

/// A label and no other word: "SSL library: ", "OpenSSL version = ".
static LABEL: LazyLock<Option<Regex>> = LazyLock::new(|| {
    words(concat!(
        r"^[^a-z0-9]*(?:(?:backend|crypto|cryptographic|engine|headers?|lib|libcrypto|library",
        r"|libssl|openssl|provider|ssl|tls|toolkit|version)(?:[^a-z0-9]+|$))+$",
    ))
});

/// The name of a program with its own version, and then a list:
/// "neon 0.37.1: ", "OpenSSH_7.4p1, ", "curl/7.29.0 (".
static OF_A_PROGRAM: LazyLock<Option<Regex>> = LazyLock::new(|| {
    words(concat!(
        r"^[^a-z0-9]*[a-z][a-z_+-]*[ /_-]*(?:version |release |v)?[0-9][a-z0-9_.+~-]*",
        r"\s*[,;|/+(\[:=\n]",
    ))
});

/// A document, a report of a mistake or a place in a text, which has a number
/// as a program has: "CVE-2017-3731, ", "RFC 5246: ", "Section 4.1, ".
static OF_A_DOCUMENT: LazyLock<Option<Regex>> = LazyLock::new(|| {
    words(concat!(
        r"^[^a-z0-9]*(?:advisory|appendix|article|bug|bulletin|chapter|cve|cwe|dsa|figure|fips",
        r"|ghsa|iso|issue|item|nist|note|page|part|pr|question|rfc|rh[bes]a|section|step|table",
        r"|ticket|usn|vu)[^a-z]*[0-9]",
    ))
});

/// What makes one version a range or a choice: "or newer", "and up", "+".
static GOES_ON: LazyLock<Option<Regex>> = LazyLock::new(|| {
    words(concat!(
        r#"^[\s,("']*(?:\+|or(?:[^a-z0-9]|$)|(?:and |any |an )*(?:above|below|better|earlier"#,
        r"|greater|higher|later|lower|newer|older|onwards?|up|upwards?)(?:[^a-z0-9]|$))",
    ))
});

/// An empty line. Behind a colon or a comma the text goes on all the same.
static EMPTY_LINE: LazyLock<Option<Regex>> =
    LazyLock::new(|| words(r"[^:,\s][ \t\r]*\n[ \t\r]*\n"));

fn says(what: &LazyLock<Option<Regex>>, text: &str) -> bool {
    what.as_ref()
        .is_some_and(|what| what.is_match(text.as_bytes()))
}

/// Whether a text is too short to say anything: the last bytes of a table in
/// front of a text can look like a letter.
pub(super) fn is_bare(text: &str) -> bool {
    text.chars()
        .filter(|c| c.is_alphanumeric())
        .nth(1)
        .is_none()
}

/// The marks that divide a sentence or a list.
const MARKS: [char; 6] = [',', ';', '(', ')', '[', ']'];

/// What stands around a text in the same string of a program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Around {
    /// What stands in front of it
    pub front: String,
    /// Whether that is all of it
    begun: bool,
    /// What stands behind it
    pub behind: String,
}

impl Around {
    /// What stands in front of `start` and behind `end`, up to the first
    /// byte on each side that no text holds.
    pub(super) fn of(data: &[u8], start: usize, end: usize) -> Self {
        let no_text =
            |byte: &u8| (*byte < 0x20 && !matches!(byte, b'\t' | b'\n' | b'\r')) || *byte == 0x7F;
        let front = data
            .get(start.saturating_sub(IN_FRONT)..start)
            .and_then(|front| front.rsplit(no_text).next())
            .unwrap_or(&[]);
        let behind = data
            .get(end..data.len().min(end.saturating_add(BEHIND)))
            .and_then(|behind| behind.split(no_text).next())
            .unwrap_or(&[]);
        // Letters of other languages belong to the text. Other bytes stand
        // for no letter and end it.
        let begun = front.len() < IN_FRONT;
        let front = String::from_utf8_lossy(front);
        let behind = String::from_utf8_lossy(behind);
        let last = front.rsplit(char::REPLACEMENT_CHARACTER).next();
        let first = behind.split(char::REPLACEMENT_CHARACTER).next();
        Self {
            front: last.unwrap_or_default().to_string(),
            begun,
            behind: first.unwrap_or_default().to_string(),
        }
    }

    /// Whether nothing stands in front of it in its own line, and nothing in
    /// the lines above speaks of it.
    pub(super) fn is_alone(&self) -> bool {
        (self.front.is_empty() || self.front.ends_with(['\t', '\n', '\r']))
            && Self {
                behind: String::new(),
                ..self.clone()
            }
            .is_of_this_file()
    }

    /// Whether the words say that the program was made with the version that
    /// they stand around, or there are none.
    pub(super) fn is_of_this_file(&self) -> bool {
        if says(&GOES_ON, &self.behind) || says(&SPEAKS_OF, self.next_words()) {
            return false;
        }
        let line_behind = self.behind.split(['\n', '\r']).next().unwrap_or_default();
        let ends = !line_behind.trim_start().starts_with(char::is_alphanumeric);
        // Words above an empty line belong to something else.
        let empty = EMPTY_LINE
            .as_ref()
            .and_then(|empty| empty.find_iter(self.front.as_bytes()).last())
            .and_then(|empty| self.front.get(empty.end()..));
        let (front, begun) = match empty {
            Some(front) => (front, true),
            None => (self.front.as_str(), self.begun),
        };
        if is_bare(front) {
            return ends;
        }
        // The words directly in front, or those above when it begins a line.
        let here = front.rsplit('\n').next().unwrap_or_default();
        let begins_a_line = is_bare(here);
        let line = if begins_a_line {
            let above = front.rsplit('\n').find(|line| !is_bare(line));
            above.unwrap_or_default()
        } else {
            here
        };
        let words = line.rsplit(MARKS).next().unwrap_or_default();
        let words = words.rsplit(". ").next().unwrap_or_default();
        if says(&SPEAKS_OF, words) {
            return false;
        }
        if says(&MADE_WITH, words) {
            return true;
        }
        // Behind a label and in a list, what stands before it tells.
        ends && (begins_a_line || is_bare(words) || says(&LABEL, words))
            && !says(&SPEAKS_OF, front)
            && (says(&MADE_WITH, line)
                || says(&LABEL, line)
                || (begun && says(&OF_A_PROGRAM, front) && !says(&OF_A_DOCUMENT, front)))
    }

    /// The words behind it up to the next mark. On the next line the
    /// sentence goes on only with a small letter.
    fn next_words(&self) -> &str {
        let open = [' ', '\t', '(', ',', '"', '\''];
        let mut rest = self.behind.trim_start_matches(open);
        if rest.starts_with(['\n', '\r']) {
            rest = rest.trim_start();
            if !rest.starts_with(char::is_lowercase) {
                return "";
            }
        }
        let rest = rest.split(MARKS).next().unwrap_or_default();
        let rest = rest.split(['\n', '\r']).next().unwrap_or_default();
        rest.split(". ").next().unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT: &str = "OpenSSL 1.0.1e 11 Feb 2013";

    fn counts(front: &str, behind: &str) -> bool {
        // The bytes beside it belong to other texts.
        let data = format!("needs\0{front}{TEXT}{behind}\0 or newer");
        let start = data.len() - "\0 or newer".len() - behind.len() - TEXT.len();
        Around::of(data.as_bytes(), start, start + TEXT.len()).is_of_this_file()
    }

    #[test]
    fn a_version_counts_alone_and_where_the_program_says_that_it_was_made_with_it() {
        for (front, behind) in [
            ("", ""),
            ("\n\t", "\n"),
            ("(", ")"),
            ("", "\nUsage: %s [options]\n"),
            ("", " (Library: "),
            // One byte of a table in front of the text.
            ("k", ""),
            // nginx, HAProxy, the library neon, stunnel, Exim, ProFTPD
            ("built with ", "\n"),
            ("built with ", " (running with "),
            (
                "Built with SSL library version : ",
                "\nRunning on SSL library version : %s%s",
            ),
            (
                "neon 0.37.1: Library build, IPv6, Expat 2.7.3, zlib 1.3.1.zlib-ng, ",
                " (thread-safe), libproxy, libntlm 1.8.",
            ),
            ("Compiled/running with ", ""),
            (
                "Library version: OpenSSL: Compile: ",
                "\n                          Runtime: %s\n",
            ),
            (
                "compiled using OpenSSL version '",
                "' headers, but linked to OpenSSL version '%s' library",
            ),
            ("Compiled with: zlib 1.2.11, ", ""),
            ("Built with zlib 1.2 and ", ""),
            ("mytool 1.2\nCompiled with ", ""),
            ("Compiled with\n", "\n"),
            ("SSL support: compiled with ", ""),
            ("statically linked ", ""),
            ("Built-in ", "."),
            ("compile-time version ", "\n"),
            ("This app uses ", ""),
            ("SSL library: ", ""),
            ("Library:\n", ""),
            ("OpenSSH_7.4p1, ", "\n"),
            ("mytool 1.2 (", ")"),
            ("mytool version 1.2\n", "\n"),
            ("curl/7.29.0 (", ") libssh2/1.4"),
            ("You need nothing else.\n\n", ""),
            // The program says it, whatever it says behind it.
            ("built with ", " support enabled"),
            ("This program was built with ", ""),
            ("Built with ", ", now running with 3.0"),
            // Names that begin like the word for a document
            ("bugzilla 5.0, ", ""),
            ("partclone-0.3.2, ", ""),
            ("rfcdiff 1.45, ", ""),
        ] {
            assert!(counts(front, behind), "{front:?} {behind:?}");
        }
    }

    #[test]
    fn a_version_that_is_only_spoken_of_does_not_count() {
        let list = format!("This app requires one of:\n  {TEXT}\n  ");
        let supported = format!("Supported versions: {TEXT}, ");
        let choice = format!("{TEXT} or ");
        for (front, behind) in [
            ("This app requires ", " or newer"),
            ("This app requires ", ""),
            ("This app requires\n", ""),
            ("This app requires\r\n", "\r\nor newer"),
            ("This app requires:\n\n", ""),
            (&list, ""),
            (&supported, ""),
            (&choice, ""),
            ("needs ", " or later"),
            ("needs zlib 1.2, ", " and Qt"),
            ("needs the MD5 part of ", ""),
            ("tested against ", ""),
            ("Minimum version: ", ""),
            ("openssl_requires=", ""),
            ("Must be built with ", ""),
            ("not compiled with ", ""),
            ("doesn't work with ", ""),
            ("if built with ", ""),
            ("can be linked with ", ""),
            ("This program only runs when compiled against ", ""),
            ("Compiled with zlib 1.2.11 (tested with ", ")"),
            ("Compiled with zlib 1.2.11, works with ", ""),
            ("The certificate was made with ", ""),
            ("Remote SSL library: ", ""),
            ("Do not run a server using ", ""),
            ("Known to break with: ", ""),
            ("This is not part of ", ""),
            ("Foo 1.2 requires: ", ""),
            ("Foo 1.2 works with: Bar, ", ""),
            ("with ", ""),
            ("for ", ""),
            ("", " or newer"),
            ("(", " or newer)"),
            ("", " (or newer)"),
            ("", " and later"),
            ("", "+"),
            ("", "\nor newer is required"),
            ("", " is required"),
            ("\"", "\" is required"),
            ("", "\nis required to run this"),
            ("", " has a bug"),
            ("", " found"),
            ("", " or LibreSSL"),
            ("built with ", " or newer"),
            // A document or a report has a number too.
            ("CVE-2017-3731, ", ""),
            ("cve-2017-3731: ", ""),
            ("\n CVE-2017-3731\n", "\n"),
            ("RFC-5246, ", ""),
            ("RFC 5246: ", ""),
            ("Bug #1234, ", ""),
            ("Section 4.1: ", ""),
            // What it was once made with, and is not now
            ("Originally built with ", ", now replaced"),
            ("Originally built with ", ""),
            ("built with ", ", now replaced"),
            ("built with ", " (since superseded by 1.1.1)"),
            ("Previously linked with ", ""),
            ("formerly compiled with ", ""),
            ("built with ", " compatibility"),
            // Other languages
            ("ben\u{f6}tigt ", ""),
            ("Diese Anwendung ben\u{f6}tigt:\n", ""),
            (
                "\u{9700}\u{8981} ",
                " \u{6216}\u{66f4}\u{9ad8}\u{7248}\u{672c}",
            ),
            ("", " \u{6216}\u{66f4}\u{9ad8}\u{7248}\u{672c}"),
            ("SSL library: ", " \u{6216}\u{66f4}\u{9ad8}\u{7248}\u{672c}"),
        ] {
            assert!(!counts(front, behind), "{front:?} {behind:?}");
        }
    }

    #[test]
    fn what_is_too_far_in_front_is_not_guessed() {
        // The beginning of a long text is not seen: the name of a program
        // with its version could stand in the middle of a sentence.
        let long = |start: &str| format!("{}{start}", "- ".repeat(IN_FRONT));
        assert!(!counts(&long("mytool 1.2, "), ""));
        assert!(counts(&long("mytool 1.2, compiled with "), ""));
        assert!(counts(&long(""), ""));
        assert!(counts("- mytool 1.2, ", ""));
    }

    #[test]
    fn the_text_of_a_library_that_stands_alone_has_nothing_in_front() {
        let alone = |data: &str| {
            let start = data.find("Lib").unwrap();
            Around::of(data.as_bytes(), start, data.len()).is_alone()
        };
        for data in ["Lib", "x\0Lib", "\n\nLib", "mytool 1.2\nLib", "\u{1}Lib"] {
            assert!(alone(data), "{data:?}");
        }
        for data in [
            "xLib",
            " Lib",
            "needs\nLib",
            "needs:\r\n\r\nLib",
            "made by\nLib",
        ] {
            assert!(!alone(data), "{data:?}");
        }
        // A byte that is no letter in any language ends the text.
        assert!(Around::of(b"needs \xC3Lib", 7, 10).is_alone());
        assert!(!Around::of(b"\xC3\xA9Lib", 2, 5).is_alone());
    }
}
