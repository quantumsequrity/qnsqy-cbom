//! What stands between the markers of a PEM block where a key belongs and no
//! key is: dots, a name in brackets, a variable of a template, `xxxx`, words
//! ("your key here"), the start of a key with dots behind it, or nothing.
//!
//! It is asked about a block that could not be read, so a key with something
//! beside it is not taken for a placeholder. The answer is `None` unless all
//! of the text is accounted for: text of a key that is damaged, or cut off
//! without a mark that something was left out, is a key that was not read.

/// Nothing stands between the markers, or header fields only.
pub const EMPTY: &str = "no text of a key stands between its markers";

/// Words, dots or a variable of a template stand there.
pub const PLACEHOLDER: &str = "a placeholder stands between its markers";

/// The start of a key and a mark that the rest was left out stand there.
pub const EXCERPT: &str =
    "only the start of the text stands between its markers, with a mark that \
     the rest was left out";

/// The longest text that is looked at. A block with more is no placeholder.
pub const MAX_TEXT: usize = 4096;

/// The longest name in brackets, and the longest expression of a template.
const MAX_BRACKET: usize = 200;

/// The most text of a key beside a mark that the rest was left out: two lines
/// of a PEM text (RFC 7468, section 2: 64 characters on a line).
const MOST: usize = 128;

/// The same for a short private key. All that is secret in one may stand on
/// its first line: a key of RFC 5915 begins with it, and an Ed25519 key in
/// PKCS #8 is one line as a whole (RFC 8410, section 10.3). The start that
/// says what key it is has 21 characters there.
const MOST_OF_A_SHORT_SECRET: usize = 24;

/// Text of this length in brackets may be a key itself.
const NO_NAME: usize = 40;

/// Words that stand where a key belongs, in lower case.
const WORDS: &str = " abc abcd actual add bar base64 baz blah body cert certificate certificates \
     certs change changeme content contents crt csr data dummy empty encoded enter example fake \
     fill fixme foo foobar generated goes here insert invalid key keys lorem mock my none nothing \
     null paste pem placeholder private public put replace replaceme sample secret something string \
     tbd test testing text todo value whatever your ";

/// Words that say that something was left out, in lower case.
const LEFT_OUT: &str = " abbreviated censored cut elided etc hidden masked omit omitted redacted \
     removed shortened snip snipped stripped trimmed truncated ";

/// Whether dots in a text around a block say that something was left out:
/// they touch base64 text or a tag, and no name follows them as in the code
/// `...rest`.
#[must_use]
pub fn dots_in(text: &str) -> bool {
    text.contains('\u{2026}')
        || text.contains("&hellip;")
        || text.match_indices("...").any(|(at, dots)| {
            let before = text.get(..at).and_then(|t| t.chars().next_back());
            let after = text
                .get(at.saturating_add(dots.len())..)
                .and_then(|t| t.chars().next());
            before.is_some_and(is_encoded)
                || after.is_none_or(|c| !(c.is_alphabetic() || matches!(c, '_' | '$' | '(' | '[')))
        })
}

/// The most text of a key under this label that an excerpt may have. `start`
/// is how the text begins.
#[must_use]
pub fn most_of(label: &str, start: &str) -> usize {
    // `MII` is the start of a structure of 256 bytes and more (X.690, 8.1.3):
    // two lines are a small part of it. The two other labels are those of a
    // key that begins with what is public, and of an encrypted one.
    let secret = label.ends_with("PRIVATE KEY")
        && !matches!(label, "OPENSSH PRIVATE KEY" | "ENCRYPTED PRIVATE KEY")
        && !start.starts_with("MII");
    if secret {
        MOST_OF_A_SHORT_SECRET
    } else {
        MOST
    }
}

/// What is said of a block with this text between its markers, when no key
/// stands there. `label` is in upper case.
#[must_use]
pub fn stands_in(label: &str, text: &str) -> Option<&'static str> {
    if text.len() > MAX_TEXT {
        return None;
    }
    let mut seen = Seen::default();
    let mut at = 0usize;
    while let Some(rest) = text.get(at..).filter(|rest| !rest.is_empty()) {
        let length = seen.take(rest)?;
        at = at.checked_add(length)?;
    }
    seen.judge(label)
}

/// What the text of a block consists of.
#[derive(Default)]
struct Seen {
    /// A mark that something was left out: dots, `xxxx`, `[snip]`
    left_out: bool,
    /// A name in brackets, a variable of a template, letters that base64 text
    /// does not have
    named: bool,
    /// A word of [`WORDS`] or [`LEFT_OUT`] outside brackets
    word: bool,
    /// The characters of what may be words and may be base64 text
    wordlike: usize,
    /// The characters of base64 text
    encoded: usize,
    /// How the base64 text begins
    start: String,
    /// Something else than white space
    any: bool,
}

impl Seen {
    /// Take the first thing of `rest`, which is not empty. Returns its length
    /// in bytes, or `None` when it cannot belong to a placeholder.
    fn take(&mut self, rest: &str) -> Option<usize> {
        let first = rest.chars().next()?;
        if first.is_whitespace() {
            return Some(first.len_utf8());
        }
        self.any = true;
        if first == char::REPLACEMENT_CHARACTER || first.is_control() {
            // Bytes that are no text: the block is damaged.
            return None;
        }
        if first == '\u{2026}' {
            self.left_out = true;
            return Some(first.len_utf8());
        }
        if matches!(first, '.' | '*' | '#' | '\u{2022}') {
            let same = rest.chars().take_while(|c| *c == first).count();
            self.left_out |= same >= 3;
            return same.checked_mul(first.len_utf8());
        }
        if let Some(length) = self.bracket(rest)? {
            return Some(length);
        }
        if let Some(length) = variable(rest) {
            self.named = true;
            return Some(length);
        }
        let run = rest
            .find(|c: char| !is_encoded(c))
            .map_or(rest, |end| rest.get(..end).unwrap_or(rest));
        if run.is_empty() {
            // A quote, a comma, a colon: they are no text of a key.
            self.named |= first.is_alphabetic();
            return Some(first.len_utf8());
        }
        self.run(run);
        Some(run.len())
    }

    /// A name in brackets or an expression of a template at the start of
    /// `rest`: its length. The outer `None` when what stands in the brackets
    /// may be a key.
    fn bracket(&mut self, rest: &str) -> Option<Option<usize>> {
        const PAIRS: [(&str, &str, bool); 11] = [
            ("{{", "}}", true),
            ("{%", "%}", true),
            ("<%", "%>", true),
            ("${", "}", true),
            ("$(", ")", true),
            ("#{", "}", true),
            ("%(", ")", true),
            ("<", ">", false),
            ("[", "]", false),
            ("(", ")", false),
            ("{", "}", false),
        ];
        let Some((open, close, template)) = PAIRS
            .into_iter()
            .find(|(open, _, _)| rest.starts_with(open))
        else {
            return Some(None);
        };
        let inside = rest.get(open.len()..)?;
        let line = inside.lines().next().unwrap_or_default();
        let Some(end) = line.find(close).filter(|end| *end <= MAX_BRACKET) else {
            // A bracket that does not close on its line is a mark like others.
            return Some(None);
        };
        let name = line.get(..end)?;
        let longest = name.split(|c| !is_encoded(c)).map(str::len).max();
        if longest.unwrap_or(0) >= NO_NAME {
            return None;
        }
        self.named = true;
        if !template {
            let dots = name.contains("...") || name.contains('\u{2026}');
            let words = name.split(|c: char| !c.is_ascii_alphanumeric());
            self.left_out |= dots || is_filler(name.trim()) || words.into_iter().any(says_left_out);
        }
        let length = open.len().checked_add(end)?.checked_add(close.len())?;
        // The letter behind the name says how it is written: `%(key)s`.
        let letter = open == "%(" && rest.get(length..)?.starts_with(['s', 'r', 'd']);
        Some(Some(length.checked_add(usize::from(letter))?))
    }

    /// A run of the characters of base64 text, of either alphabet.
    fn run(&mut self, run: &str) {
        if !run.contains(|c: char| c.is_ascii_alphanumeric()) {
            // A rule of dashes, or the mark of a comment (`//`, `--`). More
            // of `/` and `+` is base64 text.
            if run.bytes().all(|b| matches!(b, b'-' | b'_' | b'=')) {
                self.named |= run.len() >= 3;
            } else if run.len() > 3 {
                self.encoded += run.len();
            }
            return;
        }
        if is_filler(run) {
            self.left_out = true;
            return;
        }
        // `MIIExxxxxxxx`: the x stand for the rest.
        let mut text = run;
        if let Some(at) = find_filler(run) {
            self.left_out = true;
            text = run.get(..at).unwrap_or(run);
            let behind = run.get(at..).unwrap_or_default();
            self.encoded += behind.trim_start_matches(['x', 'X']).len();
        }
        // The start of a structure is no word (see `most_of`).
        let parts = if text.starts_with("MII") {
            None
        } else {
            words_of(text)
        };
        match parts {
            Some(parts) => {
                self.wordlike += text.len();
                for part in parts {
                    self.left_out |= says_left_out(&part);
                    self.word |= says_left_out(&part) || holds(WORDS, &part);
                }
            }
            None => self.encoded += text.len(),
        }
        if self.start.is_empty() {
            self.start = text.chars().take(3).collect();
        }
    }

    fn judge(&self, label: &str) -> Option<&'static str> {
        if !self.any {
            return Some(EMPTY);
        }
        // Letters that may be words are words where one of them is a word
        // that stands for a key. Alone they may be what is left of a key.
        let encoded = if self.word {
            self.encoded
        } else {
            self.encoded.saturating_add(self.wordlike)
        };
        if encoded == 0 {
            return (self.left_out || self.named || self.word).then_some(PLACEHOLDER);
        }
        (self.left_out && encoded <= most_of(label, &self.start)).then_some(EXCERPT)
    }
}

/// The characters of base64 text and of its alphabet for addresses.
fn is_encoded(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '-' | '_')
}

/// Whether a text is `x` and nothing else, three times or more.
fn is_filler(text: &str) -> bool {
    text.len() >= 3 && text.bytes().all(|b| matches!(b, b'x' | b'X'))
}

/// Where four `x` in a row stand in a text.
fn find_filler(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let four = |x: u8| bytes.windows(4).position(|w| w.iter().all(|b| *b == x));
    match (four(b'x'), four(b'X')) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// A variable at the start of a text, written without brackets that close
/// (`$KEY`, `%s`, `%KEY%`, `@KEY@`): its length.
fn variable(rest: &str) -> Option<usize> {
    let mark = rest
        .chars()
        .next()
        .filter(|c| matches!(c, '$' | '%' | '@'))?;
    let behind = rest.get(1..)?;
    let name = behind
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .map_or(behind, |end| behind.get(..end).unwrap_or(behind));
    if name.is_empty() || name.len() >= NO_NAME {
        return None;
    }
    let closed = behind.get(name.len()..)?.starts_with(mark);
    match mark {
        '$' => Some(1 + name.len()),
        '%' if matches!(name, "s" | "v" | "q" | "d") => Some(2),
        _ if closed => Some(2 + name.len()),
        '%' if name.starts_with(['s', 'v', 'q', 'd']) => Some(2),
        _ => None,
    }
}

/// The words of a run of letters, digits and joining marks (`YOUR_KEY_HERE`,
/// `yourKeyHere`), in lower case. `None` when a part of it has not the form of
/// a word: `aaa`, `AAA`, `Aaa` or a short number.
fn words_of(run: &str) -> Option<Vec<String>> {
    let mut words: Vec<String> = Vec::new();
    let mut word = String::new();
    let mut last = None;
    for c in run.chars().chain(std::iter::once('-')) {
        let parted = !c.is_ascii_alphanumeric();
        let turned = last.is_some_and(|l: char| {
            (l.is_ascii_lowercase() && c.is_ascii_uppercase())
                || l.is_ascii_digit() != c.is_ascii_digit()
        });
        // `base64` is one word.
        let turned = turned && !(c == '6' && word.eq_ignore_ascii_case("base"));
        if (parted || turned) && !word.is_empty() {
            if !is_word(&word) {
                return None;
            }
            words.push(word.to_ascii_lowercase());
            word.clear();
        }
        if parted {
            last = None;
        } else {
            word.push(c);
            last = Some(c);
        }
    }
    Some(words)
}

fn is_word(word: &str) -> bool {
    if word.eq_ignore_ascii_case("base64") {
        return true;
    }
    if word.bytes().all(|b| b.is_ascii_digit()) {
        return word.len() <= 4;
    }
    let tail = word.get(1..).unwrap_or_default();
    word.len() <= 20
        && (tail.bytes().all(|b| b.is_ascii_lowercase())
            || word.bytes().all(|b| b.is_ascii_uppercase()))
}

fn says_left_out(word: &str) -> bool {
    holds(LEFT_OUT, &word.to_ascii_lowercase())
}

/// Whether a word stands in a list of words between spaces.
fn holds(list: &str, word: &str) -> bool {
    !word.is_empty() && list.split_ascii_whitespace().any(|own| own == word)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dots_names_variables_and_words_are_placeholders() {
        for text in [
            "...",
            "\u{2026}",
            "[...]",
            "<...>",
            "(...)",
            "***",
            ".....\n.....",
            "xxxx",
            "XXXXXXXX\nXXXXXXXX\nXXXXXX",
            "<your key>",
            "<YOUR PRIVATE KEY HERE>",
            "<base64>",
            "<votre cl\u{e9}>",
            "[REDACTED]",
            "[snip]",
            "{{ .Values.tls.key }}",
            "{{- .Values.tls.key | b64dec | nindent 4 }}",
            "{% raw %}{{ key }}{% endraw %}",
            "${TLS_KEY}",
            "$TLS_KEY",
            "$(cat key.b64)",
            "%s",
            "%(body)s",
            "%s\n%s",
            "%s%s",
            "%TLS_KEY%",
            "@TLS_KEY@",
            "<%= key %>",
            "#{key}",
            "{key}",
            "{0}",
            "YOUR_PRIVATE_KEY_HERE",
            "your key here",
            "yourKeyHere",
            "Your base64 encoded certificate goes here",
            "BASE64-ENCODED CERTIFICATE",
            "# paste the key here",
            "-- snip --",
            "// ...",
            "* ...\n* ...",
            "-----",
            "(key omitted)",
            "foo",
            "REDACTED",
            "\u{43a}\u{43b}\u{44e}\u{447}",
        ] {
            assert_eq!(stands_in("PRIVATE KEY", text), Some(PLACEHOLDER), "{text}");
        }
        for text in ["", " ", "\n\t\n"] {
            assert_eq!(stands_in("CERTIFICATE", text), Some(EMPTY), "{text:?}");
        }
    }

    #[test]
    fn the_start_of_a_key_with_a_mark_behind_it_is_an_excerpt() {
        let line = format!("MIIE{}", "vQ7a".repeat(15));
        for text in [
            "MII...".to_string(),
            "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj...".to_string(),
            "MIIE\u{2026}".to_string(),
            "MIIE ... snip ... 9aB=".to_string(),
            "MIIExxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx".to_string(),
            "MIIEvQIB[...]9aB=".to_string(),
            "MIIEvQIB <redacted>".to_string(),
            format!("{line}\n..."),
            format!("{line}\n...\n{}", "aB3d".repeat(16)),
        ] {
            assert_eq!(stands_in("PRIVATE KEY", &text), Some(EXCERPT), "{text}");
        }
    }

    #[test]
    fn text_of_a_key_without_a_mark_or_with_much_of_the_key_is_none() {
        let line = "vQ7a".repeat(16);
        for text in [
            // Damaged or cut off, and nothing says that something was left out.
            "+/".to_string(),
            "////////".to_string(),
            "MIIEvQIB\n-----".to_string(),
            "\u{fffd}\u{fffd}".to_string(),
            "...\n\u{fffd}".to_string(),
            "...\u{1}".to_string(),
            "MII".to_string(),
            "MIIE".to_string(),
            "MIIEvQIB".to_string(),
            "MIIEvQIB!!!!".to_string(),
            "MIIEvQIB<br>".to_string(),
            "MCowBQYDK2VwAyEA {{ rest }}".to_string(),
            line.clone(),
            format!("{line}\n{line}\n{line}"),
            // More than an excerpt.
            format!("{line}\n{line}\n{line}\n..."),
            // Brackets round what may be a key.
            format!("<{line}>"),
            "9".repeat(9),
            "AAAAAAAA".to_string(),
        ] {
            assert_eq!(stands_in("CERTIFICATE", &text), None, "{text}");
        }
        assert_eq!(stands_in("CERTIFICATE", &".".repeat(MAX_TEXT + 1)), None);
    }

    #[test]
    fn the_first_line_of_a_short_private_key_is_no_excerpt() {
        // 24 characters say what key it is. The line as a whole holds what is
        // secret in it, so a key was there and was not read.
        let start = "MC4CAQAwBQYDK2VwBCIEIAAA";
        let line = format!("{start}{}", "vQ7a".repeat(8));
        for label in ["PRIVATE KEY", "EC PRIVATE KEY", "ANY PRIVATE KEY"] {
            assert_eq!(stands_in(label, &format!("{start}...")), Some(EXCERPT));
            assert_eq!(stands_in(label, &format!("{line}...")), None, "{label}");
        }
        // The same length says nothing secret elsewhere.
        for label in ["PUBLIC KEY", "OPENSSH PRIVATE KEY", "ENCRYPTED PRIVATE KEY"] {
            assert_eq!(stands_in(label, &format!("{line}...")), Some(EXCERPT));
        }
    }

    #[test]
    fn hostile_text_ends_soon() {
        for unit in [
            "{{", "<", "$", "%", "x", "(((", "\u{2026}", "aB", "{%", "@a",
        ] {
            let text = unit.repeat(MAX_TEXT / unit.len());
            let _ = stands_in("PRIVATE KEY", &text);
        }
    }
}
