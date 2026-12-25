//! The number that stands before each line of a listing, as `cat -n`, `nl`,
//! `grep -n` and an editor write it, and the place that a dump of bytes
//! writes there (`0010  30 82 ...`).
//!
//! Digits are characters of base64 text and of hexadecimal numbers. A number
//! that is taken for a part of a key makes another key of it. So a number is
//! taken off a line only where the numbers go on counting, and a line on
//! which they do not go on does not belong to the text before it.

/// The most digits of a number.
const MAX_DIGITS: usize = 9;

/// The number that the next line of a listing has.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineNumber {
    /// What stands before the number: a bracket, or the name of the file
    before: Vec<u8>,
    /// The signs behind the number: a colon, a bar, a blank
    after: Vec<u8>,
    next: u32,
    /// What each line adds
    step: u32,
    radix: u32,
    /// The lines on which the numbers went on counting
    pub counted: u32,
}

fn is_blank(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t')
}

/// Whether two signs of a listing are the same one: a blank is a space or a
/// tab, and `grep -n` writes a colon on the line that it found and a dash on
/// the lines around it.
fn same(a: u8, b: u8) -> bool {
    a == b || (is_blank(a) && is_blank(b)) || (matches!(a, b':' | b'-') && matches!(b, b':' | b'-'))
}

/// How many bytes at the start of both texts are the same signs.
fn shared(a: &[u8], b: &[u8]) -> usize {
    a.iter().zip(b).take_while(|(a, b)| same(**a, **b)).count()
}

/// The number at the start of a text, and how many digits it has.
fn number(text: &[u8], radix: u32) -> Option<(usize, u32)> {
    let digits = text
        .iter()
        .take_while(|b| char::from(**b).is_digit(radix))
        .count();
    if digits == 0 || digits > MAX_DIGITS {
        return None;
    }
    let digits_of = std::str::from_utf8(text.get(..digits)?).ok()?;
    Some((digits, u32::from_str_radix(digits_of, radix).ok()?))
}

impl LineNumber {
    /// The number in `lead`, which stands before the text of a line, when
    /// `line`, the next one, goes on counting by `step`.
    #[must_use]
    pub fn before(lead: &[u8], line: &[u8], step: u32, radix: u32) -> Option<Self> {
        let lead = lead.trim_ascii_start();
        let text = line.trim_ascii_start();
        let same_start = shared(lead, text);
        let digits_before = lead
            .get(..same_start)?
            .iter()
            .rev()
            .take_while(|b| char::from(**b).is_digit(radix))
            .count();
        let at = same_start.saturating_sub(digits_before);
        let before = lead.get(..at)?;
        let (digits, first) = number(lead.get(at..)?, radix)?;
        let (next_digits, _) = number(text.get(at..)?, radix)?;
        // The signs that stand behind the number on both lines. A letter or a
        // digit there is text.
        let own = lead.get(at.saturating_add(digits)..)?;
        let other = text.get(at.saturating_add(next_digits)..)?;
        let signs = own
            .iter()
            .take(shared(own, other))
            .take_while(|b| !b.is_ascii_alphanumeric())
            .count();
        let mut after = own.get(..signs)?.trim_ascii_end().to_vec();
        if after.is_empty() {
            // A blank at least: a number that touches the text may be a part
            // of it.
            if !own.first().is_some_and(|b| is_blank(*b)) {
                return None;
            }
            after.push(b' ');
        }
        // `key1: ` and `key2: ` are names of two values. Of the names, only
        // that of a file stands before the number of a line, between two
        // colons or two dashes.
        let of_a_file = matches!(
            (before.last(), after.first()),
            (Some(b':'), Some(b':')) | (Some(b'-'), Some(b'-'))
        );
        if before.iter().any(u8::is_ascii_alphanumeric) && !of_a_file {
            return None;
        }
        let number = Self {
            before: before.to_vec(),
            after,
            next: first.checked_add(step)?,
            step,
            radix,
            counted: 0,
        };
        number.clone().skip(line).map(|_| number)
    }

    /// How much of `line` stands before its text, when it has the next
    /// number. An empty line has none in a listing of `nl`.
    pub fn skip(&mut self, line: &[u8]) -> Option<usize> {
        let text = line.trim_ascii_start();
        if text.is_empty() {
            return Some(line.len());
        }
        let blanks = line.len().saturating_sub(text.len());
        let at = self.before.len();
        if shared(&self.before, text) != at {
            return None;
        }
        let (digits, found) = number(text.get(at..)?, self.radix)?;
        let behind = text.get(at.saturating_add(digits)..)?;
        if found != self.next {
            return None;
        }
        let signs = if behind.trim_ascii().is_empty() {
            behind.len()
        } else if shared(&self.after, behind) == self.after.len() {
            self.after.len()
        } else {
            return None;
        };
        self.next = self.next.saturating_add(self.step);
        self.counted = self.counted.saturating_add(1);
        Some(
            blanks
                .saturating_add(at)
                .saturating_add(digits)
                .saturating_add(signs),
        )
    }

    /// The text behind the number of a line, whatever number that is.
    #[must_use]
    pub fn behind<'a>(&self, line: &'a [u8]) -> Option<&'a [u8]> {
        let text = line.trim_ascii_start();
        if shared(&self.before, text) != self.before.len() {
            return None;
        }
        let text = text.get(self.before.len()..)?;
        let (digits, _) = number(text, self.radix)?;
        let behind = text.get(digits..)?;
        if shared(&self.after, behind) != self.after.len() {
            return None;
        }
        behind.get(self.after.len()..)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The text of each line behind the first, as far as the numbers count on.
    fn texts<'a>(lead: &str, lines: &[&'a str]) -> Vec<&'a str> {
        let Some(mut number) = LineNumber::before(lead.as_bytes(), lines[0].as_bytes(), 1, 10)
        else {
            return Vec::new();
        };
        lines
            .iter()
            .map_while(|line| number.skip(line.as_bytes()).map(|at| line[at..].trim()))
            .collect()
    }

    #[test]
    fn the_number_of_a_line_is_known_by_the_line_behind_it() {
        for (lead, lines) in [
            ("     1\t", ["     2\tab", "     3\tcd"]),
            ("     9\t", ["    10\tab", "    11\tcd"]),
            ("99: ", ["100: ab", "101: cd"]),
            ("1:", ["2-ab", "3-cd"]),
            ("a/key1.pem:9:", ["a/key1.pem-10-ab", "a/key1.pem-11-cd"]),
            ("  9 | ", [" 10 | ab", " 11 | cd"]),
            ("[7] ", ["[8] ab", "[9] cd"]),
            ("7. ", ["8. ab", "9. cd"]),
            ("  19 \u{2502} ", ["  20 \u{2502} ab", "  21 \u{2502} cd"]),
            ("  4  key = ", ["  5     ab", "  6  cd"]),
        ] {
            assert_eq!(texts(lead, &lines), ["ab", "cd"], "{lead}");
        }
        // An empty line has a number or none.
        assert_eq!(texts("1\t", &["2\tab", "", "3\tcd"]), ["ab", "", "cd"]);
        assert_eq!(texts("1\t", &["2\tab", "3", "4\tcd"]), ["ab", "", "cd"]);
        // The numbers end, or are other numbers.
        assert_eq!(texts("1\t", &["2\tab", "4\tcd"]), ["ab"]);
        for (lead, line) in [
            ("1\t", "1\tab"),
            ("12: ", "12: ab"),
            ("1\t", "ab"),
            ("", "2\tab"),
            ("1", "2ab"),
            ("key1: ", "key2: ab"),
            ("cert-1: ", "cert-2: ab"),
            ("port 1 ", "port 2 ab"),
        ] {
            assert!(texts(lead, &[line]).is_empty(), "{lead} {line}");
        }
    }

    #[test]
    fn the_place_in_a_dump_goes_on_by_the_bytes_of_a_line() {
        let place = |lead: &str, line: &str, radix| {
            LineNumber::before(lead.as_bytes(), line.as_bytes(), 16, radix)
                .and_then(|mut n| n.skip(line.as_bytes()))
        };
        assert_eq!(place("0000   ", "0010   0a", 16), Some(5));
        assert_eq!(place("00000000: ", "00000010: 0a", 16), Some(9));
        assert_eq!(place("0000000 ", "0000020 0a", 8), Some(8));
        assert_eq!(place("0000000 ", "0000016 0a", 10), Some(8));
        assert_eq!(place("0000 ", "0020 0a", 16), None);
    }
}
