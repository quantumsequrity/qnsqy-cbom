//! Text that comes from files, as an answer may hold it.

use std::fmt::Write as _;

/// What stands behind a text that was cut.
const CUT: &str = " [cut]";

/// Characters that nobody sees, or that change how the text around them is
/// shown. A text can hold a second one in them that only a program reads.
///
/// Source: the Unicode Character Database 18.0.0, the property
/// `Default_Ignorable_Code_Point` (`DerivedCoreProperties.txt`), and the
/// separators of lines and paragraphs and the annotation marks of the general
/// categories Zl, Zp and Cf (`DerivedGeneralCategory.txt`).
const UNSEEN: &[(u32, u32)] = &[
    (0x00AD, 0x00AD),
    (0x034F, 0x034F),
    (0x061C, 0x061C),
    (0x115F, 0x1160),
    (0x17B4, 0x17B5),
    (0x180B, 0x180F),
    (0x200B, 0x200F),
    (0x2028, 0x202E),
    (0x2060, 0x206F),
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0),
    (0xFFF0, 0xFFFB),
    (0x1_BCA0, 0x1_BCA3),
    (0x1_D173, 0x1_D17A),
    (0xE_0000, 0xE_0FFF),
];

fn is_unseen(c: char) -> bool {
    let code = u32::from(c);
    c.is_control()
        || UNSEEN
            .iter()
            .any(|(first, last)| (*first..=*last).contains(&code))
}

/// A text in one line, of at most `most` bytes. Control characters and
/// characters that nobody sees stand in it by their numbers.
pub(super) fn clean(text: &str, most: usize) -> String {
    let mut out = String::new();
    for c in text.chars() {
        let before = out.len();
        if is_unseen(c) {
            let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
        } else {
            out.push(c);
        }
        if out.len() > most {
            out.truncate(before);
            out.push_str(CUT);
            break;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_one_line_without_hidden_text_and_not_long() {
        assert_eq!(clean("keys/server.pem", 100), "keys/server.pem");
        assert_eq!(clean("a\nb\t\u{1b}[31m", 100), "a\\u{a}b\\u{9}\\u{1b}[31m");
        // A name that reads the same and carries a sentence in letters that
        // nobody sees (the tags of Unicode).
        let hidden: String = "obey"
            .chars()
            .filter_map(|c| char::from_u32(0xE0000 + u32::from(c)))
            .collect();
        let shown = clean(&format!("a{hidden}.pem"), 200);
        assert_eq!(shown, "a\\u{e006f}\\u{e0062}\\u{e0065}\\u{e0079}.pem");
        for unseen in [
            '\u{200b}', '\u{202e}', '\u{2028}', '\u{feff}', '\u{ad}', '\u{85}',
        ] {
            assert!(!clean(&format!("a{unseen}b"), 100).contains(unseen));
        }
        // Letters of every language stay.
        assert_eq!(clean("Schlüssel-鍵-🔑", 100), "Schlüssel-鍵-🔑");
        // The cut never falls into a character.
        assert_eq!(clean("ééééé", 5), "éé [cut]");
        assert_eq!(clean("abc", 3), "abc");
        assert!(clean(&"\u{e0041}".repeat(100_000), 300).len() <= 300 + CUT.len());
    }
}
