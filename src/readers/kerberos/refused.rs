//! Lines of `krb5.conf` and `kdc.conf` that the library of Kerberos refuses.
//!
//! One such line is enough: MIT Kerberos then reads nothing of the file, and
//! Heimdal stops at the line (`prof_parse.c` of MIT Kerberos, `config_file.c`
//! of Heimdal). What the file says after it, and with MIT Kerberos also what
//! it says before it, is not in effect.

use super::{does, Does, WORDS};

/// A line that is refused, or that is why the next one is.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Refused {
    /// Its number, starting at 1
    pub line: u32,
    /// What is wrong with it
    pub why: &'static str,
    /// Which library refuses it
    pub by: &'static str,
    /// Whether it has one of the words for the settings that are read
    pub names: bool,
}

/// The sections of the manuals krb5.conf(5) and kdc.conf(5).
const SECTIONS: [&str; 13] = [
    "libdefaults",
    "realms",
    "domain_realm",
    "capaths",
    "appdefaults",
    "plugins",
    "kdcdefaults",
    "dbdefaults",
    "dbmodules",
    "logging",
    "otp",
    "kdc",
    "kadmin",
];

/// The signs of templates (Jinja, ERB, EPP, Go). What such a text becomes is
/// not known, so its lines are not judged.
const TEMPLATES: [&str; 4] = ["{{", "{%", "{#", "<%"];

/// White space as the C library knows it.
fn blank(c: char) -> bool {
    c.is_ascii_whitespace() || c == '\x0b'
}

fn is_comment(line: &str) -> bool {
    line.is_empty() || line.starts_with(['#', ';'])
}

/// Whether a line, without the white space before it, brings in something from
/// elsewhere.
fn brings_in(line: &str) -> bool {
    let word = line.split(blank).next().unwrap_or("");
    word.len() < line.len() && matches!(word, "include" | "includedir" | "module")
}

/// Whether a text is a file of Kerberos: by its name, or by the section that
/// it begins with. Settings of Kerberos inside another text are not.
fn is_of_kerberos(text: &str, name: &str) -> bool {
    if TEMPLATES.iter().any(|sign| text.contains(sign)) {
        return false;
    }
    let is = |own: &str| name.eq_ignore_ascii_case(own);
    if is("krb5.conf") || is("kdc.conf") {
        return true;
    }
    let mut lines = text.lines().map(|line| line.trim_matches(blank));
    let first = lines.find(|line| !is_comment(line) && !brings_in(line));
    let section = first.and_then(|line| line.strip_prefix('['));
    section.is_some_and(|rest| {
        let end = rest.find([']', '*']).unwrap_or(rest.len());
        let own = rest.get(..end).unwrap_or(rest).trim_end();
        SECTIONS.contains(&own)
    })
}

/// The lines of a text that the library refuses, in their order. None for a
/// text that is no file of Kerberos.
///
/// The library ends at the first one. Here each is passed over, so that all
/// of them are found. A line that only MIT Kerberos refuses is left out where
/// the file has a setting that only Heimdal knows.
pub(super) fn lines(text: &str, name: &str) -> Vec<Refused> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut found: Vec<Refused> = Vec::new();
    if !is_of_kerberos(text, name) {
        return found;
    }
    // How many braces are open, for MIT Kerberos and for Heimdal: `a = { b`
    // is a value for the first and opens a part for the second.
    let (mut mit, mut heimdal) = (0u32, 0u32);
    let mut in_section = false;
    // MIT Kerberos passes over everything before the first `[` that is the
    // very first sign of its line.
    let mut mit_reads = false;
    let mut of_heimdal = false;
    // A name with nothing behind its `=`: MIT Kerberos wants the brace at the
    // beginning of the next line, whatever that one is.
    let mut open: Option<(u32, bool)> = None;
    for (number, whole) in (1u32..).zip(text.lines()) {
        let line = whole.trim_matches(blank);
        let names = !is_comment(line) && WORDS.iter().any(|word| line.contains(word));
        in_section |= line.starts_with('[');
        mit_reads |= whole.starts_with('[');
        if !in_section || (brings_in(line) && !line.starts_with("module")) {
            continue;
        }
        let mut refuse = |line: u32, names: bool, by_mit: bool, by_heimdal: bool, why| {
            let by = match (by_mit && mit_reads, by_heimdal) {
                (true, true) => "MIT Kerberos and Heimdal",
                (true, false) => "MIT Kerberos",
                (false, true) => "Heimdal",
                (false, false) => return,
            };
            found.push(Refused {
                line,
                why,
                by,
                names,
            });
        };
        if let Some((before, names)) = open.take() {
            if line.starts_with('{') {
                mit += 1;
                heimdal += 1;
                continue;
            }
            let why = "nothing behind the equals sign, and no brace at the start of the next line";
            refuse(before, names, true, false, why);
        }
        if is_comment(line) {
            continue;
        }
        if let Some(rest) = line.strip_prefix('[') {
            let behind = rest.split_once(']').map(|(_, behind)| behind);
            if mit > 0 {
                let why = "a section begins before the brace above it is closed";
                refuse(number, names, true, heimdal > 0, why);
            } else if let Some(behind) = behind {
                let behind = behind.strip_prefix('*').unwrap_or(behind);
                let more = !behind.trim_matches(blank).is_empty();
                let why = "text behind the name of the section";
                refuse(number, names, more, false, why);
            } else {
                let why = "no closing bracket behind the name of the section";
                refuse(number, names, true, true, why);
            }
            (mit, heimdal) = (0, 0);
            continue;
        }
        if line.starts_with('}') {
            let why = "a closing brace that closes nothing";
            refuse(number, names, mit == 0, mit == 0 && heimdal == 0, why);
            mit = mit.saturating_sub(1);
            heimdal = heimdal.saturating_sub(1);
            continue;
        }
        let Some((own, value)) = line.split_once('=') else {
            refuse(number, names, true, true, "no equals sign");
            // A part that was meant to begin here is closed further down.
            let begins = u32::from(line.ends_with('{'));
            mit += begins;
            heimdal += begins;
            continue;
        };
        let own = own.trim_end_matches(blank);
        let value = value.trim_start_matches(blank);
        let spaced = own.contains(blank);
        if own.is_empty() {
            let why = "no name in front of the equals sign";
            refuse(number, names, true, false, why);
        } else if spaced {
            let why = "white space inside the name";
            refuse(number, names, true, true, why);
        } else if value.is_empty() {
            open = Some((number, names));
        }
        of_heimdal |= !spaced && does(&own.to_ascii_lowercase()) == Some(Does::ListOfHeimdal);
        mit += u32::from(value == "{");
        heimdal += u32::from(value.starts_with('{'));
    }
    if of_heimdal {
        found.retain(|refused| refused.by != "MIT Kerberos");
    }
    found
}

#[cfg(test)]
mod tests;
