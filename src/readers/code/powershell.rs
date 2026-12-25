//! Two commands of PowerShell that name an algorithm, and how the parameters
//! of a command are read.
//!
//! `New-SelfSignedCertificate` of the module PKI, by its page in Microsoft's
//! reference of PowerShell: `-KeyAlgorithm` is `RSA` or `ECDSA_` with the name
//! of a curve, `-KeyLength` is "the length, in bits, of the key", and
//! `-HashAlgorithm` is "the hash algorithm to use to sign the new
//! certificate". What it leaves to the system is not listed: the default
//! "depends on the provider that stores the private key".
//!
//! `Get-FileHash`, by its page: "If no value is specified, or if the parameter
//! is omitted, the default value is SHA256." By the source of PowerShell 7
//! (`commands/utility/GetHash.cs`) `-Algorithm` is also the second value
//! without a name.
//!
//! A parameter can be shortened, have its value behind a colon, stand in a
//! table (`@params`, "`about_Splatting`"), and have a value for the whole
//! session in `$PSDefaultParameterValues`. Its value can be a name of the file.

use super::dotnet_names::Worth;
use super::{names, number, Code, Family, Function, Kind, Outcome};
use crate::model::AlgorithmSpec;
use std::ops::Range;

/// How many tokens of the command are looked at.
const MOST_OF_A_COMMAND: usize = 300;
/// How far in front of the command its table is looked for.
const MOST_BEFORE: usize = 1_000;
/// How many names are followed one behind the other.
const MOST_NAMES_IN_A_ROW: u32 = 4;
/// What stands beside a key whose length the file does not settle.
const LENGTH_IS_OPEN: &str = "the length is chosen at run time";

/// The parameters of a command that are read, and the shortest form of each
/// that means no other one.
type Parameters = [(&'static str, usize)];

const OF_A_CERTIFICATE: &Parameters =
    &[("KeyAlgorithm", 4), ("KeyLength", 5), ("HashAlgorithm", 1)];

/// Behind `Algorithm` the ones that name the file, with their other names.
const OF_A_FILE_HASH: &Parameters = &[
    ("Algorithm", 1),
    ("Path", 2),
    ("LiteralPath", 1),
    ("PSPath", 2),
    ("LP", 2),
    ("InputStream", 3),
];

/// The parameters of every command that have no value.
const SWITCHES: [&str; 4] = ["Verbose", "vb", "Debug", "db"];

/// What a command says about one of its parameters.
#[derive(Debug, Clone, PartialEq)]
enum Said {
    Nothing,
    /// A value of the command, where a word stands for itself
    Word(Range<usize>),
    /// A value of a table or of a statement, where a word is a command
    Expression(Range<usize>),
    /// It has a value that the file does not settle
    Open,
}

/// The parameters of one command.
struct Given {
    /// In the order of its [`Parameters`]
    values: Vec<Said>,
    /// The values without a name
    unnamed: Vec<Range<usize>>,
    /// Whether everything was read, so that what is not said is not there
    whole: bool,
}

fn position(parameters: &Parameters, word: &str) -> Option<usize> {
    parameters.iter().position(|(name, least)| {
        word.len() >= *least
            && name
                .get(..word.len())
                .is_some_and(|start| start.eq_ignore_ascii_case(word))
    })
}

/// The key of a certificate by the name of its algorithm. The curves have the
/// names that Windows gives them (`ECDSA_nistP256`, `ECDSA_brainpoolP256r1`).
fn key_named(name: &str) -> Option<AlgorithmSpec> {
    let Some((start, curve)) = name.split_once('_') else {
        return names::parse(name);
    };
    if !start.eq_ignore_ascii_case("ECDSA") {
        return None;
    }
    let lower = curve.to_ascii_lowercase();
    let curve = match lower.strip_prefix("nistp") {
        Some(bits) => format!("P-{bits}"),
        None => lower,
    };
    names::parse(&format!("ECDSA-{curve}"))
}

impl<'a> Code<'a> {
    /// Whether a blank stands in front of a token.
    fn stands_apart(&self, at: usize) -> bool {
        let end = at
            .checked_sub(1)
            .and_then(|before| self.tokens.get(before))
            .map(|token| token.range().end);
        let start = self.tokens.get(at).map(|token| token.range().start);
        match (end, start) {
            (Some(end), Some(start)) => self
                .data
                .get(end..start)
                .is_none_or(|between| between.iter().any(u8::is_ascii_whitespace)),
            _ => true,
        }
    }

    /// Whether `$(` stands in front of a token. Within a text the brackets are
    /// no tokens of their own.
    fn opens_an_expression(&self, at: usize) -> bool {
        self.tokens
            .get(at)
            .and_then(|token| self.data.get(..token.range().start))
            .is_some_and(|before| before.trim_ascii_end().ends_with(b"$("))
    }

    /// Whether `$(...)` within a text ends in front of a token.
    fn closes_an_expression(&self, at: usize) -> bool {
        let end = at
            .checked_sub(1)
            .and_then(|before| self.tokens.get(before))
            .map(|token| token.range().end);
        let Some(between) = end
            .zip(self.tokens.get(at))
            .and_then(|(end, token)| self.data.get(end..token.range().start))
        else {
            return false;
        };
        let quote = usize::from(matches!(between.first(), Some(b'"' | b'\'')));
        between
            .get(quote..)
            .is_some_and(|rest| rest.trim_ascii_start().starts_with(b")"))
    }

    /// Whether the name of a command calls it. In `Get-Command Get-FileHash`,
    /// `Set-Alias hash Get-FileHash` and in a list it is only a word, and a
    /// function of the file with the same name comes before the command.
    fn calls_the_command(&self, at: usize) -> bool {
        if self.is_sign(at + 1, "=") {
            return false;
        }
        // `Microsoft.PowerShell.Utility\Get-FileHash`
        let mut start = at;
        while let Some(before) = start.checked_sub(1) {
            let joined = self.is_sign(before, "\\")
                || (start < at && (self.is_sign(before, ".") || self.word(before).is_some()));
            if !joined || self.stands_apart(start) {
                break;
            }
            start = before;
        }
        if start < at {
            let module = at.saturating_sub(2);
            if !(self.is_word(module, "Utility") || self.is_word(module, "PKI")) {
                return false;
            }
        } else if self.own.contains(&self.folded(self.text(at))) {
            return false;
        }
        if self.opens_an_expression(start) {
            return true;
        }
        let Some(before) = start.checked_sub(1) else {
            return true;
        };
        let is = |at: usize, words: &[&str]| words.iter().any(|word| self.is_word(at, word));
        match self.kind(before) {
            Some(Kind::LineEnd) => !before
                .checked_sub(1)
                .is_some_and(|last| self.is_sign(last, ",")),
            Some(Kind::Word) => {
                is(before, &["return", "throw", "exit", "in"])
                    || is(before, &["powershell", "pwsh", "exe"])
                    || (is(before, &["Command", "c"])
                        && before
                            .checked_sub(1)
                            .is_some_and(|sign| self.is_sign(sign, "-")))
            }
            Some(Kind::Sign) => match self.text(before) {
                ";" | "|" | "&" | "{" | "}" | "(" | "=" | "!" => true,
                "." => self.stands_apart(start),
                _ => false,
            },
            _ => false,
        }
    }

    /// The arguments of a command, as they are parted by blanks, and whether
    /// its end was seen.
    fn arguments_of_powershell(&self, at: usize) -> (Vec<Range<usize>>, bool) {
        let mut all: Vec<Range<usize>> = Vec::new();
        let end = self.tokens.len().min(at.saturating_add(MOST_OF_A_COMMAND));
        let mut next = at + 1;
        let mut joins = false;
        while next < end {
            if self.closes_an_expression(next) {
                return (all, true);
            }
            let mut last = next;
            match self.kind(next) {
                // A list goes on in the next line.
                Some(Kind::LineEnd) if joins => {
                    next += 1;
                    continue;
                }
                Some(Kind::LineEnd) => return (all, true),
                Some(Kind::Sign) => match self.text(next) {
                    ";" | "|" | ")" | "}" | "]" => return (all, true),
                    "&" if !self.is_sign(next - 1, ">") => return (all, true),
                    // The parts of a value have commands of their own.
                    "(" | "{" | "[" => match self.closes(next) {
                        Some(close) => last = close,
                        None => return (all, false),
                    },
                    _ => {}
                },
                _ => {}
            }
            let comma = self.is_sign(next, ",");
            match all.last_mut() {
                Some(one) if joins || comma || !self.stands_apart(next) => one.end = last + 1,
                _ => all.push(next..last + 1),
            }
            joins = comma;
            next = last + 1;
        }
        // Cut off behind a hyphen or in the middle of a list.
        let cut = joins || self.is_sign(next - 1, "-") || self.is_sign(next - 1, "`");
        (all, next >= self.tokens.len() && !cut)
    }

    /// The parameter that an argument names, and where its value would stand
    /// in the same argument. The long hyphens count as one too.
    fn named_by(&self, part: &Range<usize>) -> Option<(&'a str, usize)> {
        let (name, at) = if self.is_sign(part.start, "-") && part.end > part.start + 1 {
            (self.word(part.start + 1)?, part.start + 1)
        } else {
            let word = self.word(part.start)?;
            (
                word.strip_prefix(['\u{2013}', '\u{2014}', '\u{2015}'])?,
                part.start,
            )
        };
        let colon = self.is_sign(at + 1, ":") && at + 1 < part.end;
        Some((name, at + 1 + usize::from(colon)))
    }

    /// What a command says about its parameters: by itself, by its tables, and
    /// by `$PSDefaultParameterValues`.
    fn given_in_powershell(&self, at: usize, parameters: &Parameters) -> Given {
        let (arguments, mut whole) = self.arguments_of_powershell(at);
        let mut values = vec![Said::Nothing; parameters.len()];
        let mut unnamed = Vec::new();
        let mut tables = Vec::new();
        let mut rest = arguments.into_iter().peekable();
        while let Some(part) = rest.next() {
            if let Some((name, value)) = self.named_by(&part) {
                let value = if value < part.end {
                    Some(value..part.end)
                } else if SWITCHES.iter().any(|switch| self.same(switch, name)) {
                    None
                } else {
                    rest.next_if(|next| self.named_by(next).is_none())
                };
                let place = position(parameters, name).and_then(|n| values.get_mut(n));
                if let Some(place) = place.filter(|place| **place == Said::Nothing) {
                    *place = value.map_or(Said::Open, Said::Word);
                }
            } else if self.is_sign(part.start, "@") && self.word(part.start + 1).is_some() {
                tables.push(part.end - 1);
            } else if let Some(sign) = (part.start..part.end.min(part.start + 2))
                .find(|sign| self.is_sign(*sign, ">"))
                .filter(|sign| *sign == part.start || self.word(part.start).is_none())
            {
                // `> file`, `2>$null`
                if sign + 1 == part.end {
                    rest.next();
                }
            } else {
                unnamed.push(part);
            }
        }
        for name in tables {
            match self.said_in_a_table(at, name, parameters) {
                Some(of_table) => {
                    for (place, said) in values.iter_mut().zip(of_table) {
                        if *place == Said::Nothing {
                            *place = said;
                        }
                    }
                }
                None => whole = false,
            }
        }
        for (place, (parameter, _)) in values.iter_mut().zip(parameters) {
            if *place == Said::Nothing {
                *place = self.default_of_the_session(at, parameter);
            }
        }
        Given {
            values,
            unnamed,
            whole,
        }
    }

    /// The value that `$PSDefaultParameterValues` gives a parameter.
    fn default_of_the_session(&self, at: usize, parameter: &str) -> Said {
        let command = self.text(at);
        [command, "*"]
            .iter()
            .find_map(|command| self.declared(&[&format!("{command}:{parameter}")], at))
            .map_or(Said::Nothing, |found| match &found.worth {
                Worth::One(value) => Said::Expression(value.clone()),
                _ => Said::Open,
            })
    }

    /// The parameters in a table of the file, `$name = @{ ... }`, with what
    /// is changed in it before the command: `$name.Algorithm = 'MD5'`,
    /// `$name['Algorithm'] = 'MD5'`, `$name.Add('Algorithm', 'MD5')`. `None`
    /// where the table is not found or not settled.
    fn said_in_a_table(
        &self,
        at: usize,
        name: usize,
        parameters: &Parameters,
    ) -> Option<Vec<Said>> {
        let name = self.name_in_powershell(name);
        let mut values: Vec<Option<Said>> = vec![None; parameters.len()];
        let mut set = |key: &str, said: Said| {
            if let Some(place) = position(parameters, key).and_then(|n| values.get_mut(n)) {
                // The last change comes first here.
                place.get_or_insert(said);
            }
        };
        // Where the outermost block begins that is closed in front of the
        // command: what stands in it may not have been done.
        let mut closed_block = usize::MAX;
        for from in (at.saturating_sub(MOST_BEFORE)..at).rev() {
            if self.is_sign(from, "}") {
                closed_block = closed_block.min(self.opens(from).unwrap_or(0));
                continue;
            }
            let Some((_, next)) = self
                .variable_at(from)
                .filter(|(found, _)| self.name_in_powershell(*found) == name)
            else {
                continue;
            };
            let certain = closed_block > from;
            let changed = |value: usize| match certain {
                true => Said::Expression(value..self.end_of_statement(value)),
                false => Said::Open,
            };
            match self.text(next) {
                "=" => {
                    if !certain && self.one_value(&[&name], from).is_none() {
                        return None;
                    }
                    for (key, said) in self.keys_of_a_table(next + 1)? {
                        set(key, said);
                    }
                    let nothing = |said: Option<Said>| said.unwrap_or(Said::Nothing);
                    return Some(values.into_iter().map(nothing).collect());
                }
                "+" | "-" if self.is_sign(next + 1, "=") => return None,
                "." => {
                    let member = self.word(next + 1).or_else(|| self.plain_text(next + 1));
                    let member = member.filter(|member| !member.starts_with('$'))?;
                    if self.is_sign(next + 2, "=") {
                        set(member, changed(next + 3));
                    } else if self.is_sign(next + 2, "(") {
                        let adds = self.same(member, "Add");
                        if self.same(member, "Clear") {
                            return None;
                        }
                        if !adds && !self.same(member, "Remove") {
                            continue;
                        }
                        let key = self.plain_text(next + 3)?;
                        let close = self.closes(next + 2)?;
                        set(
                            key,
                            match (certain, adds) {
                                (true, true) => Said::Expression(next + 5..close),
                                (true, false) => Said::Nothing,
                                (false, _) => Said::Open,
                            },
                        );
                    }
                }
                "[" => {
                    let close = self.closes(next)?;
                    if self.is_sign(close + 1, "=") {
                        let key = self.plain_text(next + 1).filter(|_| close == next + 2)?;
                        set(key, changed(close + 2));
                    }
                }
                _ => {}
            }
        }
        None
    }

    /// The end of a statement or of a line of a table.
    fn end_of_statement(&self, from: usize) -> usize {
        let mut at = from;
        while at < self.tokens.len() {
            if self.kind(at) == Some(Kind::LineEnd) {
                break;
            }
            if self.kind(at) == Some(Kind::Sign) {
                match self.text(at) {
                    "(" | "[" | "{" => at = self.closes(at).unwrap_or(at),
                    ")" | "]" | "}" | ";" => break,
                    _ => {}
                }
            }
            at += 1;
        }
        at
    }

    /// The keys of `@{ Algorithm = 'MD5'; Path = 'a' }` with their values.
    fn keys_of_a_table(&self, from: usize) -> Option<Vec<(&'a str, Said)>> {
        // `[ordered]@{ ... }`
        let from = match self.closes(from) {
            Some(close) if self.is_sign(from, "[") => close + 1,
            _ => from,
        };
        if !(self.is_sign(from, "@") && self.is_sign(from + 1, "{")) {
            return None;
        }
        let close = self.closes(from + 1)?;
        if !(close + 1 >= self.tokens.len()
            || self.kind(close + 1) == Some(Kind::LineEnd)
            || matches!(self.text(close + 1), ";" | "}" | ")"))
        {
            return None;
        }
        let mut keys = Vec::new();
        let mut at = from + 2;
        while at < close.min(from + MOST_BEFORE) {
            let end = self.end_of_statement(at).min(close);
            if self.is_sign(at + 1, "=") {
                let key = self
                    .word(at)
                    .filter(|word| !word.starts_with('$'))
                    .or_else(|| self.plain_text(at));
                match key {
                    Some(key) => keys.push((key, Said::Expression(at + 2..end))),
                    None if self.kind(at) == Some(Kind::Number) => {}
                    // A key that the file does not name
                    None => return None,
                }
            } else if self.is_sign(at, "(") {
                return None;
            }
            at = end + 1;
        }
        Some(keys)
    }

    /// The one text or number that a value is, also by the names of the file.
    fn settled_in_powershell(
        &self,
        value: &Range<usize>,
        mut words: bool,
        depth: u32,
    ) -> Option<&'a str> {
        let mut from = self.next(value.start);
        let mut to = value.end;
        while to > from && self.kind(to - 1) == Some(Kind::LineEnd) {
            to -= 1;
        }
        loop {
            match self.closes(from) {
                Some(close) if self.is_sign(from, "(") && close + 1 == to => {
                    from += 1;
                    to = close;
                    words = false;
                }
                // `[string]$name`
                Some(close) if self.is_sign(from, "[") && close + 1 < to => from = close + 1,
                _ => break,
            }
        }
        let name = match self.variable_at(from) {
            Some((name, end)) if end == to => self.name_in_powershell(name),
            Some(_) => return None,
            None if from + 1 != to => return None,
            None => match self.kind(from)? {
                Kind::Number => return Some(self.text(from)),
                Kind::Word => return words.then(|| self.text(from)),
                Kind::Text => {
                    if let Some(text) = self.plain_text(from) {
                        return Some(text);
                    }
                    // `"$name"`, `"${name}"`
                    let name = self.text(from).strip_prefix('$')?;
                    let name = name
                        .strip_prefix('{')
                        .and_then(|name| name.strip_suffix('}'))
                        .unwrap_or(name);
                    let plain = |c: char| c.is_alphanumeric() || c == '_';
                    if !name.chars().all(plain) {
                        return None;
                    }
                    format!("${name}")
                }
                _ => return None,
            },
        };
        if depth >= MOST_NAMES_IN_A_ROW {
            return None;
        }
        self.settled_in_powershell(&self.one_value(&[&name], from)?, false, depth + 1)
    }

    /// The value of a parameter: `None` where it has none, `Some(None)` where
    /// the file does not settle it.
    fn text_said(&self, said: &Said) -> Option<Option<&'a str>> {
        match said {
            Said::Nothing => None,
            Said::Word(value) => Some(self.settled_in_powershell(value, true, 0)),
            Said::Expression(value) => Some(self.settled_in_powershell(value, false, 0)),
            Said::Open => Some(None),
        }
    }

    /// `Get-FileHash $file -Algorithm MD5`, `Get-FileHash $file`.
    pub(super) fn hash_of_powershell(&mut self, at: usize) {
        if !self.calls_the_command(at) {
            return;
        }
        let given = self.given_in_powershell(at, OF_A_FILE_HASH);
        let mut values = given.values.iter();
        let mut algorithm = values.next().cloned().unwrap_or(Said::Nothing);
        if algorithm == Said::Nothing {
            // The first value without a name is the file, where no parameter
            // names it.
            let named = values.any(|said| *said != Said::Nothing);
            if let Some(second) = given.unnamed.get(usize::from(!named)) {
                algorithm = Said::Word(second.clone());
            } else if !given.whole {
                algorithm = Said::Open;
            }
        }
        let name = self.text_said(&algorithm).unwrap_or(Some("SHA256"));
        let outcome = name
            .and_then(names::parse)
            .map_or(Outcome::AtRunTime, Outcome::Known);
        let symbol = "Get-FileHash".to_string();
        self.settle(at, outcome, Some(Function::Digest), symbol);
    }

    /// `New-SelfSignedCertificate -KeyLength 1024 -HashAlgorithm SHA1`.
    pub(super) fn certificate_of_powershell(&mut self, at: usize) {
        if !self.calls_the_command(at) {
            return;
        }
        let given = self.given_in_powershell(at, OF_A_CERTIFICATE);
        let [algorithm, length, hash] = given.values.as_slice() else {
            return;
        };
        let algorithm = self.text_said(algorithm);
        let length = self.text_said(length).map(|text| text.and_then(number));
        let hash = self.text_said(hash);
        let command = "New-SelfSignedCertificate";
        // An elliptic curve has to be named: a key of which only the length is
        // given is one of RSA.
        if let Some(name) = algorithm.or(length.map(|_| Some("RSA"))) {
            let spec = name.and_then(key_named);
            let of_rsa = spec.as_ref().is_some_and(|spec| spec.family == Family::Rsa);
            let outcome = match (spec, length.flatten()) {
                (Some(spec), Some(bits)) if of_rsa => Outcome::Known(spec.bits(bits)),
                (Some(spec), _) => Outcome::Known(spec),
                (None, _) => Outcome::AtRunTime,
            };
            let before = self.finds.len();
            self.settle(at, outcome, Some(Function::Keygen), command.to_string());
            if of_rsa && length == Some(None) && self.finds.len() > before {
                self.with_note(LENGTH_IS_OPEN.to_string());
            }
        }
        if let Some(name) = hash {
            let outcome = name
                .and_then(names::parse)
                .map_or(Outcome::AtRunTime, Outcome::Known);
            let symbol = format!("{command} -HashAlgorithm");
            self.settle(at, outcome, Some(Function::Digest), symbol);
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::readers::code::split::split;
    use crate::readers::code::tests::finds;
    use crate::readers::code::{Code, Family, Language};

    fn of(text: &str) -> Vec<String> {
        finds(Language::PowerShell, text)
    }

    #[test]
    fn a_certificate_names_its_key_and_its_hash() {
        for (text, expected) in [
            (
                "New-SelfSignedCertificate -DnsName a -KeyLength 1024 -HashAlgorithm SHA1\n",
                vec!["RSA-1024@1", "SHA-1@1"],
            ),
            (
                "$c = New-SelfSignedCertificate -Subject \"CN=a\" `\n  -NotAfter (Get-Date).AddYears(5) `\n  -KeyAlgorithm RSA -KeyLength:2048 `\n  -HashAlgorithm 'SHA256'\n",
                vec!["RSA-2048@1", "SHA-256@1"],
            ),
            (
                "new-selfsignedcertificate -KeyAlgorithm ECDSA_nistP384 -hash SHA384; $x = 1\n",
                vec!["ECDSA-P-384@1", "SHA-384@1"],
            ),
            (
                "$params = @{\n  Subject = 'CN=a'\n  KeyAlgorithm = 'RSA'\n  KeyLength = 1024\n  HashAlgorithm = 'MD5'\n}\nNew-SelfSignedCertificate @params\n",
                vec!["RSA-1024@7", "MD5@7"],
            ),
            // What it leaves to the system is not listed, and a comment and
            // the words of another command are not its own.
            ("New-SelfSignedCertificate -DnsName a -CertStoreLocation b\n", vec![]),
            (
                "New-SelfSignedCertificate -DnsName a # -KeyLength 1024\nOther -KeyLength 512\n",
                vec![],
            ),
        ] {
            assert_eq!(of(text), expected, "{text}");
        }
        let open = of("New-SelfSignedCertificate -DnsName a -HashAlgorithm $hash\n");
        assert_eq!(open, ["Unknown (chosen at run time)@1"]);
    }

    const OPEN: &str = "Unknown (chosen at run time)";

    /// What the last line of each text gives.
    fn check(cases: &[(&str, &[&str])]) {
        for (text, expected) in cases {
            let line = text.trim_end().lines().count();
            let expected: Vec<String> = expected.iter().map(|n| format!("{n}@{line}")).collect();
            assert_eq!(of(text), expected, "{text}");
        }
    }

    #[test]
    fn a_file_hash_has_its_default_only_where_nothing_is_said() {
        check(&[
            ("Get-FileHash file.txt\n", &["SHA-256"]),
            ("(Get-FileHash -Path .\\setup.exe).Hash", &["SHA-256"]),
            ("Get-ChildItem *.iso | get-filehash", &["SHA-256"]),
            ("$t = \"x $(Get-FileHash a) y\"\n", &["SHA-256"]),
            (
                "\"$(Get-FileHash a -Al MD5) $(Get-FileHash 'b')\" -Algorithm SHA1\n",
                &["MD5", "SHA-256"],
            ),
            (
                "Microsoft.PowerShell.Utility\\Get-FileHash a\n",
                &["SHA-256"],
            ),
            (
                "Get-FileHash a -ErrorAction Stop -Verbose 2>$null\n",
                &["SHA-256"],
            ),
            ("Get-FileHash a > MD5\n", &["SHA-256"]),
            // Not the parameter of this command
            ("Get-FileHash a # -Algorithm MD5\n", &["SHA-256"]),
            ("Get-FileHash a | Export -Algorithm MD5\n", &["SHA-256"]),
            ("Get-FileHash (Get-One -Algorithm MD5)\n", &["SHA-256"]),
            // Every way to say it
            ("Get-FileHash a -Algorithm MD5\n", &["MD5"]),
            ("Get-FileHash -a:sha1 a\n", &["SHA-1"]),
            ("Get-FileHash a -Alg 'SHA512'\n", &["SHA-512"]),
            ("Get-FileHash a \u{2013}Algorithm MD5\n", &["MD5"]),
            ("Get-FileHash a MD5\n", &["MD5"]),
            ("Get-FileHash -LiteralPath a MD5\n", &["MD5"]),
            ("Get-FileHash a, b\n", &["SHA-256"]),
            // Cut off, and what only the run knows
            ("Get-FileHash a -Algorithm", &[OPEN]),
            ("Get-FileHash a -", &[OPEN]),
            ("Get-FileHash (a", &[OPEN]),
            ("Get-FileHash a -Algorithm $x.Kind\n", &[OPEN]),
            ("Get-FileHash a -Algorithm $_\n", &[OPEN]),
        ]);
        let text = "Get-FileHash `\n  -Path a `\n  -Algorithm `\n  MD5\nGet-FileHash a,\n  b `\n -Al SHA1\n";
        assert_eq!(of(text), ["MD5@1", "SHA-1@5"]);
    }

    #[test]
    fn a_command_that_is_only_named_hashes_nothing() {
        for text in [
            "Get-Command Get-FileHash\n",
            "Get-Help -Name Get-FileHash -Full\n",
            "Set-Alias hash Get-FileHash\n",
            "Mock Get-FileHash { 1 }\n",
            "Export-ModuleMember -Function A, Get-FileHash\n",
            "Export-ModuleMember -Function A,\n  Get-FileHash\n",
            "$t = @{ Get-FileHash = 1 }\n",
            "function Get-FileHash($a) { 1 }\nGet-FileHash a\n",
            "# Get-FileHash a\n<# Get-FileHash a #>\n'Get-FileHash a'\n",
            "Get-Command New-SelfSignedCertificate -KeyLength 1024\n",
        ] {
            assert_eq!(of(text), Vec::<String>::new(), "{text}");
        }
    }

    #[test]
    fn a_name_with_one_value_is_followed() {
        check(&[
            ("$h = \"MD5\"\nGet-FileHash -Algorithm $h a\n", &["MD5"]),
            ("[string]$h = [string]'MD5' # why\nGet-FileHash a -Al:$H\n", &["MD5"]),
            ("$script:h = ('SHA1')\nGet-FileHash a -Algorithm ${h}\n", &["SHA-1"]),
            ("${h} = 'SHA1'; $k = $h\nGet-FileHash a -Algorithm \"$k\"\n", &["SHA-1"]),
            // Two values, or one that something else gives
            ("$h = 'MD5'\n$h = 'SHA1'\nGet-FileHash a -Algorithm $h\n", &[OPEN]),
            ("$h = 'MD5'\n$global:h = 'SHA1'\nGet-FileHash a -Algorithm $h\n", &[OPEN]),
            ("$h = 'MD5'\nSet-Variable h 'SHA1'\nGet-FileHash a -Algorithm $h\n", &[OPEN]),
            ("$h = 'MD5', 'SHA1'\nGet-FileHash a -Algorithm $h\n", &[OPEN]),
            ("$g, $h = 'MD5', 'SHA1'\nGet-FileHash a -Algorithm $h\n", &[OPEN]),
            ("$h = 'MD5'\n$h, $g = 'SHA1', 1\nGet-FileHash a -Algorithm $h\n", &[OPEN]),
            ("param($h = 'MD5')\nGet-FileHash a -Algorithm $h\n", &[OPEN]),
            ("# $h = 'MD5'\nGet-FileHash a -Algorithm $h\n", &[OPEN]),
            ("$h = MD5\nGet-FileHash a -Algorithm $h\n", &[OPEN]),
            ("$h = $h\nGet-FileHash a -Algorithm $h\n", &[OPEN]),
            (
                "$alg = \"RSA\"\n$bits = 1024\nNew-SelfSignedCertificate -DnsName \"a\" -KeyAlgorithm $alg -KeyLength $bits -HashAlgorithm SHA1\n",
                &["RSA-1024", "SHA-1"],
            ),
            (
                "$hash = 'MD5'; $size = '1024'\nNew-SelfSignedCertificate -KeyLength $size -HashAlgorithm $hash\n",
                &["RSA-1024", "MD5"],
            ),
            (
                "$k = 'ECDSA_nistP256'\nNew-SelfSignedCertificate -KeyAlgorithm $k -KeyLength $x\n",
                &["ECDSA-P-256"],
            ),
            ("New-SelfSignedCertificate -KeyAlgorithm $x -KeyLength 1024\n", &[OPEN]),
        ]);
    }

    #[test]
    fn an_open_length_is_said() {
        for (text, note) in [
            (
                "-KeyAlgorithm RSA -KeyLength $x",
                Some(super::LENGTH_IS_OPEN),
            ),
            ("-KeyLength $x", Some(super::LENGTH_IS_OPEN)),
            ("-KeyAlgorithm RSA", None),
            ("-KeyAlgorithm RSA -KeyLength 2048", None),
        ] {
            let text = format!("New-SelfSignedCertificate {text}\n");
            let tokens = split(Language::PowerShell, text.as_bytes());
            let mut code = Code::new(Language::PowerShell, text.as_bytes(), tokens);
            code.look();
            assert_eq!(code.finds.len(), 1, "{text}");
            assert_eq!(code.finds[0].spec.family, Family::Rsa, "{text}");
            assert_eq!(code.finds[0].note.as_deref(), note, "{text}");
        }
    }

    #[test]
    fn a_table_gives_the_parameters() {
        let hash = |lines: &str| of(&format!("{lines}; Get-FileHash @with\n"));
        for (lines, expected) in [
            ("$with = @{ Algorithm = 'MD5'; Path = 'a' }", "MD5"),
            (
                "$h = 'MD5'; $with = [ordered]@{ 'Path' = 'a', 'b'; 'algorithm' = $h }",
                "MD5",
            ),
            // A table without the key leaves the default
            ("$with = @{ Path = 'a' }", "SHA-256"),
            (
                "$with = @{ Path = 'a'; More = @{ Algorithm = 'MD5' } }",
                "SHA-256",
            ),
            // Changed before the command
            ("$with = @{ Path = 'a' }; $with.Algorithm = 'MD5'", "MD5"),
            (
                "$with = @{ Algorithm = 'MD5' }; $with['Algorithm'] = 'SHA1'",
                "SHA-1",
            ),
            ("$with = @{}; $with.Add('Algorithm', 'MD5')", "MD5"),
            (
                "$with = @{ Algorithm = 'MD5' }; $with.Remove('Algorithm')",
                "SHA-256",
            ),
            (
                "$with = @{ Algorithm = 'MD5' }; $with = @{ Algorithm = 'SHA1' }",
                "SHA-1",
            ),
            // Not settled
            (
                "$with = @{ Path = 'a' }; if ($x) { $with.Algorithm = 'MD5' }",
                OPEN,
            ),
            (
                "if ($x) { $with = @{ Algorithm = 'MD5' } } else { $with = @{} }",
                OPEN,
            ),
            (
                "$with = @{ Path = 'a' }; $with += @{ Algorithm = 'MD5' }",
                OPEN,
            ),
            ("$with = @{ Path = 'a' }; $with[$k] = 'MD5'", OPEN),
            ("$with = @{ $k = 'MD5' }", OPEN),
            ("$with = @{ Path = 'a' }; $with.$k = 'MD5'", OPEN),
            ("$with = @{ Path = 'a' }; $with.'Algorithm' = 'MD5'", "MD5"),
            ("$with = @{ Path = 'a' } + $more", OPEN),
            ("$with = Get-Them", OPEN),
            ("$other = @{ Algorithm = 'MD5' }", OPEN),
            ("# $with = @{ Algorithm = 'MD5' }\n1", OPEN),
        ] {
            let line = lines.lines().count();
            assert_eq!(hash(lines), [format!("{expected}@{line}")], "{lines}");
        }
        check(&[
            (
                "$with = @{ Algorithm = 'MD5' }\nGet-FileHash @with -Algorithm SHA1\n",
                &["SHA-1"],
            ),
            (
                "$with = @{ Path = 'a' }\nGet-FileHash @with MD5\n",
                &["MD5"],
            ),
            (
                "$p = @{ KeyLength = $x }\n$x = 1024\nNew-SelfSignedCertificate @p\n",
                &["RSA-1024"],
            ),
            // What is not found says nothing about a certificate
            ("New-SelfSignedCertificate @PSBoundParameters\n", &[]),
        ]);
    }

    #[test]
    fn a_default_of_the_session_counts() {
        check(&[
            (
                "$PSDefaultParameterValues['Get-FileHash:Algorithm'] = 'MD5'\nGet-FileHash a\n",
                &["MD5"],
            ),
            (
                "$PSDefaultParameterValues = @{ 'Get-FileHash:Algorithm' = 'MD5' }\nGet-FileHash a\n",
                &["MD5"],
            ),
            (
                "$PSDefaultParameterValues.Add('Get-FileHash:Algorithm', 'MD5')\nGet-FileHash a -Algorithm SHA1\n",
                &["SHA-1"],
            ),
            (
                "$PSDefaultParameterValues.Add('get-filehash:algorithm', 'MD5')\nGet-FileHash a\n",
                &["MD5"],
            ),
            (
                "$PSDefaultParameterValues['Get-*:Algorithm'] = $x\nGet-FileHash a\n",
                &[OPEN],
            ),
            (
                "$PSDefaultParameterValues['Other-One:Algorithm'] = 'MD5'\nGet-FileHash a\n",
                &["SHA-256"],
            ),
        ]);
    }
}
