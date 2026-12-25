//! The words of a shell script as a program gets them: which words belong to
//! a command, and what the script puts into its variables.
//!
//! A variable has a value where the script gives it the same text at every
//! place. What a loop, `read`, another command or the caller puts into it
//! stays open, and so does a variable with two values, and one that the script
//! tests before it gives it a value: the caller may have set it.
//!
//! Sources: bash(1), "QUOTING", "EXPANSION", "REDIRECTION", "Arrays",
//! "ARITHMETIC EVALUATION" and "SIMPLE COMMAND EXPANSION" (an assignment in
//! front of a command counts for that command alone).

use std::cell::Cell;
use std::collections::{HashMap, HashSet};

use super::{Code, Kind, MOST_COMMAND_WORDS};

/// How much text of one file is gone over for the values of variables.
const MOST_GONE_OVER: usize = 4_000_000;

/// The longest text that a variable is taken to hold, and the longest word in
/// which a value is put.
const MOST_OF_A_TEXT: usize = 4_000;

/// How often a variable that stands for another one is followed.
const MOST_STEPS: u32 = 6;

/// What a script puts into a variable.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Held<'a> {
    /// One text
    Text(&'a str),
    /// A list: `NAME=(-a -b)`
    List(Vec<&'a str>),
    /// Several values, or one that only shows at run time
    Open,
}

/// What is known of a script as a whole.
#[derive(Debug, Default)]
pub(super) struct Script<'a> {
    held: HashMap<&'a str, Held<'a>>,
    /// For the sign that begins a command inside a word (`"$(date)"`): the
    /// word around it
    around: HashMap<usize, usize>,
    /// For the bracket that begins a command which stands for a file
    /// (`<(date)`): the bracket that ends it
    ends: HashMap<usize, usize>,
    /// The words of the lists: `NAME=(md5 sha1)` runs no `md5`
    listed: HashSet<usize>,
    /// The variables that were tested before they got a value
    tested: HashSet<&'a str>,
    gone_over: Cell<usize>,
}

/// A part of a word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Part<'t> {
    /// What stands there
    Said(&'t str),
    /// The value of a variable, or all words of a list. `filled`: whether
    /// something else stands for it when it is empty (`${NAME:-other}`)
    Value {
        name: &'t str,
        all: bool,
        filled: bool,
        written: &'t str,
    },
    /// What only shows at run time
    Open(&'t str),
}

/// What a word of a script can be, by the words before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    /// The start of a command: an assignment, or the name of the command
    Begins,
    /// Behind `export`, `local` and their like, which take assignments
    Declares,
    /// Behind `let`, and between `((` and `))`
    Counts,
    /// Behind `[`, `[[` and `test`
    Tests,
    /// Behind `read` and its like, which put something into each name
    Fills,
    /// The name of a loop (`for NAME in`), or the one behind `printf -v`
    Loops,
    /// Behind `printf`
    Prints,
    /// Anywhere else in a command
    Other,
}

impl<'a> Script<'a> {
    /// Whether so much text was gone over that the values of the rest are
    /// left open.
    pub(super) fn is_cut(&self) -> bool {
        self.gone_over.get() > MOST_GONE_OVER
    }

    fn goes_over(&self, length: usize) -> bool {
        let all = self
            .gone_over
            .get()
            .saturating_add(length)
            .saturating_add(1);
        self.gone_over.set(all);
        !self.is_cut()
    }

    /// Keeps a value of a variable. A second value that is another one leaves
    /// it open, and so does a test in front of the first one: `[ -z "$HASH" ]
    /// && HASH=md5` is for a caller that may give another hash.
    fn keep(&mut self, name: &'a str, value: Held<'a>) {
        let value = if self.tested.contains(name) {
            Held::Open
        } else {
            value
        };
        self.held
            .entry(name)
            .and_modify(|have| {
                if *have != value {
                    *have = Held::Open;
                }
            })
            .or_insert(value);
    }

    /// Keeps that a variable is tested. That says something only of one that
    /// has no value yet.
    fn is_tested(&mut self, name: &'a str) {
        if !self.held.contains_key(name) {
            self.tested.insert(name);
        }
    }

    /// Adds what a text stands for. Whether the script settles it.
    fn settle(&self, text: &str, steps: u32, out: &mut String) -> bool {
        if steps > MOST_STEPS || !self.goes_over(text.len()) {
            return false;
        }
        parts(text, false).into_iter().all(|(part, _)| {
            let settled = match part {
                Part::Said(said) => {
                    out.push_str(said);
                    true
                }
                Part::Value {
                    name,
                    all: false,
                    filled,
                    ..
                } => match self.held.get(name) {
                    Some(Held::Text(held)) => {
                        let before = out.len();
                        self.settle(held, steps + 1, out) && (!filled || out.len() > before)
                    }
                    _ => false,
                },
                Part::Value { .. } | Part::Open(_) => false,
            };
            settled && out.len() <= MOST_OF_A_TEXT
        })
    }

    /// The text that a variable holds, where the script settles it.
    fn value(&self, held: &str) -> Option<String> {
        let mut value = String::new();
        self.settle(held, 1, &mut value).then_some(value)
    }

    /// A text of the script with the values of its variables in it. What the
    /// script does not settle stays as it is written.
    pub(super) fn with_values(&self, text: &str) -> String {
        let mut given = Vec::new();
        self.add_words(text, true, &mut given);
        given.join(" ")
    }

    /// Adds the words that one word of the script becomes. `text`: whether it
    /// stands in quotes as a whole. What the script does not settle stays as
    /// it is written, with its dollar sign.
    fn add_words(&self, word: &str, text: bool, given: &mut Vec<String>) {
        let plain = !word.contains(['$', '\\', '`', '"', '\'']);
        if plain || word.len() > MOST_OF_A_TEXT {
            given.push(word.to_string());
            return;
        }
        let mut now = String::new();
        // `$NONE` without quotes is no word at all when it holds nothing.
        let mut stands = text;
        for (part, quoted) in parts(word, text) {
            let (name, all, filled, written) = match part {
                Part::Said(said) | Part::Open(said) => {
                    stands = true;
                    now.push_str(said);
                    continue;
                }
                Part::Value {
                    name,
                    all,
                    filled,
                    written,
                } => (name, all, filled, written),
            };
            stands |= quoted;
            match self.held.get(name) {
                Some(Held::List(list)) if all => {
                    for (n, item) in list.iter().enumerate() {
                        if n > 0 {
                            given.push(std::mem::take(&mut now));
                        }
                        let value = self.value(item);
                        now.push_str(value.as_deref().unwrap_or(item));
                        stands = true;
                    }
                }
                Some(Held::Text(held)) => match self
                    .value(held)
                    .filter(|value| !filled || !value.is_empty())
                {
                    Some(value) if quoted => now.push_str(&value),
                    // Without quotes it is parted at its blanks.
                    Some(value) => {
                        for (n, piece) in value.split_ascii_whitespace().enumerate() {
                            if n > 0 {
                                given.push(std::mem::take(&mut now));
                            }
                            now.push_str(piece);
                            stands = true;
                        }
                    }
                    None => {
                        now.push_str(written);
                        stands = true;
                    }
                },
                _ => {
                    now.push_str(written);
                    stands = true;
                }
            }
        }
        if stands {
            given.push(now);
        }
    }
}

/// The parts of a word, each with whether it stands in double quotes. `text`:
/// whether the word is what stands between quotes, where a quote is a sign
/// like any other.
fn parts(word: &str, text: bool) -> Vec<(Part<'_>, bool)> {
    let bytes = word.as_bytes();
    let mut found = Vec::new();
    let mut quoted = text;
    let (mut from, mut at) = (0, 0);
    while let Some(sign) = bytes.get(at) {
        let ends = match sign {
            b'\'' => !quoted,
            b'"' => !text,
            sign => matches!(sign, b'\\' | b'$' | b'`'),
        };
        if !ends {
            at += 1;
            continue;
        }
        if let Some(said) = word.get(from..at).filter(|said| !said.is_empty()) {
            found.push((Part::Said(said), quoted));
        }
        let rest = word.get(at..).unwrap_or_default();
        let behind = rest.get(1..).unwrap_or_default();
        let (part, length) = match sign {
            b'"' => {
                quoted = !quoted;
                (Part::Said(""), 1)
            }
            b'\'' => {
                let said = behind.split('\'').next().unwrap_or_default();
                (Part::Said(said), said.len() + 2)
            }
            b'\\' => {
                let next = behind.chars().next();
                let length = 1 + next.map_or(0, char::len_utf8);
                // In double quotes it stands for itself in front of a letter.
                let itself = quoted && !matches!(next, Some('$' | '`' | '"' | '\\' | '\n'));
                let from = usize::from(!itself);
                (
                    Part::Said(rest.get(from..length).unwrap_or_default()),
                    length,
                )
            }
            b'`' => {
                let length = behind.find('`').map_or(rest.len(), |end| end + 2);
                (Part::Open(rest.get(..length).unwrap_or(rest)), length)
            }
            _ => value_at(rest),
        };
        found.push((part, quoted));
        at = at.saturating_add(length).min(word.len());
        from = at;
    }
    if let Some(said) = word.get(from..).filter(|said| !said.is_empty()) {
        found.push((Part::Said(said), quoted));
    }
    found
}

/// What a dollar sign at the start of a text stands for, and how long it is.
fn value_at(text: &str) -> (Part<'_>, usize) {
    let behind = text.get(1..).unwrap_or_default();
    let open = |length: usize| (Part::Open(text.get(..length).unwrap_or(text)), length);
    match behind.bytes().next() {
        Some(b'{') => {
            let Some(end) = end_of_braces(behind) else {
                return open(text.len());
            };
            let inner = behind.get(1..end).unwrap_or_default();
            // `${NAME:-other}` is the value where there is one.
            let (name, other) = name_and_rest(inner);
            let all = matches!(other, "[@]" | "[*]");
            let filled = other.starts_with(":-");
            if !is_name(name) || !(other.is_empty() || all || filled || other.starts_with('-')) {
                return open(end + 2);
            }
            let value = Part::Value {
                name,
                all,
                filled,
                written: text.get(..end + 2).unwrap_or(text),
            };
            (value, end + 2)
        }
        Some(b'(') => {
            let mut depth = 0_usize;
            let end = behind.bytes().position(|sign| {
                match sign {
                    b'(' => depth += 1,
                    b')' => depth = depth.saturating_sub(1),
                    _ => {}
                }
                depth == 0
            });
            open(end.map_or(text.len(), |end| end + 2))
        }
        Some(b'\'') => {
            let end = behind.get(1..).and_then(|rest| rest.find('\''));
            open(end.map_or(text.len(), |end| end + 3))
        }
        Some(sign) if sign.is_ascii_alphabetic() || sign == b'_' => {
            let (name, _) = name_and_rest(behind);
            let value = Part::Value {
                name,
                all: false,
                filled: false,
                written: text.get(..=name.len()).unwrap_or(text),
            };
            (value, name.len() + 1)
        }
        Some(b'0'..=b'9' | b'@' | b'*' | b'#' | b'?' | b'$' | b'!' | b'-') => open(2),
        // `$"text"`: the quote behind it begins the text.
        Some(b'"') => (Part::Said(""), 1),
        _ => (Part::Said("$"), 1),
    }
}

/// The place of the brace that ends the one at the start of a text, over the
/// ones of `${...}` inside it.
fn end_of_braces(text: &str) -> Option<usize> {
    let mut depth = 0_usize;
    let mut before = b'$';
    for (at, sign) in text.bytes().enumerate() {
        match sign {
            b'{' if before == b'$' => depth += 1,
            b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(at);
                }
            }
            _ => {}
        }
        before = sign;
    }
    None
}

/// The variables that a word gives a value by itself: `${NAME:=other}`.
fn filled_by(word: &str) -> impl Iterator<Item = &str> {
    word.split("${").skip(1).filter_map(|part| {
        let (name, behind) = name_and_rest(part);
        let fills = behind.starts_with(":=") || behind.starts_with('=');
        (fills && is_name(name)).then_some(name)
    })
}

/// The variables whose values stand in a word.
fn read_by(word: &str) -> impl Iterator<Item = &str> {
    word.split('$').skip(1).filter_map(|part| {
        let (name, _) = name_and_rest(part.strip_prefix('{').unwrap_or(part));
        is_name(name).then_some(name)
    })
}

/// Whether what stands behind a name in a calculation changes its value: `=`,
/// `+=`, `++`, and none of `==`, `<=` or `!=`.
fn is_changed_by(behind: &str) -> bool {
    let operators = ["", "+", "-", "*", "/", "%", "<<", ">>", "&", "|", "^"];
    behind.starts_with("++")
        || behind.starts_with("--")
        || operators.iter().any(|operator| {
            let rest = behind.strip_prefix(operator);
            rest.and_then(|rest| rest.strip_prefix('='))
                .is_some_and(|rest| !rest.starts_with('='))
        })
}

/// The name at the start of a text, and what stands behind it.
fn name_and_rest(text: &str) -> (&str, &str) {
    let end = text.find(|sign: char| !(sign.is_ascii_alphanumeric() || sign == '_'));
    end.and_then(|end| text.split_at_checked(end))
        .unwrap_or((text, ""))
}

/// Whether a word can be the name of a variable.
fn is_name(word: &str) -> bool {
    word.starts_with(|sign: char| sign.is_ascii_alphabetic() || sign == '_')
        && word
            .bytes()
            .all(|sign| sign.is_ascii_alphanumeric() || sign == b'_')
}

/// The name and the value of `NAME=value`. There is no value where the word
/// changes one (`NAME+=x`, `NAME++`) or sets a part of a list (`NAME[1]=x`).
fn assignment(word: &str) -> Option<(&str, Option<&str>)> {
    let (name, rest) = name_and_rest(word);
    if !is_name(name) {
        return None;
    }
    if let Some(value) = rest.strip_prefix('=') {
        return Some((name, Some(without_quotes(value))));
    }
    let of_a_list = rest.starts_with('[') && (rest.contains("]=") || rest.contains("]+="));
    (of_a_list || is_changed_by(rest)).then_some((name, None))
}

/// What a part of a calculation puts into a variable: `let ROUNDS=300`,
/// `((ROUNDS *= 2))`. `next`: the word behind it. A number is a value. Every
/// other one would have to be worked out.
fn counted<'t>(part: &'t str, next: &str) -> Option<(&'t str, Option<Held<'t>>)> {
    let part = part.trim_start();
    let (name, rest) = name_and_rest(part.trim_start_matches(['+', '-']));
    if !is_name(name) {
        return None;
    }
    let rest = rest.trim();
    let number = rest.strip_prefix('=').map(str::trim_start);
    let is_number = |text: &str| !text.is_empty() && text.bytes().all(|c| c.is_ascii_digit());
    let changed = part.starts_with("++")
        || part.starts_with("--")
        || is_changed_by(rest)
        || rest.is_empty() && is_changed_by(next);
    let value = match number.filter(|number| is_number(number)) {
        Some(number) => Some(Held::Text(number)),
        None => changed.then_some(Held::Open),
    };
    Some((name, value))
}

/// A value without the quotes around it, where nothing in it needs them.
fn without_quotes(value: &str) -> &str {
    ['"', '\'']
        .iter()
        .find_map(|quote| value.strip_prefix(*quote)?.strip_suffix(*quote))
        .filter(|inner| !inner.contains(['"', '\'', '\\', '$', '`']))
        .unwrap_or(value)
}

impl<'a> Code<'a> {
    /// Goes over the script once for what its commands are read with.
    pub(super) fn go_over_the_script(&mut self) {
        let mut script = Script::default();
        self.commands_inside(&mut script);
        self.variables(&mut script);
        self.script = script;
    }

    /// Whether a sign begins a command inside a word: `$(` or a backtick.
    fn begins_inside(&self, at: usize) -> bool {
        self.kind(at) == Some(Kind::Sign)
            && match self.text(at) {
                "`" => true,
                "(" => self.byte_in_front(at) == Some(b'$'),
                _ => false,
            }
    }

    /// Whether a sign ends a command inside a word: it has no text.
    fn ends_inside(&self, at: usize) -> bool {
        self.kind(at) == Some(Kind::Sign) && self.text(at).is_empty()
    }

    /// Whether a word holds a calculation whose second bracket is a sign of
    /// its own behind it: `$((2 * 5))`.
    fn counts(&self, word: usize) -> bool {
        self.adjoins(word, word + 1)
            && self.is_sign(word + 1, ")")
            && matches!(self.kind(word), Some(Kind::Word | Kind::Text))
            && self.text(word).contains("$((")
    }

    /// Finds the word around each command that stands inside one, and the end
    /// of each command that stands for a file. The splitter gives the parts of
    /// a command inside a word first, and the word behind them.
    fn commands_inside(&self, script: &mut Script<'a>) {
        let mut begun: Vec<(usize, usize)> = Vec::new();
        // The brackets that are open, and how many were at the start of each
        // command inside a word.
        let mut open: Vec<usize> = Vec::new();
        let mut outside: Vec<usize> = Vec::new();
        for (at, token) in self.tokens.iter().enumerate() {
            match token.kind {
                Kind::Word | Kind::Text => {
                    // A word can begin with the backtick that begins the command.
                    while let Some((sign, _)) = begun.pop_if(|(_, start)| *start >= token.start()) {
                        script.around.insert(sign, at);
                    }
                }
                Kind::Sign if self.begins_inside(at) => {
                    begun.push((at, token.start()));
                    outside.push(open.len());
                }
                Kind::Sign if self.ends_inside(at) => {
                    open.truncate(outside.pop().unwrap_or_default());
                }
                Kind::Sign if self.is_sign(at, "(") => open.push(at),
                Kind::Sign if self.is_sign(at, ")") => {
                    if at.checked_sub(1).is_some_and(|before| self.counts(before)) {
                        continue;
                    }
                    let of_a_file = open.pop().filter(|from| {
                        from.checked_sub(1).is_some_and(|arrow| {
                            matches!(self.text(arrow), "<" | ">") && self.adjoins(arrow, *from)
                        })
                    });
                    if let Some(from) = of_a_file {
                        script.ends.insert(from, at);
                    }
                }
                _ => {}
            }
        }
    }

    /// The byte of the file in front of a token.
    pub(super) fn byte_in_front(&self, at: usize) -> Option<u8> {
        let start = self.tokens.get(at)?.start();
        self.data.get(start.checked_sub(1)?).copied()
    }

    /// Whether one token ends where the next one starts.
    fn adjoins(&self, at: usize, next: usize) -> bool {
        let end = self.tokens.get(at).map(super::Token::end);
        end.is_some() && end == self.tokens.get(next).map(super::Token::start)
    }

    /// The names of the functions of the script: `name() {`, `function name`.
    fn functions_of_the_script(&self) -> HashSet<&'a str> {
        let words = (0..self.tokens.len()).filter(|at| self.kind(*at) == Some(Kind::Word));
        words
            .filter(|at| {
                let brackets = self.is_sign(at + 1, "(") && self.is_sign(at + 2, ")");
                let named = at
                    .checked_sub(1)
                    .is_some_and(|before| self.word(before) == Some("function"));
                brackets || named
            })
            .map(|at| self.text(at))
            .collect()
    }

    /// Finds what the script puts into its variables, and the words of its
    /// lists.
    fn variables(&self, script: &mut Script<'a>) {
        let functions = self.functions_of_the_script();
        // What stands in front of a command counts for that command alone.
        let mut waiting: Vec<(&'a str, Held<'a>)> = Vec::new();
        let mut place = Place::Begins;
        // The same of the commands around the one inside a word.
        let mut around: Vec<(Vec<(&'a str, Held<'a>)>, Place)> = Vec::new();
        let mut at = 0;
        while let Some(kind) = self.kind(at) {
            let here = at;
            let text = self.text(here);
            at += 1;
            if self.begins_inside(here) {
                around.push((std::mem::take(&mut waiting), place));
                place = Place::Begins;
                continue;
            }
            // `2>file` goes on with the command.
            if kind == Kind::Sign && matches!(text, "<" | ">") {
                continue;
            }
            if matches!(kind, Kind::LineEnd | Kind::Sign) {
                for (name, value) in waiting.drain(..) {
                    script.keep(name, value);
                }
                place = Place::Begins;
                if self.ends_inside(here) {
                    (waiting, place) = around.pop().unwrap_or((Vec::new(), Place::Begins));
                } else if text == "(" && self.is_sign(at, "(") && self.adjoins(here, at) {
                    place = Place::Counts;
                    at += 1;
                }
                continue;
            }
            for name in filled_by(text) {
                script.keep(name, Held::Open);
            }
            match place {
                Place::Tests => {
                    for name in read_by(text) {
                        script.is_tested(name);
                    }
                    continue;
                }
                Place::Counts => {
                    let next = self.word(at).unwrap_or_default();
                    for part in text.split(',') {
                        match counted(part, next) {
                            Some((name, Some(value))) => script.keep(name, value),
                            Some((name, None)) => script.is_tested(name),
                            None => {}
                        }
                    }
                    continue;
                }
                _ => {}
            }
            let can_assign = matches!(place, Place::Begins | Place::Declares);
            if let Some((name, value)) =
                assignment(text).filter(|_| can_assign && kind == Kind::Word)
            {
                let mut value = value.map_or(Held::Open, Held::Text);
                if text.ends_with('=') && self.is_sign(at, "(") && self.adjoins(here, at) {
                    let (list, behind) = self.list_of_shell(at, &mut script.listed);
                    at = behind;
                    // `NAME+=(-a)` changes a list.
                    if value != Held::Open {
                        value = list;
                    }
                }
                if place == Place::Declares {
                    script.keep(name, value);
                } else {
                    waiting.push((name, value));
                }
                continue;
            }
            if matches!(place, Place::Fills | Place::Loops) && is_name(text) {
                script.keep(text, Held::Open);
            }
            let begins = place == Place::Begins;
            place = match place {
                Place::Begins if kind == Kind::Word => begun_by(text),
                Place::Declares | Place::Fills => place,
                Place::Prints if text == "-v" => Place::Loops,
                _ => Place::Other,
            };
            if begins && place != Place::Begins {
                // A function of the script gets the values too, and so does the
                // script itself from what it reads in.
                let is_inside =
                    functions.contains(text) || matches!(text, "." | "source" | "eval" | "exec");
                for (name, _) in waiting.drain(..).filter(|_| is_inside) {
                    script.keep(name, Held::Open);
                }
            }
        }
        for (name, value) in waiting {
            script.keep(name, value);
        }
    }

    /// The words of a list whose bracket opens at `open`, and the place behind
    /// it. A list that takes words from another command is open.
    fn list_of_shell(&self, open: usize, listed: &mut HashSet<usize>) -> (Held<'a>, usize) {
        let mut words = Vec::new();
        let mut settled = true;
        let mut inside = 0_usize;
        let mut at = open + 1;
        while let Some(kind) = self.kind(at) {
            if self.begins_inside(at) {
                inside += 1;
                settled = false;
            } else if self.ends_inside(at) {
                inside = inside.saturating_sub(1);
            } else if inside == 0 {
                match kind {
                    Kind::LineEnd => {}
                    Kind::Sign if self.is_sign(at, ")") => {
                        let list = if settled {
                            Held::List(words)
                        } else {
                            Held::Open
                        };
                        return (list, at + 1);
                    }
                    Kind::Word | Kind::Text => {
                        listed.insert(at);
                        settled &= words.len() < MOST_COMMAND_WORDS;
                        if settled {
                            words.push(self.text(at));
                        }
                    }
                    _ => break,
                }
            }
            at += 1;
        }
        (Held::Open, at)
    }

    /// Whether a word stands in a list, where it is no command.
    pub(super) fn is_in_a_list(&self, at: usize) -> bool {
        self.script.listed.contains(&at)
    }

    /// The words behind the command at `command`. A word with `$(...)` in it is
    /// one word, and a file that input comes from or output goes to is none.
    pub(super) fn words_behind(&self, command: usize) -> Vec<usize> {
        let mut words: Vec<usize> = Vec::new();
        let mut at = command + 1;
        while let Some(kind) = self.kind(at) {
            if words.len() >= MOST_COMMAND_WORDS {
                self.cut.set(true);
                break;
            }
            // `&>file`
            let both = self.is_sign(at, "&") && self.is_sign(at + 1, ">");
            if matches!(kind, Kind::Word | Kind::Text) {
                words.push(at);
            } else if let Some(word) = self.script.around.get(&at).copied() {
                words.push(word);
                at = if self.counts(word) { word + 1 } else { word };
            } else if let Some(end) = self.script.ends.get(&(at + 1)).copied() {
                // `<(openssl ecparam -name secp384r1)` stands for a file.
                at = end;
            } else if both || self.is_sign(at, "<") || self.is_sign(at, ">") {
                // The number in `2>file`
                let of_the_output = words.last().is_some_and(|last| {
                    self.adjoins(*last, at) && self.text(*last).bytes().all(|c| c.is_ascii_digit())
                });
                if of_the_output {
                    words.pop();
                }
                let Some(file) = self.file_behind(at) else {
                    break;
                };
                at = file;
            } else {
                break;
            }
            at += 1;
        }
        words
    }

    /// The word for the file behind `<`, `>`, `>>`, `>&` or `<<<`.
    fn file_behind(&self, sign: usize) -> Option<usize> {
        let mut at = sign + 1;
        while matches!(self.text(at), "<" | ">" | "&" | "|") && self.adjoins(at - 1, at) {
            at += 1;
        }
        match self.kind(at)? {
            Kind::Word | Kind::Text => Some(at),
            _ => self.script.around.get(&at).copied(),
        }
    }

    /// The name of the command that a word is, without its folder.
    pub(super) fn name_of_command(&self, at: usize) -> String {
        let text = self.text(at);
        if !text.starts_with('$') {
            return without_folder(text).to_string();
        }
        let given = self.given_to_a_command(&[at]);
        let name = given.first().map(|name| without_folder(name));
        name.unwrap_or_default().to_string()
    }

    /// The words of a command as the program gets them: without their quotes,
    /// and with the values that the script gives its variables.
    pub(super) fn given_to_a_command(&self, words: &[usize]) -> Vec<String> {
        let mut given = Vec::with_capacity(words.len());
        for at in words.iter().copied() {
            let text = self.kind(at) == Some(Kind::Text);
            if text && self.byte_in_front(at) == Some(b'\'') {
                given.push(self.text(at).to_string());
            } else {
                self.script.add_words(self.text(at), text, &mut given);
            }
        }
        given
    }
}

/// The name of a command without its folder.
pub(super) fn without_folder(command: &str) -> &str {
    command.rsplit('/').next().unwrap_or(command)
}

/// What the words behind a word at the start of a command are.
fn begun_by(word: &str) -> Place {
    match word {
        "then" | "do" | "else" | "elif" | "if" | "while" | "until" | "!" | "time" => Place::Begins,
        "export" | "readonly" | "local" | "declare" | "typeset" => Place::Declares,
        "let" => Place::Counts,
        "[" | "[[" | "test" | "case" => Place::Tests,
        "read" | "mapfile" | "readarray" | "getopts" | "unset" => Place::Fills,
        "for" | "select" => Place::Loops,
        "printf" => Place::Prints,
        _ => Place::Other,
    }
}
