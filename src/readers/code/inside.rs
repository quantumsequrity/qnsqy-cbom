//! Commands and scripts inside files of another kind: the `RUN` lines of a
//! Dockerfile, the recipes of a makefile, the steps of a pipeline, the lines
//! of a systemd unit and of a crontab, and the scripts of a page in HTML.
//!
//! What a shell or a browser gets is taken out, with the rest left blank, so
//! that every line keeps its number. The reader of that language then reads it
//! as it reads a file of its own. A command that stands behind a variable
//! (`$(OPENSSL) dgst`) is seen where the file gives it one value, and one in a
//! script of another name is not seen.
//!
//! The forms are those of the manuals:
//!
//! - "Dockerfile reference" of Docker: `RUN`, `CMD`, `ENTRYPOINT`,
//!   `HEALTHCHECK` and `ONBUILD`, the shell form and the exec form,
//!   here-documents, and the directive `escape`;
//! - GNU make: "Recipe Syntax" and "The shell Function";
//! - "Workflow syntax for GitHub Actions": `jobs.<job_id>.steps[*].run` and
//!   `.shell`; "CI/CD YAML syntax reference" of GitLab: `script`,
//!   `before_script` and `after_script`;
//! - "Pipeline: Nodes and Processes" of Jenkins: `sh`, `bat`, `powershell` and
//!   `pwsh`;
//! - systemd.service(5), "Command lines"; crontab(5);
//! - "Shell Scripts" of Vagrant: `inline`;
//! - the HTML standard of the WHATWG, "The script element".

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::ops::Range;

use super::{gpg, markup, program_of_first_line, Language};
use crate::fsio::FileView;
use crate::parse::looks_like_text;

/// How deep references of make inside each other are followed.
const DEEPEST: u32 = 16;
/// How many lines around a step are looked at for the shell it asks for.
const MOST_OF_STEP: usize = 60;
/// How many texts without an end are searched for in one file.
const MOST_SEARCHES: usize = 8;
/// How many here-documents one command announces at most.
const MOST_DOCUMENTS: usize = 16;

/// The kinds of files that hold commands or scripts between other text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Holder {
    Page,
    Dockerfile,
    Makefile,
    /// GitHub Actions, GitLab, and others with the same keys
    Pipeline,
    Jenkinsfile,
    Unit,
    Crontab,
    Vagrantfile,
}

impl Holder {
    /// The language of the file itself: a Jenkinsfile is a program in Groovy,
    /// a Vagrantfile one in Ruby.
    pub(super) fn language(self) -> Option<Language> {
        match self {
            Self::Jenkinsfile => Some(Language::Java),
            Self::Vagrantfile => Some(Language::Ruby),
            _ => None,
        }
    }

    /// Whether the file is nothing but code. The others hold settings too:
    /// what is not understood of those is told as in any file of settings.
    pub(super) fn is_code(self) -> bool {
        !matches!(self, Self::Pipeline | Self::Unit | Self::Crontab)
    }
}

/// Which of them a file is, by its name or its first line.
pub(super) fn holder(view: &FileView) -> Option<Holder> {
    let head = view.head();
    if !looks_like_text(head) {
        return None;
    }
    match view.ext().to_ascii_lowercase().as_str() {
        "html" | "htm" | "xhtml" | "shtml" => return Some(Holder::Page),
        "yml" | "yaml" => return Some(Holder::Pipeline),
        "dockerfile" | "containerfile" => return Some(Holder::Dockerfile),
        "mk" | "mak" => return Some(Holder::Makefile),
        "service" | "socket" | "mount" | "swap" => return Some(Holder::Unit),
        "crontab" | "cron" => return Some(Holder::Crontab),
        "jenkinsfile" => return Some(Holder::Jenkinsfile),
        // Documents about such files.
        "md" | "markdown" | "rst" | "adoc" | "asciidoc" | "tex" | "org" => return None,
        _ => {}
    }
    let path = view.place().to_ascii_lowercase();
    let name = path.rsplit(['/', '!']).next().unwrap_or(&path);
    let begins = |word: &str| {
        name.strip_prefix(word)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(['.', '-', '_']))
    };
    [
        ("dockerfile", Holder::Dockerfile),
        ("containerfile", Holder::Dockerfile),
        ("makefile", Holder::Makefile),
        ("gnumakefile", Holder::Makefile),
        ("jenkinsfile", Holder::Jenkinsfile),
        ("vagrantfile", Holder::Vagrantfile),
        ("crontab", Holder::Crontab),
    ]
    .into_iter()
    .find(|(word, _)| begins(word))
    .map(|(_, holder)| holder)
    .or_else(|| {
        if path.contains("cron.d/") || path.contains("spool/cron/") {
            Some(Holder::Crontab)
        } else if path.contains(".service.d/") {
            Some(Holder::Unit)
        } else if matches!(program_of_first_line(head), Some("make" | "gmake")) {
            Some(Holder::Makefile)
        } else {
            None
        }
    })
}

/// The commands and scripts of a file, for each language that they are in.
/// `place` is that of the file with its folders.
pub(super) fn scripts(holder: Holder, place: &str, data: &[u8]) -> Vec<(Language, Vec<u8>)> {
    if holder == Holder::Page {
        let script = markup::scripts_of_html(data);
        let blank = script.iter().all(u8::is_ascii_whitespace);
        return if blank {
            Vec::new()
        } else {
            vec![(Language::JavaScript, script)]
        };
    }
    let has = |word: &[u8]| crate::parse::pem::find(data, word).is_some();
    if holder == Holder::Pipeline && !has(b"run") && !has(b"script") {
        return Vec::new();
    }
    let text = crate::parse::text(data);
    let lines: Vec<&str> = text
        .split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
        .collect();
    let mut taken = Taken::default();
    match holder {
        Holder::Dockerfile => of_dockerfile(&lines, &mut taken),
        Holder::Makefile => of_makefile(&lines, &mut taken),
        Holder::Pipeline => of_pipeline(&lines, &mut taken),
        Holder::Unit => of_unit(&lines, &mut taken),
        Holder::Crontab => of_crontab(place, &lines, &mut taken),
        Holder::Jenkinsfile | Holder::Vagrantfile => {
            of_texts(&text, holder == Holder::Jenkinsfile, &mut taken);
        }
        Holder::Page => {}
    }
    taken.texts()
}

/// What was taken out, for each language: the text of each line. The first
/// line has the number 0.
#[derive(Default)]
struct Taken(BTreeMap<Language, BTreeMap<usize, String>>);

impl Taken {
    /// Take one command or script. It ends for itself: a quote that it leaves
    /// open reaches no other one.
    fn put(&mut self, language: Language, mut script: Vec<(usize, String)>) {
        if language == Language::Shell {
            take_from_a_shell(&mut script);
            let open = left_open(script.iter().map(|(_, text)| text.as_str()));
            if let (Some(quote), Some((_, last))) = (open, script.last_mut()) {
                last.push(quote);
            }
        }
        let lines = self.0.entry(language).or_default();
        for (line, text) in script {
            if text.trim().is_empty() {
                continue;
            }
            let place = lines.entry(line).or_default();
            if !place.is_empty() {
                place.push_str(" ; ");
            }
            place.push_str(&text);
        }
    }

    /// The same for a text of several lines.
    fn put_text(&mut self, language: Language, first: usize, text: &str) {
        let script = text.split('\n').enumerate();
        let script = script.map(|(n, line)| (first.saturating_add(n), line.to_string()));
        self.put(language, script.collect());
    }

    fn texts(self) -> Vec<(Language, Vec<u8>)> {
        self.0
            .into_iter()
            .filter(|(_, lines)| !lines.is_empty())
            .map(|(language, lines)| {
                let mut text = Vec::new();
                let mut at = 0;
                for (line, words) in lines {
                    text.resize(text.len().saturating_add(line.saturating_sub(at)), b'\n');
                    at = line;
                    text.extend(words.bytes().map(|c| if c == b'\n' { b' ' } else { c }));
                }
                (language, text)
            })
            .collect()
    }
}

/// The first word of a text, and what stands behind it.
fn first_word(text: &str) -> (&str, &str) {
    let text = text.trim_start();
    let end = text.find(char::is_whitespace).unwrap_or(text.len());
    let (word, rest) = text.split_at(end);
    (word, rest.trim_start())
}

fn is_shell(program: &str) -> bool {
    let name = program.rsplit('/').next().unwrap_or(program);
    matches!(name, "sh" | "bash" | "ash" | "dash" | "ksh" | "zsh")
}

/// `sh -c 'a | b'`: leave the commands in the text, also where that goes over
/// several lines with a backslash at the end of each.
fn take_from_a_shell(script: &mut [(usize, String)]) {
    let Some(((_, first), others)) = script.split_first_mut() else {
        return;
    };
    let (program, rest) = first_word(first);
    let (option, rest) = first_word(rest);
    if !is_shell(program) || !option.starts_with('-') || !option.ends_with('c') {
        return;
    }
    let lines = others.len();
    let before = others.iter().take(lines.saturating_sub(1));
    let one =
        lines == 0 || goes_on(first) && before.map(|(_, text)| text).all(|text| goes_on(text));
    let Some(quote) = rest
        .chars()
        .next()
        .filter(|c| one && matches!(c, '"' | '\''))
    else {
        return;
    };
    let mut inner = rest.get(1..).unwrap_or("").to_string();
    // The quote that ends the text is the last one of the command.
    let last = others.last_mut().map_or(&mut inner, |(_, last)| last);
    let Some(end) = last.rfind(quote) else {
        return;
    };
    last.truncate(end);
    *first = inner;
    if quote == '"' {
        for (_, text) in script {
            if text.contains('\\') {
                *text = text.replace("\\\"", "\"");
            }
        }
    }
}

/// The quote that a script leaves open. The text of a here-document holds
/// none.
fn left_open<'a>(lines: impl Iterator<Item = &'a str>) -> Option<char> {
    let mut open = None;
    let mut ends: Vec<(String, bool)> = Vec::new();
    for line in lines {
        if let Some((name, tabs)) = ends.first() {
            let text = if *tabs {
                line.trim_start_matches('\t')
            } else {
                line
            };
            if text == name {
                ends.remove(0);
            }
            continue;
        }
        if open.is_none() && line.contains("<<") {
            here_documents(line, &mut ends);
        }
        let mut before = ' ';
        let mut chars = line.chars();
        while let Some(c) = chars.next() {
            match (open, c) {
                (None, '#') if before.is_whitespace() => break,
                (None | Some('"'), '\\') => {
                    chars.next();
                }
                (None, '"' | '\'') => open = Some(c),
                (Some(quote), c) if c == quote => open = None,
                _ => {}
            }
            before = c;
        }
    }
    open
}

/// A command given as a list of words, as one line for the shell.
fn line_of_words(words: &[String]) -> String {
    let shell = words.first().is_some_and(|word| is_shell(word));
    let mut script = false;
    let mut line = String::new();
    for word in words {
        line.push(' ');
        let simple = !word.is_empty()
            && word
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "-_./:=,+@%".contains(c));
        if script {
            // `["sh", "-c", "a | b"]`
            line.push_str("; ");
            line.push_str(&word.replace('\n', " ; "));
        } else if simple {
            line.push_str(word);
        } else {
            line.push('\'');
            line.push_str(&word.replace(['\'', '\n'], " "));
            line.push('\'');
        }
        script = shell && word.starts_with('-') && word.ends_with('c');
    }
    line
}

// ---- Dockerfile

/// The here-documents that a command announces (`<<EOF`): the word that ends
/// each, and whether tabs may stand in front of it. Gives the command without
/// them.
fn here_documents(text: &str, ends: &mut Vec<(String, bool)>) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find("<<") {
        let (before, behind) = rest.split_at(at);
        out.push_str(before);
        let behind = behind.get(2..).unwrap_or("");
        let (tabs, word) = match behind.strip_prefix('-') {
            Some(word) => (true, word),
            None => (false, behind),
        };
        let quoted = word.strip_prefix(['"', '\'']);
        let word = quoted.unwrap_or(word);
        let end = word
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(word.len());
        let (name, after) = word.split_at(end);
        let apart = before.is_empty()
            || before.ends_with(|c: char| c.is_whitespace() || c.is_ascii_digit());
        if !apart
            || name.is_empty()
            || name.starts_with(|c: char| c.is_ascii_digit())
            || ends.len() >= MOST_DOCUMENTS
        {
            out.push_str("<<");
            rest = behind;
            continue;
        }
        ends.push((name.to_string(), tabs));
        rest = match quoted {
            Some(_) => after.strip_prefix(['"', '\'']).unwrap_or(after),
            None => after,
        };
    }
    out.push_str(rest);
    out
}

fn of_dockerfile(lines: &[&str], taken: &mut Taken) {
    let mut escape = '\\';
    let mut shell = Language::Shell;
    let mut directives = true;
    let mut searches = 0;
    let mut at = 0;
    while let Some(line) = lines.get(at) {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            let directive = line.trim_start_matches('#').split_once('=');
            if let Some((name, value)) = directive.filter(|_| directives) {
                if name.trim().eq_ignore_ascii_case("escape") && value.trim() == "`" {
                    escape = '`';
                }
            }
            at += 1;
            continue;
        }
        directives = false;
        // The lines of one instruction: the number, the text, and whether it
        // goes on. A comment or an empty line between them is left out.
        let mut parts: Vec<(usize, &str, bool)> = Vec::new();
        while let Some(part) = lines.get(at) {
            let text = part.trim();
            at += 1;
            if !parts.is_empty() && (text.is_empty() || text.starts_with('#')) {
                parts.push((at - 1, "", true));
                continue;
            }
            let more = text
                .strip_suffix(escape)
                .filter(|rest| !rest.ends_with(escape));
            parts.push((at - 1, more.unwrap_or(text), more.is_some()));
            if more.is_none() {
                break;
            }
        }
        let Some((number, whole, _)) = parts.first().copied() else {
            continue;
        };
        let (mut word, mut rest) = first_word(whole);
        if word.eq_ignore_ascii_case("onbuild") {
            (word, rest) = first_word(rest);
        }
        if let Some((_, text, _)) = parts.first_mut() {
            *text = rest;
        }
        let word = word.to_ascii_uppercase();
        if word == "SHELL" {
            let program = rest.to_ascii_lowercase();
            let powershell = program.contains("powershell") || program.contains("pwsh");
            shell = if powershell {
                Language::PowerShell
            } else {
                Language::Shell
            };
        }
        let mut ends = Vec::new();
        // `HEALTHCHECK --interval=5m CMD curl ...`
        let mut waits = word == "HEALTHCHECK";
        let mut options = true;
        let mut command: Vec<(usize, String)> = Vec::new();
        let mut joined = String::new();
        for (n, text, more) in &parts {
            let mut text = *text;
            while options {
                let (word, rest) = first_word(text);
                if word.starts_with("--") {
                    text = rest;
                } else if waits && word.eq_ignore_ascii_case("cmd") {
                    waits = false;
                    text = rest;
                } else {
                    options = word.is_empty();
                    break;
                }
            }
            let mut text = if matches!(word.as_str(), "RUN" | "COPY" | "ADD") {
                here_documents(text, &mut ends)
            } else {
                text.to_string()
            };
            joined.push_str(&text);
            joined.push(' ');
            if *more {
                text.push_str(if shell == Language::PowerShell {
                    " `"
                } else {
                    " \\"
                });
            }
            command.push((*n, text));
        }
        // What stands behind the instruction up to the word that ends it.
        let mut bodies = Vec::new();
        for (name, tabs) in &ends {
            let is_end = |line: &&str| {
                let line = if *tabs {
                    line.trim_start_matches('\t')
                } else {
                    line
                };
                line == name
            };
            let rest = lines.get(at..).filter(|_| searches < MOST_SEARCHES);
            let Some(end) = rest.and_then(|rest| rest.iter().position(is_end)) else {
                searches += 1;
                break;
            };
            bodies.push(at..at + end);
            at += end + 1;
        }
        let runs = !waits && matches!(word.as_str(), "RUN" | "CMD" | "ENTRYPOINT" | "HEALTHCHECK");
        let joined = joined.trim();
        // `RUN <<EOF` and `RUN bash -e <<EOF`: the text is a script.
        let (program, given) = first_word(joined);
        let runs_text = program.is_empty()
            || (is_shell(program) && given.split_whitespace().all(|word| word.starts_with('-')));
        let mut keys = Vec::new();
        for body in bodies {
            let script = lines.get(body.clone()).unwrap_or_default();
            let first = script.first().map_or("", |line| line.trim_start());
            let named = program_of_first_line(first.as_bytes());
            if runs && runs_text && named.is_none_or(is_shell) {
                let script = body.zip(script.iter().map(|line| (*line).to_string()));
                taken.put(shell, script.collect());
            } else {
                keys.extend(gpg::parameters_as_a_script(body.start, script));
            }
        }
        let words = joined
            .starts_with('[')
            .then(|| serde_json::from_str::<Vec<String>>(joined).ok())
            .flatten();
        match words {
            _ if !runs => {}
            Some(words) => taken.put(Language::Shell, vec![(number, line_of_words(&words))]),
            None => taken.put(shell, command),
        }
        // Behind the command, which may stand on the same line.
        for script in keys {
            taken.put(Language::Shell, script);
        }
    }
}

// ---- makefile

/// Whether a line goes on behind a backslash at its end.
fn goes_on(line: &str) -> bool {
    line.bytes().rev().take_while(|c| *c == b'\\').count() % 2 == 1
}

/// The place behind the last line of what begins at `from`.
fn end_of_line(lines: &[&str], from: usize) -> usize {
    let mut at = from;
    while lines.get(at).is_some_and(|line| goes_on(line)) {
        at += 1;
    }
    at.saturating_add(1).min(lines.len())
}

/// How many variables deep a value is followed, and how long it may get.
const MOST_VALUES: u32 = 32;
const LONGEST_VALUE: usize = 1_000;

/// The variables of a makefile.
#[derive(Default)]
struct MakeValues {
    /// Those that are set, each with its text where it is set once, for the
    /// whole file and under no condition
    set: BTreeMap<String, Option<String>>,
    /// What a recipe gets for them
    known: RefCell<HashMap<String, Option<String>>>,
}

/// The name of a variable, when a text is one and nothing else.
fn variable(text: &str) -> Option<&str> {
    let name = text.trim();
    let fits = name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'));
    fits.then_some(name)
}

impl MakeValues {
    /// Reads the lines `NAME = value`, `NAME := value` and their like.
    fn of(lines: &[&str]) -> Self {
        let mut values = Self::default();
        let (mut conditions, mut defines) = (0usize, false);
        let mut at = 0;
        while let Some(first) = lines.get(at) {
            let from = at;
            at = end_of_line(lines, from);
            let (word, rest) = first_word(first);
            match word {
                "endef" => defines = false,
                "ifeq" | "ifneq" | "ifdef" | "ifndef" => conditions += 1,
                "endif" => conditions = conditions.saturating_sub(1),
                _ => {}
            }
            if defines || first.starts_with(['\t', '#']) {
                continue;
            }
            if word == "define" {
                defines = true;
                values.add(rest.split(['=', ':', ' ', '+', '?']).next(), None);
                continue;
            }
            let logical: Vec<&str> = lines
                .get(from..at)
                .unwrap_or_default()
                .iter()
                .map(|line| line.trim_end_matches('\\').trim())
                .collect();
            let text = logical.join(" ");
            let mut text = text.as_str();
            while let ("export" | "override", rest) = first_word(text) {
                text = rest;
            }
            let Some((name, value)) = text.split_once('=') else {
                continue;
            };
            let plain = name.trim_end_matches(':');
            if let Some(name) = variable(plain) {
                let value = value.split('#').next().unwrap_or("").trim();
                let fits = conditions == 0 && value.len() <= LONGEST_VALUE;
                values.add(Some(name), fits.then(|| value.to_string()));
            } else {
                // `NAME ?= value`, `NAME += value`, and `target: NAME = value`:
                // it can have another value too.
                let name = plain.trim_end_matches([':', '?', '+', '!']);
                values.add(name.rsplit(':').next(), None);
            }
        }
        values
    }

    fn add(&mut self, name: Option<&str>, value: Option<String>) {
        if let Some(name) = name.and_then(variable) {
            let once = !self.set.contains_key(name);
            self.set.insert(name.to_string(), value.filter(|_| once));
        }
    }

    /// The text that a recipe gets for a variable.
    fn value(&self, name: &str, depth: u32) -> Option<String> {
        if let Some(known) = self.known.borrow().get(name) {
            return known.clone();
        }
        let text = self.set.get(name)?.as_ref()?;
        if depth >= MOST_VALUES {
            return None;
        }
        // One that names itself has no value.
        let mut known = self.known.borrow_mut();
        known.insert(name.to_string(), None);
        drop(known);
        let value = self.expanded(text, depth + 1);
        let mut known = self.known.borrow_mut();
        known.insert(name.to_string(), value.clone());
        value
    }

    fn expanded(&self, text: &str, depth: u32) -> Option<String> {
        let mut out = String::new();
        let mut rest = text;
        while let Some((before, behind)) = rest.split_once('$') {
            out.push_str(before);
            if let Some(behind) = behind.strip_prefix('$') {
                out.push('$');
                rest = behind;
                continue;
            }
            let (inner, behind) = match behind.strip_prefix('(') {
                Some(inner) => inner.split_once(')')?,
                None => behind.strip_prefix('{')?.split_once('}')?,
            };
            out.push_str(&self.value(variable(inner)?, depth)?);
            if out.len() > LONGEST_VALUE {
                return None;
            }
            rest = behind;
        }
        out.push_str(rest);
        Some(out)
    }
}

/// A text of a makefile with the brackets in it that belong together.
struct Make<'a> {
    text: &'a str,
    values: &'a MakeValues,
    closes: HashMap<usize, usize>,
}

impl<'a> Make<'a> {
    fn new(text: &'a str, values: &'a MakeValues) -> Self {
        let mut open: Vec<(usize, u8)> = Vec::new();
        let mut closes = HashMap::new();
        for (at, c) in text.bytes().enumerate() {
            match c {
                b'(' | b'{' => open.push((at, c)),
                b')' | b'}' => {
                    let wanted = if c == b')' { b'(' } else { b'{' };
                    if open.last().is_some_and(|(_, c)| *c == wanted) {
                        if let Some((from, _)) = open.pop() {
                            closes.insert(from, at);
                        }
                    }
                }
                _ => {}
            }
        }
        Self {
            text,
            values,
            closes,
        }
    }

    /// The end of the bracket behind a dollar sign.
    fn end(&self, dollar: usize, limit: usize) -> Option<usize> {
        let end = self.closes.get(&(dollar + 1)).copied();
        end.filter(|end| *end < limit)
    }

    /// A part of it as the shell gets it: `$$` is one sign, `$(shell a b)` a
    /// command, a variable its value, or else a variable of the shell that
    /// nobody sets, and any other reference a word.
    /// With `only_shell` nothing is kept but the commands of `$(shell ...)`.
    fn part(&self, range: Range<usize>, only_shell: bool, depth: u32, out: &mut String) {
        let keep = |text: &str, out: &mut String| {
            if only_shell {
                out.extend(text.chars().filter(|c| *c == '\n'));
            } else {
                out.push_str(text);
            }
        };
        let mut at = range.start;
        while let Some(rest) = self.text.get(at..range.end).filter(|rest| !rest.is_empty()) {
            let Some(dollar) = rest.find('$') else {
                keep(rest, out);
                return;
            };
            keep(rest.get(..dollar).unwrap_or(""), out);
            at += dollar;
            let next = rest.get(dollar + 1..).and_then(|rest| rest.chars().next());
            let Some(next) = next else {
                return;
            };
            if next == '$' {
                keep("$", out);
                at += 2;
                continue;
            }
            let end = matches!(next, '(' | '{')
                .then(|| self.end(at, range.end))
                .flatten();
            let Some(end) = end else {
                // `$@`, `$<`, or a bracket that nothing closes.
                keep("x", out);
                at += 1 + next.len_utf8();
                continue;
            };
            let inner = self.text.get(at + 2..end).unwrap_or("");
            let (word, command) = first_word(inner);
            if word == "shell" && depth < DEEPEST {
                out.push_str(" $(");
                self.part(end - command.len()..end, false, depth + 1, out);
                out.push_str(") ");
            } else if only_shell && depth < DEEPEST {
                self.part(at + 2..end, true, depth + 1, out);
            } else {
                match variable(inner).filter(|_| !only_shell) {
                    Some(name) => match self.values.value(name, 0) {
                        Some(value) => out.push_str(&value),
                        None => {
                            out.push_str("${make_");
                            out.push_str(&name.replace(['-', '.'], "_"));
                            out.push('}');
                        }
                    },
                    None => keep("x", out),
                }
                for _ in inner.bytes().filter(|c| *c == b'\n') {
                    out.push_str(if only_shell { "\n" } else { "\\\n" });
                }
            }
            at = end + 1;
        }
    }

    fn whole(&self, range: Range<usize>, only_shell: bool) -> String {
        let mut out = String::new();
        self.part(range, only_shell, 0, &mut out);
        out
    }
}

/// What a line of a makefile is that belongs to no recipe.
enum Statement {
    /// A rule, with the place of a command behind a semicolon
    Rule(Option<usize>),
    /// `NAME != command`, with the place of the command
    Command(usize),
    Other,
}

fn statement(make: &Make<'_>) -> Statement {
    let bytes = make.text.as_bytes();
    let mut rule = false;
    let mut at = 0;
    while let Some(c) = bytes.get(at) {
        match c {
            b'$' => {
                // Over a reference, whose text holds signs of its own.
                at = make.end(at, bytes.len()).unwrap_or(at + 1);
            }
            b'#' => break,
            b';' if rule => return Statement::Rule(Some(at + 1)),
            b'=' if rule => return Statement::Rule(None),
            b'=' => {
                let shell = at.checked_sub(1).and_then(|at| bytes.get(at)) == Some(&b'!');
                return if shell {
                    Statement::Command(at + 1)
                } else {
                    Statement::Other
                };
            }
            b':' if !rule => {
                let behind = bytes.get(at..).unwrap_or_default();
                let sign = behind.iter().take_while(|c| **c == b':').count();
                if behind.get(sign) == Some(&b'=') {
                    return Statement::Other;
                }
                rule = true;
            }
            _ => {}
        }
        at += 1;
    }
    if rule {
        Statement::Rule(None)
    } else {
        Statement::Other
    }
}

fn of_makefile(lines: &[&str], taken: &mut Taken) {
    let values = MakeValues::of(lines);
    let mut mark = '\t';
    let (mut in_rule, mut defines) = (false, false);
    let mut at = 0;
    while let Some(line) = lines.get(at) {
        let from = at;
        at = end_of_line(lines, from);
        let logical = lines.get(from..at).unwrap_or_default();
        let (word, rest) = first_word(line);
        // The lines of a recipe that has a name need no tab.
        if in_rule && line.starts_with(mark) || defines && word != "endef" {
            let text: Vec<&str> = logical
                .iter()
                .map(|line| line.strip_prefix(mark).unwrap_or(line))
                .collect();
            let text = text.join("\n");
            // `@`, `-` and `+` are for make.
            let text = text.trim_start_matches(['@', '-', '+', ' ', '\t']);
            let command = Make::new(text, &values).whole(0..text.len(), false);
            taken.put_text(Language::Shell, from, &command);
            continue;
        }
        match word {
            "" => continue,
            "define" => defines = true,
            "endef" => defines = false,
            "override" if first_word(rest).0 == "define" => defines = true,
            _ => {}
        }
        if word.starts_with('#') || defines || word == "endef" {
            continue;
        }
        if line.starts_with(".RECIPEPREFIX") {
            let value = line.split_once('=').map_or("", |(_, value)| value.trim());
            mark = value.chars().next().unwrap_or('\t');
            continue;
        }
        let text = logical.join("\n");
        let make = Make::new(&text, &values);
        let mut calls = text.len();
        let condition = matches!(
            word,
            "ifeq" | "ifneq" | "ifdef" | "ifndef" | "else" | "endif"
        );
        if !condition {
            let command = match statement(&make) {
                Statement::Rule(command) => {
                    in_rule = true;
                    command
                }
                Statement::Command(place) => {
                    in_rule = false;
                    Some(place)
                }
                Statement::Other => {
                    in_rule = false;
                    None
                }
            };
            if let Some(place) = command {
                // `a: b ; @command`
                let behind = text.get(place..).unwrap_or("");
                let own = behind.trim_start_matches(['@', '-', '+', ' ', '\t']);
                let place = text.len() - own.len();
                let above = text.get(..place).unwrap_or("").matches('\n').count();
                let command = make.whole(place..text.len(), false);
                taken.put_text(Language::Shell, from.saturating_add(above), &command);
                calls = place;
            }
        }
        // `SUM := $(shell md5sum a)`
        if text.contains("shell") {
            let commands = make.whole(0..calls, true);
            taken.put_text(Language::Shell, from, &commands);
        }
    }
}

// ---- pipelines in YAML

/// The keys whose text is a script.
const SCRIPTS: &[&str] = &["run", "script", "before_script", "after_script"];

/// The first column of a line behind its blanks and the signs of a list
/// (`- `), the text there, and the column of the first such sign.
fn content(line: &str) -> (usize, &str, Option<usize>) {
    let mut text = line.trim_start_matches(' ');
    let mut column = line.len() - text.len();
    let mut item = None;
    while let Some(rest) = text
        .strip_prefix('-')
        .filter(|rest| rest.is_empty() || rest.starts_with(' '))
    {
        item = item.or(Some(column));
        let next = rest.trim_start_matches(' ');
        column += text.len() - next.len();
        text = next;
    }
    (column, text.trim_end(), item)
}

/// A key and its value (`run: make`).
fn key_and_value(text: &str) -> Option<(&str, &str)> {
    let (key, value) = text.split_once(':')?;
    let fits = !key.is_empty()
        && key
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.' | b'"' | b'\''));
    (fits && (value.is_empty() || value.starts_with([' ', '\t'])))
        .then(|| (key.trim_matches(['"', '\'']), value.trim()))
}

/// The place behind the lines that belong to a value: the empty ones and those
/// that stand further in than its key or its sign of a list.
fn end_of_value(lines: &[&str], at: usize, parent: usize) -> usize {
    let mut end = at + 1;
    while let Some(line) = lines.get(end) {
        let text = line.trim_start_matches(' ');
        if !text.trim().is_empty() && line.len() - text.len() <= parent {
            break;
        }
        end += 1;
    }
    end
}

/// The language of a step of GitHub Actions by its key `shell`, which stands
/// in the same column as `run`.
fn shell_of_step(lines: &[&str], at: usize, end: usize, column: usize) -> Language {
    let shell = |line: &str| {
        let (_, value) = key_and_value(content(line).1).filter(|(key, _)| *key == "shell")?;
        let value = value.trim_matches(['"', '\'']);
        match first_word(value).0 {
            "powershell" => Some(Language::PowerShell),
            _ => Language::of_first_line(format!("#!{value}\n").as_bytes()),
        }
    };
    let mut found = None;
    for line in lines
        .get(end..)
        .unwrap_or_default()
        .iter()
        .take(MOST_OF_STEP)
    {
        let (place, text, item) = content(line);
        if text.is_empty() || text.starts_with('#') || place > column {
            continue;
        }
        if place < column || item.is_some() {
            break;
        }
        found = found.or_else(|| shell(line));
    }
    let first = lines.get(at).is_some_and(|line| content(line).2.is_some());
    let before = lines.get(..at).filter(|_| !first).unwrap_or_default();
    for line in before.iter().rev().take(MOST_OF_STEP) {
        let (place, text, item) = content(line);
        if text.is_empty() || text.starts_with('#') || place > column {
            continue;
        }
        if place < column {
            break;
        }
        found = found.or_else(|| shell(line));
        if item.is_some() {
            break;
        }
    }
    found.unwrap_or(Language::Shell)
}

/// `${{ secrets.KEY }}` of GitHub Actions as a word: its value is not known.
fn without_expressions(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some((before, behind)) = rest.split_once("${{") {
        let Some((_, after)) = behind.split_once("}}") else {
            break;
        };
        out.push_str(before);
        out.push('x');
        rest = after;
    }
    out.push_str(rest);
    out
}

/// A text in quotes, up to its end or, where that stands on another line, all
/// of it. `true` when the end was found.
fn in_quotes(text: &str, quote: char, out: &mut String) -> bool {
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' if quote == '"' => match chars.next() {
                Some('n') => out.push_str(" ; "),
                Some('t') => out.push(' '),
                Some(c) => out.push(c),
                // The line goes on.
                None => {}
            },
            c if c == quote => {
                if quote == '\'' && chars.peek() == Some(&'\'') {
                    chars.next();
                    out.push('\'');
                } else {
                    return true;
                }
            }
            c => out.push(c),
        }
    }
    false
}

/// The script that a value holds, line by line. `end` stands behind its last
/// line.
fn script_of_value(lines: &[&str], at: usize, end: usize, value: &str) -> Vec<(usize, String)> {
    let mut value = value;
    // An anchor or a type in front of it.
    while value.starts_with(['&', '!']) && !value.starts_with("!reference") {
        value = first_word(value).1;
    }
    let mut script = Vec::new();
    let depth = |line: &str| line.len() - line.trim_start_matches(' ').len();
    let rows = lines.get(at + 1..end).unwrap_or_default();
    // How far the whole text stands in: a here-document in it ends with a
    // word in the first column.
    let base = rows
        .iter()
        .filter(|line| !line.trim().is_empty())
        .map(|line| depth(line))
        .min()
        .unwrap_or(0);
    let below = || {
        rows.iter()
            .enumerate()
            .map(|(n, line)| (at + 1 + n, line.get(base..).unwrap_or("")))
    };
    match value.chars().next() {
        Some('|') => script.extend(below().map(|(n, line)| (n, line.to_string()))),
        // The lines of a folded text are one line, but for those that stand
        // further in and those behind an empty one.
        Some('>') => {
            let texts: Vec<(usize, &str)> = below().collect();
            for (place, (n, line)) in texts.iter().enumerate() {
                let n = *n;
                let joined = texts.get(place + 1).is_some_and(|(_, next)| {
                    !next.trim().is_empty() && !line.trim().is_empty() && depth(next) == depth(line)
                });
                let more = if joined { " \\" } else { "" };
                script.push((n, format!("{line}{more}")));
            }
        }
        Some(quote @ ('"' | '\'')) => {
            let mut text = String::new();
            let mut done = in_quotes(value.get(1..).unwrap_or(""), quote, &mut text);
            script.push((at, text));
            for (n, line) in below() {
                if done {
                    break;
                }
                if let Some((_, before)) = script.last_mut() {
                    before.push_str(" \\");
                }
                let mut text = String::new();
                done = in_quotes(line.trim(), quote, &mut text);
                script.push((n, text));
            }
        }
        // `script: [make, "make test"]`
        Some('[') => {
            let mut all = value.get(1..).unwrap_or("").to_string();
            for (_, line) in below() {
                all.push(' ');
                all.push_str(line.trim());
            }
            let mut line = String::new();
            let mut rest = all.trim();
            while !rest.is_empty() && !rest.starts_with(']') {
                match rest.chars().next() {
                    Some(quote @ ('"' | '\'')) => {
                        let text = rest.get(1..).unwrap_or("");
                        let closed = in_quotes(text, quote, &mut line);
                        // Behind the quote that ends it.
                        let mut escaped = false;
                        let end = text.find(|c: char| {
                            let ends = c == quote && !escaped;
                            escaped = c == '\\' && quote == '"' && !escaped;
                            ends
                        });
                        let behind = end.filter(|_| closed).and_then(|end| text.get(end + 1..));
                        rest = behind.unwrap_or("").trim_start();
                    }
                    _ => {
                        let end = rest.find([',', ']']).unwrap_or(rest.len());
                        line.push_str(rest.get(..end).unwrap_or(""));
                        rest = rest.get(end..).unwrap_or("");
                    }
                }
                line.push_str(" ; ");
                rest = rest.trim_start_matches([',', ' ']);
            }
            script.push((at, line));
        }
        // `*name` and `!reference [.a, script]` stand for another place.
        Some('*' | '!' | '{' | '#') | None => {}
        // A plain text goes on where the next lines stand further in.
        Some(_) => {
            script.push((at, value.to_string()));
            for (n, line) in below().filter(|(_, line)| !line.trim().is_empty()) {
                if let Some((_, before)) = script.last_mut() {
                    before.push_str(" \\");
                }
                script.push((n, line.trim().to_string()));
            }
        }
    }
    for (_, text) in &mut script {
        if text.contains("${{") {
            *text = without_expressions(text);
        }
    }
    script
}

fn of_pipeline(lines: &[&str], taken: &mut Taken) {
    // The column of a key whose list of scripts is open.
    let mut list: Option<usize> = None;
    let mut at = 0;
    while let Some(line) = lines.get(at) {
        let (column, text, item) = content(line);
        if text.is_empty() || text.starts_with('#') {
            at += 1;
            continue;
        }
        if let (Some(key), Some(sign)) = (list, item) {
            if sign >= key {
                let end = end_of_value(lines, at, sign);
                let script = script_of_value(lines, at, end, text);
                taken.put(Language::Shell, script);
                at = end;
                continue;
            }
        }
        list = None;
        let Some((key, value)) = key_and_value(text) else {
            at += 1;
            continue;
        };
        if !SCRIPTS.contains(&key) {
            // A text of another key is no part of the pipeline.
            let block = value.starts_with(['|', '>']);
            at = if block {
                end_of_value(lines, at, column)
            } else {
                at + 1
            };
            continue;
        }
        if value.is_empty() || value.starts_with('#') {
            list = Some(column);
            at += 1;
            continue;
        }
        let end = end_of_value(lines, at, column);
        let language = if key == "run" {
            shell_of_step(lines, at, end, column)
        } else {
            Language::Shell
        };
        taken.put(language, script_of_value(lines, at, end, value));
        at = end;
    }
}

// ---- systemd and cron

fn of_unit(lines: &[&str], taken: &mut Taken) {
    let mut at = 0;
    while let Some(line) = lines.get(at) {
        let from = at;
        at = end_of_line(lines, from);
        let Some((name, value)) = line.trim_start().split_once('=') else {
            continue;
        };
        if !matches!(
            name.trim_end(),
            "ExecCondition"
                | "ExecStartPre"
                | "ExecStart"
                | "ExecStartPost"
                | "ExecReload"
                | "ExecStop"
                | "ExecStopPost"
        ) {
            continue;
        }
        // The signs in front of the program are for systemd.
        let value = value
            .trim_start()
            .trim_start_matches(['@', '-', ':', '+', '!']);
        let mut script = vec![(from, value.to_string())];
        for n in from + 1..at {
            let line = lines.get(n).map_or("", |line| line.trim());
            let comment = line.starts_with(['#', ';']);
            script.push((n, if comment { "\\" } else { line }.to_string()));
        }
        taken.put(Language::Shell, script);
    }
}

/// The users that a line of a crontab for the whole system names most often.
/// The crontab of one user has no such field.
const USERS: &[&str] = &[
    "root", "nobody", "daemon", "www-data", "apache", "nginx", "postgres", "mysql",
];

fn of_crontab(place: &str, lines: &[&str], taken: &mut Taken) {
    let path = place.to_ascii_lowercase();
    let of_the_system = path.contains("cron.d/") || path.ends_with("etc/crontab");
    let is_time = |word: &str| {
        !word.is_empty()
            && word
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '*' | ',' | '-' | '/' | '~'))
    };
    for (n, line) in lines.iter().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // Five fields for the time, or one word (`@daily`).
        let fields = if line.starts_with('@') { 1 } else { 5 };
        let mut rest = line;
        let timed = (0..fields).all(|_| {
            let (word, behind) = first_word(rest);
            rest = behind;
            fields == 1 || is_time(word)
        });
        if !timed {
            continue;
        }
        let (user, behind) = first_word(rest);
        let command = if of_the_system || USERS.contains(&user) {
            behind
        } else {
            rest
        };
        // What stands behind a percent sign is the input of the command.
        let mut before = ' ';
        let end = command.find(|c: char| {
            let ends = c == '%' && before != '\\';
            before = c;
            ends
        });
        let command = command.get(..end.unwrap_or(command.len())).unwrap_or("");
        taken.put(Language::Shell, vec![(n, command.to_string())]);
    }
}

// ---- texts in a program: Jenkinsfile (Groovy) and Vagrantfile (Ruby)

/// Texts of a program that a shell gets: `sh 'make'`, `sh(script: "make")` in
/// a Jenkinsfile, `inline: "make"` and the here-documents of a Vagrantfile.
struct Texts<'a> {
    text: &'a str,
    at: usize,
    line: usize,
    /// Texts over several lines whose end was not found
    endless: usize,
}

impl<'a> Texts<'a> {
    fn rest(&self) -> &'a str {
        self.text.get(self.at..).unwrap_or("")
    }

    /// Go on by some bytes, and count the lines among them.
    fn go(&mut self, by: usize) -> &'a str {
        let gone = self.rest().get(..by).unwrap_or(self.rest());
        self.at += gone.len().max(1);
        self.line += gone.matches('\n').count();
        gone
    }

    /// A text in quotes from here on, without them, and whether it has an end.
    fn quoted(&mut self) -> Option<&'a str> {
        let rest = self.rest();
        let quote = ["'''", "\"\"\"", "'", "\""]
            .into_iter()
            .filter(|quote| quote.len() == 1 || self.endless < MOST_SEARCHES)
            .find(|quote| rest.starts_with(quote))?;
        let one_line = quote.len() == 1;
        let bytes = rest.as_bytes();
        let mut end = quote.len();
        loop {
            match bytes.get(end) {
                None => {
                    self.endless += usize::from(!one_line);
                    return None;
                }
                Some(b'\\') => end += 2,
                Some(b'\n') if one_line => return None,
                Some(_)
                    if bytes
                        .get(end..)
                        .is_some_and(|b| b.starts_with(quote.as_bytes())) =>
                {
                    return rest.get(quote.len()..end);
                }
                Some(_) => end += 1,
            }
        }
    }
}

fn of_texts(text: &str, groovy: bool, taken: &mut Taken) {
    let mut texts = Texts {
        text,
        at: 0,
        line: 0,
        endless: 0,
    };
    // The language of the text that stands next, when a shell gets it.
    let mut next: Option<Language> = None;
    // The last step that runs a command (`sh(returnStdout: true, script: `).
    let mut step: Option<Language> = None;
    let mut searches = 0;
    while let Some(c) = texts.rest().chars().next() {
        let rest = texts.rest();
        let comment = if groovy {
            rest.starts_with("//")
        } else {
            c == '#'
        };
        if comment {
            texts.go(rest.find('\n').unwrap_or(rest.len()));
            continue;
        }
        if groovy && rest.starts_with("/*") {
            texts.go(rest.find("*/").map_or(rest.len(), |end| end + 2));
            continue;
        }
        if matches!(c, '"' | '\'') {
            let line = texts.line;
            let Some(inner) = texts.quoted() else {
                texts.go(1);
                next = None;
                continue;
            };
            let quotes = if rest.starts_with("'''") || rest.starts_with("\"\"\"") {
                3
            } else {
                1
            };
            if let Some(language) = next.take() {
                let mut plain = String::with_capacity(inner.len());
                let mut chars = inner.chars();
                while let Some(c) = chars.next() {
                    match c {
                        '\\' => match chars.next() {
                            Some('n') => plain.push_str(" ; "),
                            Some('\n') => plain.push_str("\\\n"),
                            Some(c) => plain.push(c),
                            None => {}
                        },
                        c => plain.push(c),
                    }
                }
                taken.put_text(language, line, &plain);
            }
            texts.go(inner.len() + 2 * quotes);
            continue;
        }
        if !groovy && rest.starts_with("<<") {
            // `<<-SCRIPT`, `<<~SHELL`: up to a line with this word alone.
            let word = rest.get(2..).unwrap_or("").trim_start_matches(['-', '~']);
            let word = word.trim_start_matches(['"', '\'']);
            let len = word
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(word.len());
            let name = word.get(..len).unwrap_or("");
            let starts = name.starts_with(|c: char| c.is_ascii_uppercase() || c == '_');
            if starts && searches < MOST_SEARCHES {
                let first = rest.find('\n').map_or(rest.len(), |end| end + 1);
                let body = rest.get(first..).unwrap_or("");
                let mut size = 0;
                let mut ends = false;
                for line in body.split_inclusive('\n') {
                    if line.trim() == name {
                        ends = true;
                        break;
                    }
                    size += line.len();
                }
                if ends {
                    let line = texts.line + 1;
                    let body = body.get(..size).unwrap_or("");
                    taken.put_text(Language::Shell, line, body.trim_end_matches('\n'));
                    texts.go(first + size);
                    next = None;
                    continue;
                }
                searches += 1;
            }
        }
        if c.is_ascii_alphabetic() || c == '_' || c == '$' {
            let len = rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '$')))
                .unwrap_or(rest.len());
            let word = texts.go(len);
            let behind = texts.rest().trim_start_matches([' ', '\t']);
            next = None;
            if groovy {
                let language = match word {
                    "sh" | "bat" => Some(Language::Shell),
                    "powershell" | "pwsh" => Some(Language::PowerShell),
                    _ => None,
                };
                if let Some(language) = language {
                    step = Some(language);
                    next = behind.starts_with(['(', '"', '\'']).then_some(language);
                } else if word == "script" && behind.starts_with(':') {
                    next = step;
                }
            } else if word == "inline" && (behind.starts_with(':') || behind.starts_with("=>")) {
                next = Some(Language::Shell);
            }
            continue;
        }
        if !(c.is_whitespace() || matches!(c, '(' | ':' | '=' | '>')) {
            next = None;
        }
        texts.go(c.len_utf8());
    }
}

#[cfg(test)]
mod tests;
