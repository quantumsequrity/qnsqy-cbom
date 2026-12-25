//! Narrow, file-specific policy readers. Raw values and identifiers stay in the input.
use super::{
    network::{self, Setting, DEFAULT},
    tlsconf::Version,
    Ctx,
};
use crate::parse::pem::find_ignoring_case;
use crate::{
    error::Result,
    fsio::FileView,
    model::{Asset, Found, ProtocolType},
};
use std::collections::BTreeSet;

mod braces;
pub(super) mod xml;

/// The name of a file without the endings of a copy, an example or a file
/// that a package left beside it: `slapd.conf` of `slapd.conf.rpmsave`.
fn own_name(name: &str) -> &str {
    let mut own = name.trim_end_matches('~');
    while let Some((before, ending)) = own.rsplit_once('.') {
        let copy = matches!(
            ending,
            "bak"
                | "backup"
                | "old"
                | "orig"
                | "save"
                | "dist"
                | "default"
                | "example"
                | "sample"
                | "template"
                | "rpmnew"
                | "rpmsave"
                | "dpkg-old"
                | "dpkg-new"
                | "dpkg-dist"
        );
        if !copy || before.is_empty() {
            break;
        }
        own = before;
    }
    own
}

/// Whether a file is a document or program code by its ending: a setting that
/// it shows is no setting of a program.
fn document(ext: &str) -> bool {
    matches!(
        ext,
        "md" | "markdown"
            | "rst"
            | "adoc"
            | "txt"
            | "html"
            | "htm"
            | "tex"
            | "texi"
            | "xfpt"
            | "pod"
            | "po"
            | "diff"
            | "patch"
            | "log"
            | "c"
            | "h"
            | "cc"
            | "cpp"
            | "py"
            | "rb"
            | "go"
            | "rs"
            | "js"
            | "ts"
            | "java"
            | "pl"
            | "pm"
            | "php"
    )
}

fn lines(data: &str) -> impl Iterator<Item = (u32, &str)> {
    data.lines()
        .enumerate()
        .map(|(i, l)| (u32::try_from(i + 1).unwrap_or(u32::MAX), l.trim()))
}

/// Whether a line of a properties file goes on in the next one: a backslash
/// ends it that is not the second one of a pair.
fn goes_on(line: &str) -> bool {
    line.bytes().rev().take_while(|b| *b == b'\\').count() % 2 == 1
}

/// A properties file with each setting as `name=value` on the line where it
/// begins, as `load` of `java.util.Properties` takes it: behind the name can
/// stand `=`, `:` or a blank, a value can go on in the next lines, and a
/// backslash can stand before a sign (`https\://`). Comments are left out, and
/// every line keeps its number.
fn properties(data: &str) -> String {
    let mut all = String::with_capacity(data.len());
    let mut lines = data.lines();
    while let Some(line) = lines.next() {
        let first = line.trim_start();
        if first.is_empty() || first.starts_with(['#', '!']) {
            all.push('\n');
            continue;
        }
        let mut whole = String::new();
        let mut part = first;
        let mut count = 1;
        while goes_on(part) {
            whole.push_str(part.get(..part.len() - 1).unwrap_or(""));
            count += 1;
            // The file can end behind the backslash.
            part = lines.next().unwrap_or("").trim_start();
        }
        whole.push_str(part);
        let mut escaped = false;
        let ends = |sign: char| {
            let ends = !escaped && (matches!(sign, '=' | ':') || sign.is_whitespace());
            escaped = sign == '\\' && !escaped;
            ends
        };
        let (name, rest) = whole.split_at(whole.find(ends).unwrap_or(whole.len()));
        let rest = rest.trim_start();
        let value = rest.strip_prefix(['=', ':']).unwrap_or(rest).trim_start();
        for (sign, escaped) in signs(name) {
            // One that would end the name keeps its backslash.
            if escaped && (matches!(sign, '=' | ':' | '\\') || sign.is_whitespace()) {
                all.push('\\');
            }
            all.push(sign);
        }
        all.push('=');
        all.extend(signs(value).map(|(sign, _)| sign));
        all.extend(std::iter::repeat_n('\n', count));
    }
    all
}

/// The signs of a name or a value of a properties file, each with whether a
/// backslash stood before it. A sign that ends a line is given as a blank.
fn signs(text: &str) -> impl Iterator<Item = (char, bool)> + '_ {
    let mut rest = text.chars();
    std::iter::from_fn(move || {
        let sign = rest.next()?;
        if sign != '\\' {
            return Some((sign, false));
        }
        let sign = rest.next().unwrap_or(' ');
        // `\u0026` is a sign by its number.
        let number = rest.as_str().get(..4).filter(|_| sign == 'u');
        let number = number.and_then(|digits| u32::from_str_radix(digits, 16).ok());
        let sign = match number.and_then(char::from_u32) {
            Some(other) => {
                rest = rest.as_str().get(4..).unwrap_or("").chars();
                if other.is_control() {
                    ' '
                } else {
                    other
                }
            }
            None if matches!(sign, 't' | 'n' | 'r' | 'f') => ' ',
            None => sign,
        };
        Some((sign, true))
    })
}

/// The settings of a properties file, as `properties` gives them, for a reader
/// of lists. A `#` starts no comment inside of a value: in
/// `TLSv1.3,#TLSv1.2,TLSv1.1`, which is what three joined lines give when the
/// second one is "commented out", the third item still counts. The item with
/// the `#` is no name of anything, and a `?` stands for it: Tomcat takes
/// `TLSv1.1 # old` for one name, which it does not know (`setProtocols` of
/// `SSLHostConfig.java`), so TLS 1.1 is not on. So it is for the
/// other sign of a comment, `!`, in a list of versions. In one of ciphers that
/// sign has a meaning (`!aNULL`).
fn properties_with_lists(data: &str) -> String {
    let all = properties(data);
    if !all.contains(['#', '!']) {
        return all;
    }
    let mut out = String::with_capacity(all.len());
    for line in all.split_inclusive('\n') {
        let (name, value) = line.split_once('=').unwrap_or((line, ""));
        let name = name.to_ascii_lowercase();
        let of_versions = name.contains("protocol");
        let is_list = of_versions || name.contains("cipher");
        let is_sign = |c: char| c == '#' || (c == '!' && of_versions);
        let Some(sign) = value.find(is_sign).filter(|_| is_list) else {
            out.push_str(line);
            continue;
        };
        // The words in front of the sign belong to the same item.
        let between = |c: char| c == ',' || c == if of_versions { '+' } else { ':' };
        let front = value.get(..sign).and_then(|front| front.rfind(between));
        let item = front.map_or(0, |at| at + 1);
        let (before, behind) = line.split_at(name.len() + 1 + item);
        out.push_str(before);
        out.push('?');
        for item in behind.split(',').skip(1) {
            out.push(',');
            // The words of a remark are no names either.
            let is_name = !item.contains(is_sign) && item.split_whitespace().count() < 2;
            out.push_str(if is_name { item.trim() } else { "?" });
        }
        if line.ends_with('\n') {
            out.push('\n');
        }
    }
    out
}

/// The text of a file that holds one of these words (in lower case). A file
/// without them has nothing for the reader, however it is written: nothing of
/// it is taken apart, and nothing is said to be left out.
fn text<'a>(
    view: &'a mut FileView,
    cx: &Ctx<'_>,
    words: &[&str],
    out: &mut Found,
) -> Result<Option<&'a str>> {
    // Without words the name of the file alone says what it is.
    if !words.is_empty() {
        let has = |data: &[u8], word: &str| find_ignoring_case(data, word.as_bytes()).is_some();
        match view.full(cx.limits.max_file_bytes)? {
            Some(data) if words.iter().any(|word| has(data, word)) => {}
            _ => return Ok(None),
        }
    }
    network::text(view, cx, words, out)
}

fn trim(v: &str) -> &str {
    v.trim()
        .trim_end_matches(';')
        .trim()
        .trim_matches(['\'', '"'])
}

fn off(v: &str) -> bool {
    ["false", "no", "off", "disabled", "disable", "0"]
        .iter()
        .any(|n| trim(v).eq_ignore_ascii_case(n))
}

/// Whether a name or a value of a file has to do with TLS, so that it must be
/// said when it is not read.
fn names_tls(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    ["ssl", "tls", "cipher", "encrypt"]
        .iter()
        .any(|word| lower.contains(word))
}

/// Whether a value of YAML is a map in braces. Two of them begin a place that
/// a template fills in (`enabled: {{ .Values.tls }}`).
fn is_a_map(value: &str) -> bool {
    value.starts_with('{') && !value.starts_with("{{") && !value.starts_with("{%")
}

/// Say that a file in YAML is read in part where a setting for TLS stands in
/// it as one text that was not taken apart: a map in braces, a list of them,
/// or an alias (`*name`) for what is written elsewhere. `rows` are the
/// settings that `fields` gives.
fn say_what_is_whole(rows: &[(u32, String, &str)], out: &mut Found) {
    let is_an_alias = |value: &str| {
        value.strip_prefix('*').is_some_and(|name| {
            let mut signs = name.bytes();
            !name.is_empty() && signs.all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
        })
    };
    // The settings of a map that was taken apart stand behind it.
    let next = rows.iter().skip(1).map(|(_, path, _)| path.as_str());
    for ((_, path, value), next) in rows.iter().zip(next.chain([""])) {
        let whole = is_a_map(value) && !value.trim_matches(['{', '}', ' ']).is_empty()
            || value.starts_with('[') && value.contains('{')
            || is_an_alias(value);
        let below = next.strip_prefix(path.as_str());
        let apart = below.is_some_and(|rest| path.is_empty() || rest.starts_with('.'));
        out.partly_read |= whole && !apart && (names_tls(path) || names_tls(value));
    }
}

fn tls(product: &'static str, line: u32) -> Setting {
    let mut s = Setting::new(product, ProtocolType::Tls, line);
    s.note("tls.product", product);
    s.note("tls.versions", DEFAULT);
    s.note("tls.cipherList", DEFAULT);
    s
}

/// A list of versions and a list of ciphers are often two settings, and so two
/// entries. "Left to the default" is said of neither where another entry of
/// the same product in the file sets it. `before` is the number of entries that
/// were there before the file was read.
fn only_what_is_left_to_the_default(out: &mut Found, before: usize) {
    for name in ["tls.versions", "tls.cipherList"] {
        let is_default = |asset: &Asset| asset.properties.get(name).map(|v| v == DEFAULT);
        let set: BTreeSet<String> = out
            .assets
            .iter()
            .skip(before)
            .filter(|asset| is_default(asset) == Some(false))
            .map(|asset| asset.name.clone())
            .collect();
        for asset in out.assets.iter_mut().skip(before) {
            if is_default(asset) == Some(true) && set.contains(&asset.name) {
                asset.properties.remove(name);
            }
        }
    }
}

fn items(value: &str) -> impl Iterator<Item = &str> {
    value
        .split(|c: char| {
            c.is_ascii_whitespace() || matches!(c, ',' | ':' | '+' | '|' | ';' | '[' | ']')
        })
        .map(trim)
        .filter(|w| !w.is_empty())
}

fn versions(s: &mut Setting, value: &str) {
    let mut all_known = true;
    let mut allowed = Vec::new();
    let mut excluded = Vec::new();
    for word in items(value) {
        let disabled = word.starts_with(['-', '!']);
        let token = word.trim_start_matches(['-', '!']);
        let Some(v) = Version::parse(token) else {
            s.unknown("tls.versions.notRecognised");
            all_known = false;
            continue;
        };
        if disabled {
            excluded.push(v);
        } else if !allowed.contains(&v) {
            allowed.push(v);
        }
    }
    allowed.retain(|v| !excluded.contains(v));
    if allowed.len() == 1 {
        if let Some(v) = allowed.first() {
            s.version(v.number());
        }
    }
    if let Some(why) = crate::readers::tlsconf::weak_versions(&allowed) {
        s.note("protocol.weakVersion", why);
    }
    if !allowed.is_empty() {
        s.note(
            "tls.versions",
            allowed
                .iter()
                .map(|v| v.label())
                .collect::<Vec<_>>()
                .join(", "),
        );
    } else if excluded.is_empty() || !all_known {
        // `ALL -SSLv3`: something is set, so nothing is left to the default.
        s.leave_out("tls.versions");
        s.unknown("tls.versions.notRecognised");
    }
}

fn suites(s: &mut Setting, line: u32, value: &str) {
    let mut count = 0;
    for name in items(value) {
        if name.starts_with(['-', '!']) {
            continue;
        }
        count += 1;
        s.suite(line, name);
    }
    if count > 0 {
        s.note("tls.cipherList", "configured");
    } else if value.is_empty() {
        s.leave_out("tls.cipherList");
        s.unknown("tls.cipherSuites.notRecognised");
    }
}

/// A value of YAML without the name in front that an alias repeats
/// (`ssl: &tls`).
fn past_an_anchor(value: &str) -> &str {
    let value = value.trim();
    if !value.starts_with('&') {
        return value;
    }
    let end = value.find(char::is_whitespace).unwrap_or(value.len());
    value.get(end..).unwrap_or("").trim()
}

/// How many maps in braces may stand in one another.
const MOST_BRACES: usize = 8;

/// The settings of a map in braces, each with its path (YAML 1.2.2, section
/// 7.4.2, "Flow Mappings"). `false` when the text is no whole map.
fn in_braces<'a>(
    text: &'a str,
    above: &str,
    deep: usize,
    found: &mut Vec<(String, &'a str)>,
) -> bool {
    let inner = text.trim().strip_prefix('{');
    let Some(inner) = inner.and_then(|text| text.strip_suffix('}')) else {
        return false;
    };
    if deep >= MOST_BRACES {
        return false;
    }
    let mut quote: Option<char> = None;
    let mut level = 0usize;
    let mut start = 0usize;
    let mut colon: Option<usize> = None;
    let mut before = ' ';
    let end = std::iter::once((inner.len(), ','));
    for (at, sign) in inner.char_indices().chain(end) {
        if at == inner.len() && (quote.is_some() || level > 0) {
            return false;
        }
        match (quote, sign) {
            (Some(mark), _) => {
                if sign == mark && !(mark == '"' && before == '\\') {
                    quote = None;
                }
            }
            // Inside a word it is an apostrophe.
            (None, '"' | '\'') if before.is_whitespace() || "{[,:".contains(before) => {
                quote = Some(sign);
            }
            (None, '{' | '[') => level += 1,
            (None, '}' | ']') => match level.checked_sub(1) {
                Some(less) => level = less,
                None => return false,
            },
            // Behind a name in quotes no blank is needed.
            (None, ':') if level == 0 && colon.is_none() => {
                let next = inner.get(at + 1..).and_then(|rest| rest.chars().next());
                if matches!(before, '"' | '\'') || next.is_none_or(|c| c.is_whitespace()) {
                    colon = Some(at);
                }
            }
            (None, ',') if level == 0 => {
                if let Some(colon) = colon.take() {
                    let name = trim(inner.get(start..colon).unwrap_or(""));
                    let value = inner.get(colon + 1..at).unwrap_or("").trim();
                    let dot = if above.is_empty() { "" } else { "." };
                    let path = format!("{above}{dot}{}", name.to_ascii_lowercase());
                    if value.starts_with('{') {
                        if !in_braces(value, &path, deep + 1, found) {
                            return false;
                        }
                    } else if !value.is_empty() {
                        found.push((path, trim(value)));
                    }
                }
                start = at + 1;
            }
            _ => {}
        }
        before = sign;
    }
    true
}

/// A setting: its line, its path in lower case (the names above it and its
/// own, with dots between them) and its value.
type Row<'a> = (u32, String, &'a str);

/// The most settings of a file, and the most bytes of their paths.
const MOST_ROWS: usize = 32_768;
const MOST_OF_PATHS: usize = 4 * 1024 * 1024;

/// The settings of a file: of its lines with `=`, or of its maps and lists
/// where it is `yaml`. The items of a list have the path of the list.
fn fields<'a>(data: &'a str, yaml: bool, out: &mut Found) -> Vec<Row<'a>> {
    let mut rows = if yaml {
        in_yaml(&yaml::Tree::read(data), data, 1, out)
    } else {
        by_line(data, 1, false, out)
    };
    // The texts in a ConfigMap of Kubernetes are files, and these too hold
    // settings.
    let holds_files = |(_, path, value): &Row<'_>| {
        path.rsplit('.').next() == Some("kind") && matches!(trim(value), "ConfigMap" | "Secret")
    };
    if yaml && rows.iter().any(holds_files) {
        let is_data = |path: &str| {
            let mut names = path.split('.');
            names.any(|name| matches!(name, "data" | "stringdata"))
        };
        let mut all = Vec::new();
        for (line, path, value) in rows {
            let mut below = Vec::new();
            if value.contains('\n') && is_data(&path) {
                let text = yaml::Text {
                    line,
                    raw: value,
                    plain: false,
                };
                below = in_yaml(&yaml::Tree::within(text), value, line, out);
                below.retain(|(_, name, _)| !name.is_empty());
                for (_, name, _) in &mut below {
                    *name = format!("{path}.{name}");
                }
            }
            all.push((line, path, value));
            all.append(&mut below);
        }
        rows = all;
    }
    for (_, _, value) in &mut rows {
        *value = trim(value);
    }
    rows
}

/// The settings of a file in YAML that begins on this line. One that is no YAML
/// as a whole, such as the template of a file, is read line by line.
fn in_yaml<'a>(tree: &yaml::Tree<'a>, data: &'a str, line: u32, out: &mut Found) -> Vec<Row<'a>> {
    if tree.is_cut() {
        return by_line(data, line, true, out);
    }
    let mut settings = InYaml {
        tree,
        path: String::new(),
        rows: Vec::new(),
        budget: MOST_OF_PATHS.saturating_add(data.len()),
        left: InYaml::MOST,
        cut: false,
    };
    for document in tree.documents() {
        settings.node(*document, line, 0);
    }
    out.partly_read |= settings.cut;
    settings.rows
}

/// The settings below one node, with paths that begin there, and whether some
/// are missing. `seen` counts the nodes that were looked at in the whole file.
fn settings_of<'a>(
    tree: &yaml::Tree<'a>,
    id: yaml::Id,
    line: u32,
    length: usize,
    seen: &mut usize,
) -> (Vec<Row<'a>>, bool) {
    let mut settings = InYaml {
        tree,
        path: String::new(),
        rows: Vec::new(),
        budget: MOST_OF_PATHS.saturating_add(length),
        left: InYaml::MOST.saturating_sub(*seen),
        cut: false,
    };
    settings.node(id, line, 0);
    *seen = InYaml::MOST.saturating_sub(settings.left);
    (settings.rows, settings.cut)
}

struct InYaml<'t, 'a> {
    tree: &'t yaml::Tree<'a>,
    /// The names above this place
    path: String,
    rows: Vec<Row<'a>>,
    /// How many bytes the paths and the values of the rows may still have
    budget: usize,
    /// How many nodes may still be looked at
    left: usize,
    cut: bool,
}

impl<'a> InYaml<'_, 'a> {
    /// An alias can name the same nodes again and again, and lie as deep as
    /// there are aliases. A file without them has fewer nodes than this.
    const MOST: usize = 1_000_000;
    const DEEPEST: usize = 128;

    fn node(&mut self, id: yaml::Id, line: u32, depth: usize) {
        self.cut |= self.left == 0 || depth > Self::DEEPEST;
        if self.cut {
            return;
        }
        self.left -= 1;
        let tree = self.tree;
        if tree.is_tagged(id) {
            // What a function gives (`!Ref Name`) is not in the file.
            self.row(line, "");
            return;
        }
        if let Some(text) = tree.text(id).or_else(|| tree.one_line(id)) {
            if !(text.plain && text.raw.is_empty()) {
                self.row(text.line, text.raw);
            }
            return;
        }
        for item in tree.items(id) {
            self.node(*item, line, depth + 1);
        }
        for (name, value) in tree.pairs(id) {
            let above = self.path.len();
            if above > 0 {
                self.path.push('.');
            }
            // No setting that is read has a longer name.
            self.path.extend(trim(name.raw).chars().take(256));
            self.node(value, name.line, depth + 1);
            self.path.truncate(above);
        }
    }

    fn row(&mut self, line: u32, value: &'a str) {
        let budget = self.budget.checked_sub(self.path.len() + value.len());
        match budget.filter(|_| self.rows.len() < MOST_ROWS) {
            Some(budget) => {
                self.budget = budget;
                self.rows
                    .push((line, self.path.to_ascii_lowercase(), value));
            }
            None => self.cut = true,
        }
    }
}

/// Read just scalar assignments, nested YAML maps and simple lists. Keep the
/// source line of every scalar. Bound paths even for pathological indentation.
fn by_line<'a>(data: &'a str, first: u32, yaml: bool, out: &mut Found) -> Vec<Row<'a>> {
    let mut rows = Vec::new();
    let mut stack: Vec<(usize, &str)> = Vec::new();
    let mut budget = MOST_OF_PATHS;
    // The path of a list in brackets that goes on in the next line, and
    // whether it has to do with TLS.
    let mut open: Option<(String, bool)> = None;
    let mut below = data;
    let mut next = first;
    while !below.is_empty() {
        let (raw, rest) = below.split_once('\n').unwrap_or((below, ""));
        below = rest;
        let mut n = next;
        next = next.saturating_add(1);
        let body = raw.split('#').next().unwrap_or_default().trim();
        if body.is_empty() || body.starts_with([';', '!']) {
            continue;
        }
        if let Some((path, of_tls)) = open.take() {
            let (items, ends) = body
                .split_once(']')
                .map_or((body, false), |(items, _)| (items, true));
            let left = budget.checked_sub(path.len());
            let Some(left) = left.filter(|_| rows.len() < MOST_ROWS) else {
                out.partly_read = true;
                break;
            };
            budget = left;
            if !items.trim().is_empty() {
                rows.push((n, path.clone(), items.trim()));
            }
            if !ends {
                let of_tls = of_tls || names_tls(body);
                open = Some((path, of_tls));
            }
            continue;
        }
        let words = raw.trim_start();
        let indent = raw.len() - words.len();
        let (name, value) = if yaml {
            if body == "---" {
                stack.clear();
                continue;
            }
            let list = body.starts_with("- ");
            while stack
                .last()
                .is_some_and(|(level, _)| *level > indent || (*level == indent && !list))
            {
                stack.pop();
            }
            let own = body.strip_prefix("- ").unwrap_or(body).trim_start();
            let column = indent + body.len() - own.len();
            let (name, value, above) = if is_a_map(own) {
                ("", own, indent)
            } else if let Some((key, v)) = own.split_once(':') {
                let v = past_an_anchor(v);
                if v.is_empty() {
                    if stack.len() >= 32 {
                        out.partly_read = true;
                        break;
                    }
                    stack.push((column, trim(key)));
                    continue;
                }
                (trim(key), v, column)
            } else if list {
                ("", own, indent)
            } else {
                continue;
            };
            // The lines of a text below `|` or `>` are no settings.
            let header = yaml::without_marks(value.trim_start());
            match yaml::block(header, below, above + 1) {
                Some(text) => {
                    n = next;
                    let lines = text.bytes().filter(|byte| *byte == b'\n').count();
                    next = next.saturating_add(u32::try_from(lines).unwrap_or(u32::MAX));
                    below = below.get(text.len()..).unwrap_or_default();
                    (name, text)
                }
                None => (name, value),
            }
        } else if let Some((k, v)) = body.split_once('=') {
            (k.trim(), v)
        } else {
            continue;
        };
        if rows.len() >= MOST_ROWS || name.len() > 256 || stack.iter().any(|(_, k)| k.len() > 256) {
            out.partly_read = true;
            break;
        }
        let mut path = String::new();
        for (_, key) in &stack {
            if !path.is_empty() {
                path.push('.');
            }
            path.push_str(key);
        }
        if !name.is_empty() {
            if !path.is_empty() {
                path.push('.');
            }
            path.push_str(name);
        }
        let Some(left) = budget.checked_sub(path.len()) else {
            out.partly_read = true;
            break;
        };
        budget = left;
        path.make_ascii_lowercase();
        if yaml && is_a_map(value.trim()) {
            let value = value.trim();
            let mut found = Vec::new();
            // Else it goes on in the next line, or is written in another way.
            if !in_braces(value, &path, 0, &mut found) {
                found.clear();
            }
            let long: usize = found.iter().map(|(path, _)| path.len()).sum();
            match budget.checked_sub(long) {
                Some(left) if rows.len() + found.len() < MOST_ROWS => budget = left,
                _ => {
                    out.partly_read = true;
                    break;
                }
            }
            // As a whole too, for a reader that has to say what it leaves out
            // (`say_what_is_whole`).
            rows.push((n, path, value));
            rows.extend(found.into_iter().map(|(path, value)| (n, path, value)));
            continue;
        }
        if yaml && value.trim_start().starts_with('[') && !value.contains([']', '\n']) {
            open = Some((path.clone(), names_tls(&path) || names_tls(value)));
            if value.trim() == "[" {
                continue;
            }
        }
        rows.push((n, path, value));
    }
    // The file ends inside a list.
    out.partly_read |= open.is_some_and(|(_, of_tls)| of_tls);
    rows
}

/// The keys of a file that it sets more than once, each with the lines that
/// do not count.
type Earlier = std::collections::BTreeMap<String, String>;

/// Keep the last line of each key of a properties file: `load` of
/// `java.util.Properties` puts one pair after the other into a table that
/// holds one value for a key.
fn last_of_each(rows: Vec<Row<'_>>) -> (Vec<Row<'_>>, Earlier) {
    let mut last: std::collections::HashMap<&str, u32> = std::collections::HashMap::new();
    for (line, key, _) in &rows {
        last.insert(key, *line);
    }
    let mut earlier = Earlier::new();
    for (line, key, _) in &rows {
        if let Some(counts) = last.get(key.as_str()).filter(|counts| *counts != line) {
            let text = earlier.entry(key.clone()).or_default();
            // Enough to find the place: the first of them.
            if text.is_empty() {
                *text =
                    format!("line {line}: line {counts} sets it again, and the last one counts");
            }
        }
    }
    let kept: std::collections::HashSet<u32> = last.into_values().collect();
    let rows = rows
        .into_iter()
        .filter(|(line, _, _)| kept.contains(line))
        .collect();
    (rows, earlier)
}

pub(super) mod addresses;
mod ansible;
pub(in crate::readers) use ansible::without_unused;
mod aws;
mod aws_table;
pub(super) mod cloud;
mod coturn;
pub(super) mod directory;
pub(super) mod dotnet;
pub(super) mod firewalls;
mod gitconf;
pub(super) mod java;
mod kubernetes;
pub(super) mod passwords;
pub(super) mod programs;
pub(super) mod scanners;
mod spring;
pub(super) mod stores;
pub(super) mod system;
mod yaml;

#[cfg(test)]
mod tests {
    use crate::fsio::FileView;
    use crate::limits::Limits;
    use crate::model::{Family, Found};
    use crate::readers::network::at;
    use crate::readers::{read_file, Ctx};

    fn scan(name: &str, bytes: Vec<u8>) -> Found {
        let limits = Limits::default();
        let cx = Ctx {
            limits: &limits,
            now_unix: 1_800_000_000,
        };
        let mut view = FileView::from_bytes(name, bytes, &limits);
        let (found, error) = read_file(&mut view, &cx);
        assert!(error.is_none(), "{name}: {error:?}");
        found
    }

    /// The settings of a text in YAML: the line, the path and the value.
    fn settings(data: &str) -> Vec<String> {
        let mut found = Found::new();
        let rows = super::fields(data, true, &mut found);
        assert!(!found.partly_read, "{data}");
        let rows = rows.into_iter();
        rows.map(|(line, path, value)| format!("{line} {path}={value}"))
            .collect()
    }

    #[test]
    fn a_setting_in_yaml_has_its_line_its_path_and_its_whole_value() {
        for (data, wanted) in [
            (
                "A:\n  b:\n    c: x # y\n    d: [e, 'f']\n    g:\n    - h\n    - i\n  j: 'k'\n# l: m\n",
                vec!["3 a.b.c=x", "4 a.b.d=[e, 'f']", "6 a.b.g=h", "7 a.b.g=i", "8 a.j=k"],
            ),
            // The maps of a list have the path of the list.
            (
                "a:\n- b:\n    c: d\n  e:\n    f: g\n- h: i\n",
                vec!["3 a.b.c=d", "5 a.e.f=g", "6 a.h=i"],
            ),
            // A value over several lines, and one below its name.
            (
                "a: [b, c, # d\n  e]\nf: g,\n  h\ni:\n  j\nk: \"l # m\"\n",
                vec!["1 a=b", "1 a=c", "2 a=e", "3 f=g,\n  h", "6 i=j", "7 k=l # m"],
            ),
            // The lines of a text are no settings.
            (
                "a: |\n  b: c\nd:\n- >-\n  e: f\n  g: h\ni: \"j: k\n  l: m\"\n",
                vec!["2 a=b: c", "5 d=e: f\n  g: h", "7 i=j: k\n  l: m"],
            ),
            (
                "a: {b: {c: d}, e: [f, g], h: [{i: j}]}\n",
                vec!["1 a.b.c=d", "1 a.e=[f, g]", "1 a.h.i=j"],
            ),
            // Every line that sets a name, and what comes from another place.
            (
                "a: &a {b: c}\nd:\n  <<: *a\n  e: f\n  e: g\nh: *a\n--- # i\na: ''\nj:\n",
                vec!["1 a.b=c", "4 d.e=f", "5 d.e=g", "1 d.b=c", "1 h.b=c", "8 a="],
            ),
            // What a function gives is not in the file.
            (
                "a: !Ref b\nc: !If [d, e, f]\ng: !If\n- h\n- i\nj: !!str k\n",
                vec!["1 a=", "2 c=", "3 g=", "6 j=k"],
            ),
            // The template of a file is no YAML, and is read line by line.
            (
                "{{- if .a }}\na:\n  b: c\n  d: |\n    e: f\n\n    g: h\n  i: {{ .j }}\n{{- end }}\n",
                vec!["3 a.b=c", "5 a.d=e: f\n\n    g: h", "8 a.i={{ .j }}"],
            ),
            (
                "{{ a }}\n- k:\n    l: m\n  n:\n    o: p\n- |\n  q: r\n",
                vec!["3 k.l=m", "5 n.o=p", "7 =q: r"],
            ),
            // The texts in a ConfigMap are files.
            (
                "kind: ConfigMap\ndata:\n  a.yml: |\n    ---\n    b:\n      c: d\n  e: >\n    f\n    g\n",
                vec!["1 kind=ConfigMap", "4 data.a.yml=---\n    b:\n      c: d", "6 data.a.yml.b.c=d", "8 data.e=f\n    g"],
            ),
            (
                "{{ a }}\nkind: Secret\nstringData:\n  a.yml: |\n    b:\n      c: d\n",
                vec!["2 kind=Secret", "5 stringdata.a.yml=b:\n      c: d", "6 stringdata.a.yml.b.c=d"],
            ),
        ] {
            assert_eq!(settings(data), wanted, "{data}");
        }
    }

    #[test]
    fn aliases_that_name_one_another_end_the_reading_of_the_settings() {
        let begin = crate::worktime::used();
        for first in ["[x, x]", "{x: }", "[[], []]"] {
            let mut data = format!("a0: &a0 {first}\n");
            for i in 1..100 {
                let last = i - 1;
                data.push_str(&format!("a{i}: &a{i} {{b: *a{last}, c: *a{last}}}\n"));
            }
            let mut found = Found::new();
            super::fields(&data, true, &mut found);
            assert!(found.partly_read, "{first}");
        }
        let used = crate::worktime::used() - begin;
        assert!(used.as_secs() < 60, "{used:?}");
    }

    /// Files as they stand on many machines, with nothing in them for these
    /// readers: they are read, and not said to be read in part.
    #[test]
    fn a_file_with_nothing_for_a_settings_reader_is_not_said_to_be_read_in_part() {
        let rows = |n: usize| {
            (0..n)
                .map(|i| format!("  key{i}: value\n"))
                .collect::<String>()
        };
        let wrong: Vec<&str> = [
            ("latin.sh", b"#!/bin/sh\n# M\xfcller\necho hello\n".to_vec()),
            ("long-line.sh", format!("#!/bin/sh\nX='{}'\n", "a".repeat(300_000)).into_bytes()),
            ("large.yaml", format!("data:\n{}", rows(300_000)).into_bytes()),
            ("crds.yaml", format!("apiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\nspec:\n{}", rows(40_000)).into_bytes()),
            ("lock.yaml", format!("packages:\n{}", "  /p/1.0.0:\n    kind: a\n".repeat(20_000)).into_bytes()),
            ("words.txt", "word\n".repeat(250_000).into_bytes()),
            ("export.reg", format!("Windows Registry Editor Version 5.00\n[HKEY_CURRENT_USER\\A]\n{}", "\"a\"=\"b\"\n".repeat(250_000)).into_bytes()),
            ("jetty/jetty.xml", b"<?xml version=\"1.0\"?>\n<!DOCTYPE Configure PUBLIC \"-//Jetty//Configure//EN\" \"http://www.eclipse.org/jetty/configure_9_3.dtd\">\n<Configure id=\"Server\">\n <Set name=\"stopTimeout\">5000</Set>\n</Configure>\n".to_vec()),
            ("smb.conf", b"[global]\n\tworkgroup = SAMBA\n\t# include = /etc/samba/usershares.conf\n".to_vec()),
            ("config.xml", b"<config>\n<a b=c/>\n<!-- open".to_vec()),
            ("main.tf", b"resource \"null_resource\" \"n\" {}\nlocals {\n  m = merge(var.a, {\n    b = 1\n".to_vec()),
        ]
        .into_iter()
        .filter(|(name, bytes)| scan(name, bytes.clone()).partly_read)
        .map(|(name, _)| name)
        .collect();
        assert!(wrong.is_empty(), "{wrong:?}");
        let with_include = (
            "smb.conf",
            b"[global]\n\tworkgroup = SAMBA\n\tinclude = /etc/samba/usershares.conf\n".to_vec(),
        );
        assert!(scan(with_include.0, with_include.1).partly_read);
    }

    #[test]
    fn a_file_that_is_too_long_for_a_settings_reader_is_said_to_be_read_in_part() {
        let long = |text: &str, line: &str| format!("{text}{}", line.repeat(250_000)).into_bytes();
        for (name, bytes) in [
            ("start.sh", long("java -Dhttps.protocols=TLSv1 -jar a.jar\n", "echo a\n")),
            ("ingress.yaml", long("kind: ConfigMap\ndata:\n  ssl-protocols: TLSv1\n", "  a: b\n")),
            ("switch.cfg", long("crypto isakmp policy 7\n encryption 3des\n", "a\n")),
            ("tls.reg", long("[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Hashes\\MD5]\n", "\"a\"=\"b\"\n")),
        ] {
            assert!(scan(name, bytes).partly_read, "{name}");
        }
    }

    #[test]
    fn an_xml_file_is_read_behind_its_document_type_and_with_its_marked_text() {
        let tomcat = "<?xml version='1.0'?>\n<!DOCTYPE server-xml [\n  <!-- it's old -->\n  <!ENTITY a \"]>\">\n]>\n<Server><Service>\n<Connector SSLEnabled=\"true\" sslEnabledProtocols=\"TLSv1\" ciphers=\"SSL_RSA_WITH_RC4_128_MD5\"/>\n</Service></Server>\n";
        let found = scan("server.xml", tomcat.as_bytes().to_vec());
        assert!(at(&found, 7, Family::Rc4));
        assert!(!found.partly_read);
        let jetty = "<?xml version=\"1.0\"?>\n<!DOCTYPE Configure PUBLIC \"-//Jetty//Configure//EN\" \"http://www.eclipse.org/jetty/configure_9_3.dtd\">\n<Configure id=\"sslContextFactory\">\n<Set name=\"IncludeCipherSuites\"><Array type=\"String\">\n<Item>SSL_RSA_WITH_RC4_128_MD5</Item>\n<Item><![CDATA[TLS_RSA_WITH_3DES_EDE_CBC_SHA]]></Item>\n</Array></Set>\n</Configure>\n";
        let found = scan("jetty-ssl-context.xml", jetty.as_bytes().to_vec());
        assert!(at(&found, 5, Family::Rc4));
        assert!(at(&found, 6, Family::TripleDes));
        assert!(!found.partly_read);
    }

    #[test]
    fn terraform_is_read_past_maps_calls_comments_and_here_documents() {
        let text = r##"resource "aws_iam_role" "r" {
  assume_role_policy = jsonencode({
    Statement = [{
      Action = "sts:AssumeRole"
    }]
  })
}
resource "null_resource" "n" {}
resource "aws_instance" "i" {
  user_data = <<-EOT
    if true; then {
    resource "tls_private_key" "text" {
    rsa_bits = 512
  EOT
  tags = { Name = "a } b", Url = "http://x/#y" } # an end }
}
/* resource "tls_private_key" "old" {
  algorithm = "RSA"
  rsa_bits  = 768
} */
locals {
  m = merge(var.a, {
    b = "${lookup(var.c, "d")}"
  }, {
    c = 2
  })
}
resource "tls_private_key" "k" {
  algorithm = "RSA" // the default
  rsa_bits  = 1024
}
resource "tls_private_key" "e" { algorithm = "ED25519" }
resource "tls_private_key" "c" {
  algorithm   = "ECDSA"
  ecdsa_curve = "P384"
}
"##;
        let found = scan("main.tf", text.as_bytes().to_vec());
        let mut names: Vec<(&str, Option<u32>)> = found
            .assets
            .iter()
            .filter(|a| a.name != "Terraform key request")
            .map(|a| (a.name.as_str(), a.occurrences.first().and_then(|o| o.line)))
            .collect();
        names.sort_unstable();
        assert_eq!(
            names,
            [
                ("ECDSA-P-384", Some(34)),
                ("Ed25519", Some(32)),
                ("RSA-1024", Some(29))
            ]
        );
        assert!(!found.partly_read);
        assert!(!found
            .assets
            .iter()
            .any(|a| a.properties.contains_key("key.size")));
        // A block that does not end.
        let open = "resource \"tls_private_key\" \"k\" {\n  algorithm = \"RSA\"\n";
        assert!(scan("main.tf", open.as_bytes().to_vec()).partly_read);
    }

    #[test]
    fn a_text_in_an_old_encoding_is_read_wherever_its_first_such_letter_stands() {
        for before in [1, 9_000, 100_000] {
            let mut text = "# a line in ASCII\n".repeat(before / 18 + 1).into_bytes();
            let line = u32::try_from(before / 18 + 3).unwrap();
            text.extend(b"# M\xfcller\n");
            let script = [
                text.clone(),
                b"java -Dhttps.cipherSuites=SSL_RSA_WITH_RC4_128_MD5 -jar a.jar\n".to_vec(),
            ]
            .concat();
            let found = scan("start.sh", script);
            assert!(at(&found, line, Family::Rc4), "{before}");
            assert!(!found.partly_read);
            assert!(!scan("NEWS", text).partly_read, "{before}");
        }
    }
}
