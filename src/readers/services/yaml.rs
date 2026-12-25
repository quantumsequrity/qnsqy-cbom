//! A small reader of YAML: the maps, lists and texts of a file, each with the
//! line on which it stands.
//!
//! By YAML 1.2.2, and where the programs differ from it by PyYAML, which reads
//! the playbooks of Ansible. The structure is taken apart, and the texts stay
//! as they are written: a block scalar is one text, a collection in brackets
//! is a map or a list like any other, and an alias is the node that its anchor
//! names. What is no YAML, and the few forms that are not known here (a name
//! with `? ` in front, a map as a name), ends the reading. What stands before
//! that place is kept, and [`Tree::is_cut`] says that something is missing.
use std::collections::{BTreeMap, HashMap, HashSet};

/// The number of a node in its tree. A node has a higher number than all that
/// lie in it.
pub(super) type Id = usize;

/// How deep nodes may lie in one another, and how many a text may have.
const DEEPEST: usize = 64;
const MOST: usize = 500_000;

const BLANK: [char; 3] = [' ', '\t', '\r'];

fn is_blank(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r')
}

/// A text: the name of something in a map, or a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Text<'a> {
    /// The line on which `raw` begins
    pub(super) line: u32,
    /// What is written, without the quotes around it or the `|` and `>` above
    /// it. A text over several lines has its line ends.
    pub(super) raw: &'a str,
    /// It stands there without any of these, so that `no` is not the word "no"
    pub(super) plain: bool,
}

#[derive(Debug)]
enum Node<'a> {
    Text(Text<'a>),
    /// The nodes of a list, and the whole of it as it is written where it is
    /// one of texts in brackets on one line
    List(Vec<Id>, Option<Text<'a>>),
    Map(Vec<(Text<'a>, Id)>),
}

/// The nodes of a text.
#[derive(Debug, Default)]
pub(super) struct Tree<'a> {
    nodes: Vec<Node<'a>>,
    /// The outermost node of each document
    documents: Vec<Id>,
    /// The nodes with a tag that only one program knows (`!Ref`)
    tagged: HashSet<Id>,
    cut: bool,
}

impl<'a> Tree<'a> {
    /// Read a file.
    pub(super) fn read(data: &'a str) -> Self {
        Self::from(data, 1, 0)
    }

    /// Read a file that is a text of another one. It stands as far in as its
    /// first line with something in it.
    pub(super) fn within(text: Text<'a>) -> Self {
        let first = text.raw.lines().find(|line| !line.trim().is_empty());
        let indent = first.map_or(0, |line| line.len() - line.trim_start_matches(' ').len());
        Self::from(text.raw, text.line, indent)
    }

    fn from(data: &'a str, line: u32, indent: usize) -> Self {
        let mut reader = Reader {
            data,
            indent,
            at: 0,
            line,
            start: 0,
            end: end_of_line(data, 0),
            depth: 0,
            anchors: HashMap::new(),
            tree: Tree::default(),
        };
        reader.documents();
        reader.tree
    }

    /// Whether the reading ended before the text did.
    pub(super) fn is_cut(&self) -> bool {
        self.cut
    }

    /// The outermost node of each document.
    pub(super) fn documents(&self) -> &[Id] {
        &self.documents
    }

    pub(super) fn text(&self, id: Id) -> Option<Text<'a>> {
        match self.nodes.get(id)? {
            Node::Text(text) => Some(*text),
            _ => None,
        }
    }

    /// The files in a ConfigMap or a Secret of Kubernetes, and in a list of
    /// them: the texts over several lines below `data` and `stringData`.
    pub(super) fn files(&self) -> Vec<Text<'a>> {
        let mut files = Vec::new();
        // Aliases can name one node many times.
        let mut seen = HashSet::new();
        for document in &self.documents {
            let map = self.map(*document);
            let of_a_list = map.get("items").map_or(&[][..], |(_, id)| self.items(*id));
            for id in std::iter::once(document).chain(of_a_list) {
                if !seen.insert(*id) {
                    continue;
                }
                let map = self.map(*id);
                let kind = map.get("kind").and_then(|(_, id)| self.text(*id));
                if !kind.is_some_and(|kind| matches!(kind.raw, "ConfigMap" | "Secret")) {
                    continue;
                }
                let data = ["data", "stringData"].map(|name| map.get(name));
                for (_, id) in data.into_iter().flatten() {
                    if seen.insert(*id) {
                        let texts = self.pairs(*id).into_iter();
                        let texts = texts.filter_map(|(_, id)| self.text(id));
                        files.extend(texts.filter(|text| !text.plain && text.raw.contains('\n')));
                    }
                }
            }
        }
        files
    }

    /// Whether a tag stands in front of a node that only one program knows, so
    /// that what is written need not be what the node says: `!Ref Name`.
    pub(super) fn is_tagged(&self, id: Id) -> bool {
        self.tagged.contains(&id)
    }

    /// The nodes of a list; none for any other node.
    pub(super) fn items(&self, id: Id) -> &[Id] {
        match self.nodes.get(id) {
            Some(Node::List(items, _)) => items,
            _ => &[],
        }
    }

    /// A list of texts in brackets on one line, as it is written.
    pub(super) fn one_line(&self, id: Id) -> Option<Text<'a>> {
        match self.nodes.get(id)? {
            Node::List(_, written) => *written,
            _ => None,
        }
    }

    /// The names in a map with their values as they are written, `<<` among
    /// them; none for any other node.
    pub(super) fn written(&self, id: Id) -> &[(Text<'a>, Id)] {
        match self.nodes.get(id) {
            Some(Node::Map(pairs)) => pairs,
            _ => &[],
        }
    }

    /// The names in a map with their values, in the order in which they stand
    /// there: all of a name that stands there twice, and behind them what `<<`
    /// brings in from another map.
    pub(super) fn pairs(&self, id: Id) -> Vec<(Text<'a>, Id)> {
        let Some(Node::Map(pairs)) = self.nodes.get(id) else {
            return Vec::new();
        };
        let own = pairs.iter().filter(|(name, _)| !merges(name));
        let mut all: Vec<_> = own.copied().collect();
        if all.len() < pairs.len() {
            let names: HashSet<&str> = all.iter().map(|(name, _)| name.raw).collect();
            let mut others = self.map(id);
            others.retain(|name, _| !names.contains(name));
            all.extend(others.into_iter().map(|(raw, (line, id))| {
                let plain = true;
                (Text { line, raw, plain }, id)
            }));
        }
        all
    }

    /// The names in a map, each with its line and its value; none for any
    /// other node. Of a name that stands there twice the last one counts, and
    /// all of them count before what `<<` brings in from another map.
    pub(super) fn map(&self, id: Id) -> BTreeMap<&'a str, (u32, Id)> {
        let mut found = BTreeMap::new();
        let mut maps = Vec::new();
        if matches!(self.nodes.get(id), Some(Node::Map(_))) {
            maps.push(id);
        }
        for _ in 0..DEEPEST {
            let Some(id) = maps.pop() else {
                break;
            };
            match self.nodes.get(id) {
                Some(Node::Map(pairs)) => {
                    for (name, value) in pairs.iter().rev().filter(|(name, _)| !merges(name)) {
                        found.entry(name.raw).or_insert((name.line, *value));
                    }
                    let others = pairs.iter().filter(|(name, _)| merges(name));
                    maps.extend(others.take(DEEPEST).map(|(_, id)| *id));
                }
                // Of several maps the first one counts.
                Some(Node::List(items, _)) => maps.extend(items.iter().take(DEEPEST).rev()),
                _ => {}
            }
        }
        found
    }
}

/// Whether a name brings the names of another map in.
fn merges(name: &Text<'_>) -> bool {
    name.plain && name.raw == "<<"
}

/// Where a node is looked for.
#[derive(Clone, Copy)]
enum Place {
    /// Below or behind a name or a dash. On a later line it stands at least
    /// `least` columns in. `here`: a map or a list may begin on this line.
    Below { least: usize, here: bool },
    /// Within brackets, where lines and columns mean nothing
    Brackets,
}

struct Reader<'a> {
    data: &'a str,
    /// How far in the whole text stands. Columns are counted from there.
    indent: usize,
    at: usize,
    /// The line of this place: its number, where it begins and where it ends
    line: u32,
    start: usize,
    end: usize,
    /// How many nodes lie around this place
    depth: usize,
    anchors: HashMap<&'a str, Id>,
    tree: Tree<'a>,
}

impl<'a> Reader<'a> {
    fn peek(&self) -> Option<u8> {
        self.data.as_bytes().get(self.at).copied()
    }

    /// What is left of the line.
    fn rest(&self) -> &'a str {
        self.data.get(self.at..self.end).unwrap_or_default()
    }

    fn column(&self) -> usize {
        self.at.saturating_sub(self.start + self.indent)
    }

    /// Go on by so many bytes, over the ends of lines too.
    fn pass(&mut self, count: usize) {
        let to = self.at.saturating_add(count).min(self.data.len());
        let passed = self.data.as_bytes().get(self.at..to).unwrap_or_default();
        if let Some(last) = passed.iter().rposition(|byte| *byte == b'\n') {
            let ends = passed.iter().filter(|byte| **byte == b'\n').count();
            let ends = u32::try_from(ends).unwrap_or(u32::MAX);
            self.line = self.line.saturating_add(ends);
            self.start = self.at + last + 1;
            self.end = end_of_line(self.data, self.start);
        }
        self.at = to;
    }

    /// Go on over blanks and the ends of lines, and over comments with
    /// `comments`. A comment has a blank or nothing in front of it.
    fn blank(&mut self, comments: bool) {
        let before = self.at.checked_sub(1);
        let before = before.and_then(|at| self.data.as_bytes().get(at));
        let mut free = before.is_none_or(|b| is_blank(*b) || *b == b'\n');
        while let Some(byte) = self.peek() {
            if is_blank(byte) || byte == b'\n' {
                self.pass(1);
                free = true;
            } else if byte == b'#' && free && comments {
                self.at = self.end;
            } else {
                return;
            }
        }
    }

    /// Whether only spaces stand in front of this place in its line. A tab
    /// says nothing on how far in a line stands.
    fn begins_the_line(&self) -> bool {
        let before = self.data.as_bytes().get(self.start..self.at);
        before.is_some_and(|before| before.iter().all(|b| *b == b' '))
    }

    /// Whether the text or the document ends here.
    fn is_over(&self) -> bool {
        let rest = self.rest();
        let marker = ["---", "..."].iter().find_map(|m| rest.strip_prefix(m));
        self.at >= self.data.len()
            || (self.column() == 0 && marker.is_some_and(|m| m.is_empty() || m.starts_with(BLANK)))
    }

    /// Whether a dash of a list stands here.
    fn is_dash(&self) -> bool {
        let behind = self.rest().strip_prefix('-');
        behind.is_some_and(|b| b.is_empty() || b.starts_with(BLANK))
    }

    fn add(&mut self, node: Node<'a>) -> Id {
        if self.tree.nodes.len() >= MOST && !self.tree.cut {
            return self.stop();
        }
        self.tree.nodes.push(node);
        self.tree.nodes.len() - 1
    }

    /// Nothing stands where a node could.
    fn nothing(&mut self) -> Id {
        self.add(Node::Text(Text {
            line: self.line,
            raw: "",
            plain: true,
        }))
    }

    /// End the reading here.
    fn stop(&mut self) -> Id {
        self.tree.cut = true;
        self.at = self.data.len();
        self.nothing()
    }

    fn documents(&mut self) {
        // The line of the last `---`: no map and no list begins behind it.
        let mut marked = None;
        loop {
            self.blank(true);
            if self.at >= self.data.len() {
                return;
            }
            if self.is_over() {
                marked = self.rest().starts_with('-').then_some(self.line);
                self.at += 3;
                continue;
            }
            if marked.is_none() && self.column() == 0 && self.peek() == Some(b'%') {
                // `%YAML 1.2` in front of a document
                self.at = self.end;
                continue;
            }
            let here = marked != Some(self.line);
            let id = self.node(Place::Below { least: 0, here });
            self.tree.documents.push(id);
            self.blank(true);
            if !self.is_over() {
                self.stop();
            }
            marked = None;
        }
    }

    fn node(&mut self, place: Place) -> Id {
        if self.depth >= DEEPEST {
            return self.stop();
        }
        self.depth += 1;
        let id = self.content(place);
        self.depth -= 1;
        id
    }

    fn content(&mut self, mut place: Place) -> Id {
        let mut line = self.line;
        let mut anchor = None;
        let mut tagged = false;
        let id = loop {
            self.blank(true);
            if let Place::Below { least, here } = &mut place {
                if self.line != line {
                    line = self.line;
                    // Behind a name, a list may stand as far left as the name.
                    let list = !*here && self.is_dash();
                    let left = least.saturating_sub(usize::from(list));
                    if self.is_over() || self.column() < left {
                        break self.nothing();
                    }
                    *here = true;
                }
                if *here && self.is_dash() {
                    break self.list();
                }
                if *here && self.name().is_some() {
                    break self.pairs();
                }
            }
            let least = match place {
                Place::Below { least, .. } => Some(least),
                Place::Brackets => None,
            };
            match (self.peek(), least) {
                (Some(b'&'), _) => anchor = Some(self.word()),
                (Some(b'!'), _) => {
                    // `!!str` and `!<tag:...>` are known to all programs.
                    let tag = self.word();
                    tagged = !tag.is_empty() && !tag.starts_with(['!', '<']);
                }
                (Some(b'*'), _) => {
                    let known = self.word();
                    break match self.anchors.get(known) {
                        Some(id) => *id,
                        None => self.stop(),
                    };
                }
                (Some(b'"' | b'\''), _) => break self.quoted(),
                (Some(b'{'), _) if self.rest().starts_with("{{") => {
                    break self.variable(least.is_none())
                }
                (Some(b'{' | b'['), _) => break self.brackets(),
                (Some(b'|' | b'>'), Some(least)) => break self.block(least),
                (Some(b',' | b':' | b'}' | b']'), None) | (None, _) => break self.nothing(),
                (Some(_), _) => break self.plain(least),
            }
        };
        if let Some(name) = anchor {
            self.anchors.insert(name, id);
        }
        if tagged {
            self.tree.tagged.insert(id);
        }
        id
    }

    /// The word with a sign in front that stands here: an anchor, an alias or
    /// a tag. Without the sign.
    fn word(&mut self) -> &'a str {
        let rest = self.rest();
        let end = if rest.starts_with("!<") {
            rest.find('>').map(|at| at + 1)
        } else {
            rest.find(|c| BLANK.contains(&c) || matches!(c, ',' | '[' | ']' | '{' | '}'))
        };
        let end = end.unwrap_or(rest.len()).max(1);
        self.at += end;
        rest.get(1..end).unwrap_or_default()
    }

    /// The name that begins here, and how far behind this place its value may
    /// begin: a text on one line with a `:` behind it.
    fn name(&self) -> Option<(Text<'a>, usize)> {
        let rest = self.rest();
        let own = without_marks(rest);
        let (raw, plain, behind) = match own.as_bytes().first()? {
            b'"' | b'\'' => {
                let end = closing(own)?;
                (own.get(1..end)?, false, own.get(end + 1..)?)
            }
            b'{' | b'[' | b'|' | b'>' => return None,
            b'?' | b'-' if own.as_bytes().get(1).is_none_or(|b| is_blank(*b)) => return None,
            _ => {
                let (name, behind) = own.split_at_checked(plain_end(own, false))?;
                (name.trim_end_matches(BLANK), true, behind)
            }
        };
        let behind = behind.trim_start_matches(BLANK).strip_prefix(':')?;
        if !(behind.is_empty() || behind.starts_with(BLANK)) {
            return None;
        }
        let line = self.line;
        Some((Text { line, raw, plain }, rest.len() - behind.len()))
    }

    /// Go to the next line with something in it. Whether this goes on with the
    /// map or the list in this column.
    fn goes_on(&mut self, column: usize) -> bool {
        self.blank(true);
        if self.is_over() {
            return false;
        }
        if !self.begins_the_line() || self.column() > column {
            self.stop();
            return false;
        }
        self.column() == column
    }

    /// A map with one name on a line.
    fn pairs(&mut self) -> Id {
        let column = self.column();
        let mut pairs = Vec::new();
        while let Some((name, behind)) = self.name() {
            self.at += behind;
            let place = Place::Below {
                least: column + 1,
                here: false,
            };
            pairs.push((name, self.node(place)));
            if !self.goes_on(column) {
                break;
            }
        }
        self.add(Node::Map(pairs))
    }

    /// A list with a dash in front of each of its nodes.
    fn list(&mut self) -> Id {
        let column = self.column();
        let mut items = Vec::new();
        while self.is_dash() {
            self.at += 1;
            let place = Place::Below {
                least: column + 1,
                here: true,
            };
            items.push(self.node(place));
            if !self.goes_on(column) {
                break;
            }
        }
        self.add(Node::List(items, None))
    }

    /// A map in `{}` or a list in `[]`.
    fn brackets(&mut self) -> Id {
        let (begin, first_line) = (self.at, self.line);
        let is_map = self.peek() == Some(b'{');
        let close = if is_map { b'}' } else { b']' };
        let mut pairs = Vec::new();
        let mut items = Vec::new();
        self.at += 1;
        loop {
            self.blank(true);
            match self.peek() {
                Some(b',') => {
                    self.at += 1;
                    continue;
                }
                Some(byte) if byte == close => {
                    self.at += 1;
                    break;
                }
                None | Some(b'}' | b']') => {
                    self.stop();
                    break;
                }
                Some(_) => {}
            }
            let line = self.line;
            let first = self.node(Place::Brackets);
            self.blank(true);
            let has_value = self.peek() == Some(b':');
            if has_value || is_map {
                let name = self.tree.text(first).unwrap_or(Text {
                    line,
                    raw: "",
                    plain: false,
                });
                self.at += usize::from(has_value);
                let value = if has_value {
                    self.node(Place::Brackets)
                } else {
                    self.nothing()
                };
                pairs.push((name, value));
            }
            if !is_map {
                // `[a: b]` is a list with a map in it.
                let one = std::mem::take(&mut pairs);
                items.push(if has_value {
                    self.add(Node::Map(one))
                } else {
                    first
                });
            }
            self.blank(true);
            if !matches!(self.peek(), Some(b',' | b'}' | b']')) {
                self.stop();
                break;
            }
        }
        if is_map {
            return self.add(Node::Map(pairs));
        }
        let written = self.data.get(begin..self.at).map(|raw| Text {
            line: first_line,
            raw,
            plain: true,
        });
        let written = written.filter(|_| {
            self.line == first_line && items.iter().all(|id| self.tree.text(*id).is_some())
        });
        self.add(Node::List(items, written))
    }

    /// `{{ name }}` without quotes, as the template of a file in YAML has it: a
    /// text up to the end of the line, and within brackets up to its braces.
    fn variable(&mut self, in_brackets: bool) -> Id {
        let rest = self.rest();
        let end = if in_brackets {
            rest.find("}}").map(|at| at + 2)
        } else {
            Some(plain_end(rest, false))
        };
        let Some(raw) = end.and_then(|end| rest.get(..end)) else {
            return self.stop();
        };
        let raw = raw.trim_end_matches(BLANK);
        self.at += raw.len();
        self.add(Node::Text(Text {
            line: self.line,
            raw,
            plain: true,
        }))
    }

    fn quoted(&mut self) -> Id {
        let line = self.line;
        let rest = self.data.get(self.at..).unwrap_or_default();
        let Some(end) = closing(rest) else {
            return self.stop();
        };
        self.pass(end + 1);
        self.add(Node::Text(Text {
            line,
            raw: rest.get(1..end).unwrap_or_default(),
            plain: false,
        }))
    }

    /// A text without quotes. It goes on in the lines below that stand at
    /// least `least` columns in, and within brackets in all of them.
    fn plain(&mut self, least: Option<usize>) -> Id {
        let (line, from) = (self.line, self.at);
        let sign = self.peek();
        let alone = self.rest().as_bytes().get(1).copied().is_none_or(is_blank);
        if matches!(
            sign,
            Some(b',' | b'}' | b']' | b'#' | b'%' | b'@' | b'`' | b'|' | b'>')
        ) || (alone && matches!(sign, Some(b'-' | b'?')))
        {
            return self.stop();
        }
        let mut end = from;
        loop {
            let rest = self.rest();
            let length = plain_end(rest, least.is_none());
            let part = rest.get(..length).unwrap_or_default();
            let part = part.trim_end_matches(BLANK);
            if part.is_empty() {
                break;
            }
            self.at += part.len();
            end = self.at;
            if length < rest.len() {
                break;
            }
            let behind = (self.at, self.line, self.start, self.end);
            self.blank(false);
            let far_enough =
                least.is_none_or(|least| self.column() >= least && self.begins_the_line());
            if self.is_over() || self.peek() == Some(b'#') || !far_enough {
                (self.at, self.line, self.start, self.end) = behind;
                break;
            }
        }
        if end == from {
            return self.stop();
        }
        self.add(Node::Text(Text {
            line,
            raw: self.data.get(from..end).unwrap_or_default(),
            plain: true,
        }))
    }

    /// The text below a `|` or a `>`.
    fn block(&mut self, least: usize) -> Id {
        let header = self.rest();
        self.pass(header.len() + 1);
        let below = self.data.get(self.at..).unwrap_or_default();
        let Some(raw) = block(header, below, self.indent + least) else {
            return self.stop();
        };
        let line = self.line;
        self.pass(raw.len());
        self.add(Node::Text(Text {
            line,
            raw,
            plain: false,
        }))
    }
}

/// Where the line ends that goes on from this place.
fn end_of_line(data: &str, from: usize) -> usize {
    let rest = data.get(from..).unwrap_or_default();
    rest.find('\n').map_or(data.len(), |length| from + length)
}

/// What stands behind the anchor and the tag of a node.
pub(super) fn without_marks(text: &str) -> &str {
    let mut own = text;
    while own.starts_with(['&', '!']) {
        let end = own.find(BLANK).unwrap_or(own.len());
        let behind = own.get(end..).unwrap_or_default();
        own = behind.trim_start_matches(BLANK);
    }
    own
}

/// The text of a block scalar: of what stands `below` its first line, the lines
/// that are empty or stand far enough in. `header` is the first line from the
/// `|` or the `>` on, and nothing else gives a text. `least` is how far in the
/// text has to stand at least.
pub(super) fn block<'a>(header: &str, below: &'a str, least: usize) -> Option<&'a str> {
    let signs = header.split('#').next()?.trim();
    let least = least.max(1);
    // How far in the text stands, where the first line says it (`|2-`), and
    // else by the first line with something in it.
    let mut wanted = None;
    for sign in signs.strip_prefix(['|', '>'])?.chars() {
        match sign {
            '+' | '-' => {}
            '1'..='9' if wanted.is_none() => {
                let more = usize::try_from(sign.to_digit(10)?).ok()?;
                wanted = Some(least - 1 + more);
            }
            _ => return None,
        }
    }
    let mut end = 0;
    for line in below.split_inclusive('\n') {
        let text = line.trim_start_matches(' ');
        if !text.trim().is_empty() {
            let column = line.len() - text.len();
            if column < *wanted.get_or_insert(column.max(least)) {
                break;
            }
        }
        end += line.len();
    }
    below.get(..end)
}

/// Where the text ends that begins with a quotation mark: the place of the
/// second mark.
fn closing(text: &str) -> Option<usize> {
    let mut bytes = text.bytes().enumerate().peekable();
    let (_, mark) = bytes.next()?;
    while let Some((at, byte)) = bytes.next() {
        if byte == b'\\' && mark == b'"' {
            bytes.next();
        } else if byte == mark {
            // `''` is one mark within the text.
            let twice = mark == b'\'' && bytes.next_if(|(_, next)| *next == mark).is_some();
            if !twice {
                return Some(at);
            }
        }
    }
    None
}

/// How far a text without quotes goes in its line: to a comment, to the `:`
/// behind a name, and within brackets to the next of their signs.
fn plain_end(line: &str, in_brackets: bool) -> usize {
    let is_sign = |byte: u8| in_brackets && matches!(byte, b',' | b'[' | b']' | b'{' | b'}');
    let mut before = None;
    for (at, byte) in line.bytes().enumerate() {
        let next = line.as_bytes().get(at + 1).copied();
        let ends = match byte {
            b'#' => before.is_some_and(is_blank),
            b':' => next.is_none_or(|b| is_blank(b) || is_sign(b)),
            _ => is_sign(byte),
        };
        if ends {
            return at;
        }
        before = Some(byte);
    }
    line.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A node in one line: texts in `<>` with their line in front, and with a
    /// `=` behind it where they stand without quotes.
    fn shown(tree: &Tree<'_>, id: Id) -> String {
        let text = |text: &Text<'_>| {
            let sign = if text.plain { "=" } else { "" };
            format!("{}{sign}<{}>", text.line, text.raw)
        };
        match tree.nodes.get(id).unwrap() {
            Node::Text(own) => text(own),
            Node::List(items, _) => {
                let items: Vec<String> = items.iter().map(|id| shown(tree, *id)).collect();
                format!("[{}]", items.join(", "))
            }
            Node::Map(pairs) => {
                let pairs: Vec<String> = pairs
                    .iter()
                    .map(|(name, id)| format!("{}: {}", text(name), shown(tree, *id)))
                    .collect();
                format!("{{{}}}", pairs.join(", "))
            }
        }
    }

    fn read(data: &str) -> String {
        let tree = Tree::read(data);
        let mut parts: Vec<String> = tree.documents.iter().map(|id| shown(&tree, *id)).collect();
        if tree.is_cut() {
            parts.push("CUT".into());
        }
        parts.join(" | ")
    }

    #[test]
    fn maps_and_lists_have_their_lines() {
        for (data, wanted) in [
            ("a: b\nc: d\n", "{1=<a>: 1=<b>, 2=<c>: 2=<d>}"),
            ("- a\n-   b\n", "[1=<a>, 2=<b>]"),
            // A list may stand as far left as its name, and on the same line
            // as another.
            (
                "a:\n- b\n- c\nd: e\n",
                "{1=<a>: [2=<b>, 3=<c>], 4=<d>: 4=<e>}",
            ),
            (
                "a:\n  - - b\n    - c\n  - d\n",
                "{1=<a>: [[2=<b>, 3=<c>], 4=<d>]}",
            ),
            (
                "- a: b\n  c: d\n-\n  e: f\n",
                "[{1=<a>: 1=<b>, 2=<c>: 2=<d>}, {4=<e>: 4=<f>}]",
            ),
            // Nothing, where nothing is written.
            ("a:\nb:\n  c:\n", "{1=<a>: 2=<>, 2=<b>: {3=<c>: 4=<>}}"),
            ("- \n- a\n", "[2=<>, 2=<a>]"),
            // Names with quotes, with blanks, and with a colon in them.
            (
                "\"a b\" : c\n'it''s': d\n",
                "{1<a b>: 1=<c>, 2<it''s>: 2=<d>}",
            ),
            (
                "a b: c\nhttp://x: y\n",
                "{1=<a b>: 1=<c>, 2=<http://x>: 2=<y>}",
            ),
            // Line ends of Windows.
            ("a: b\r\nc:\r\n  - d\r\n", "{1=<a>: 1=<b>, 2=<c>: [3=<d>]}"),
        ] {
            assert_eq!(read(data), wanted, "{data}");
        }
    }

    #[test]
    fn a_comment_is_nothing() {
        for (data, wanted) in [
            ("# a: b\n", ""),
            ("a: b # c: d\n", "{1=<a>: 1=<b>}"),
            ("a: # c\n  # d: e\n  f: g\n", "{1=<a>: {3=<f>: 3=<g>}}"),
            ("a: b#c\n", "{1=<a>: 1=<b#c>}"),
            ("a: 'b # c' # d\n", "{1=<a>: 1<b # c>}"),
            ("- a\n# - b\n  # - c\n- d\n", "[1=<a>, 4=<d>]"),
            // It ends a text without quotes.
            ("a: b\n  # c\n  d\n", "{1=<a>: 1=<b>} | CUT"),
        ] {
            assert_eq!(read(data), wanted, "{data}");
        }
    }

    #[test]
    fn a_block_scalar_is_one_text() {
        for (data, wanted) in [
            (
                "a: |\n  b: c\n  - d\ne: f\n",
                "{1=<a>: 2<  b: c\n  - d\n>, 4=<e>: 4=<f>}",
            ),
            (
                "a: >-  # b\n\n  c\n\n  # d\n e\n",
                "{1=<a>: 2<\n  c\n\n  # d\n>} | CUT",
            ),
            ("a: |+\nb: c\n", "{1=<a>: 2<>, 2=<b>: 2=<c>}"),
            ("- |\n a\n- b\n", "[2< a\n>, 3=<b>]"),
            // The first line says that the text begins one blank in.
            (
                "a: |1\n   b\n c\nd: e\n",
                "{1=<a>: 2<   b\n c\n>, 4=<d>: 4=<e>}",
            ),
            ("a: !vault |\n  b\n", "{1=<a>: 2<  b\n>}"),
            ("a: |", "{1=<a>: 1<>}"),
            ("a: |b\n  c\n", "{1=<a>: 2=<>} | CUT"),
        ] {
            assert_eq!(read(data), wanted, "{data}");
        }
    }

    #[test]
    fn a_text_over_several_lines_is_one() {
        for (data, wanted) in [
            (
                "a: b\n  c\n\n  d\ne: f\n",
                "{1=<a>: 1=<b\n  c\n\n  d>, 5=<e>: 5=<f>}",
            ),
            ("a:\n  b\n  c\n", "{1=<a>: 2=<b\n  c>}"),
            (
                "a: \"b: c\n  d\\\" # e\"\nf: g\n",
                "{1=<a>: 1<b: c\n  d\\\" # e>, 3=<f>: 3=<g>}",
            ),
            ("a: 'b''\n  c'\n", "{1=<a>: 1<b''\n  c>}"),
        ] {
            assert_eq!(read(data), wanted, "{data}");
        }
    }

    #[test]
    fn brackets_hold_maps_and_lists() {
        for (data, wanted) in [
            ("a: {b: c, d: e}\n", "{1=<a>: {1=<b>: 1=<c>, 1=<d>: 1=<e>}}"),
            (
                "a: {\n  b: [c, d,\n e], # f\n  \"g\":h}\ni: j\n",
                "{1=<a>: {2=<b>: [2=<c>, 2=<d>, 3=<e>], 4<g>: 4=<h>}, 5=<i>: 5=<j>}",
            ),
            ("- {a: b}\n- []\n- {}\n", "[{1=<a>: 1=<b>}, [], {}]"),
            // A name without a value, a pair in a list, and a colon that
            // belongs to a word.
            (
                "[{a, b: }, c: d, e:f]\n",
                "[{1=<a>: 1=<>, 1=<b>: 1=<>}, {1=<c>: 1=<d>}, 1=<e:f>]",
            ),
            // The variable of a template without quotes around it is a text.
            ("a: {{ b }}-c # d\n", "{1=<a>: 1=<{{ b }}-c>}"),
            ("a: [{{ b }}, c]\n", "{1=<a>: [1=<{{ b }}>, 1=<c>]}"),
            ("a: [{{ b\n", "{1=<a>: [1=<>]} | CUT"),
            ("a: [b\nc: d\n", "{1=<a>: [{1=<b\nc>: 2=<d>}]} | CUT"),
            ("a: {b: c]\n", "{1=<a>: {1=<b>: 1=<c>}} | CUT"),
        ] {
            assert_eq!(read(data), wanted, "{data}");
        }
    }

    #[test]
    fn anchors_aliases_tags_and_documents() {
        for (data, wanted) in [
            ("a: &x b\nc: *x\n", "{1=<a>: 1=<b>, 2=<c>: 1=<b>}"),
            (
                "a: &x\n  b: c\nd: [*x]\n",
                "{1=<a>: {2=<b>: 2=<c>}, 3=<d>: [{2=<b>: 2=<c>}]}",
            ),
            (
                "- &x\n  a: b\n- &y {c: d}\n- *y\n",
                "[{2=<a>: 2=<b>}, {3=<c>: 3=<d>}, {3=<c>: 3=<d>}]",
            ),
            (
                "a: !!str no\nb: !<tag:x> c\nd: !e\n- f\n",
                "{1=<a>: 1=<no>, 2=<b>: 2=<c>, 3=<d>: [4=<f>]}",
            ),
            ("a: *x\n", "{1=<a>: 1=<>} | CUT"),
            (
                "%YAML 1.2\n---\na: b\n...\n--- # c\n- d\n---\n",
                "{3=<a>: 3=<b>} | [6=<d>]",
            ),
            ("--- a\n--- |\n b\n", "1=<a> | 3< b\n>"),
        ] {
            assert_eq!(read(data), wanted, "{data}");
        }
    }

    #[test]
    fn what_is_no_yaml_ends_the_reading() {
        for (data, wanted) in [
            // What stands in front of it is kept.
            ("a: b\n c: d\n", "{1=<a>: 1=<b\n c>} | CUT"),
            ("a:\n   b: c\n  d: e\n", "{1=<a>: {2=<b>: 2=<c>}} | CUT"),
            ("a: b\n\tc: d\n", "{1=<a>: 1=<b>} | CUT"),
            ("a: - b\n", "{1=<a>: 1=<>} | CUT"),
            ("a: b: c\n", "{1=<a>: 1=<b>} | CUT"),
            ("a: \"b\nc: d\n", "{1=<a>: 1=<>} | CUT"),
            ("? a\n: b\n", "1=<> | CUT"),
            ("a: @b\n", "{1=<a>: 1=<>} | CUT"),
            ("a: b\n- c\n", "{1=<a>: 1=<b>} | CUT"),
            ("a: \"b\" c\n", "{1=<a>: 1<b>} | CUT"),
        ] {
            assert_eq!(read(data), wanted, "{data}");
        }
    }

    #[test]
    fn a_list_on_one_line_and_a_tag_of_one_program_are_known() {
        let data =
            "a: [b, 'c']\nd: [e,\n f]\ng: !Ref h\ni: !If [j, k]\nl: !!str m\nn:\n- o\np: [q: r]\n";
        let tree = Tree::read(data);
        let map = tree.map(tree.documents[0]);
        let of = |name: &str| map[name].1;
        let one_line = tree.one_line(of("a")).unwrap();
        assert_eq!((one_line.line, one_line.raw), (1, "[b, 'c']"));
        for name in ["d", "g", "l", "n", "p"] {
            assert_eq!(tree.one_line(of(name)), None, "{name}");
        }
        for (name, (_, id)) in &map {
            assert_eq!(tree.is_tagged(*id), ["g", "i"].contains(name), "{name}");
        }
    }

    #[test]
    fn the_pairs_of_a_map_keep_their_order_and_come_twice() {
        let data = "x: &x\n  c: 1\n  a: 2\ny:\n  b: 3\n  a: 4\n  <<: *x\n  b: 5\n";
        let tree = Tree::read(data);
        let id = tree.map(tree.documents[0])["y"].1;
        let pairs: Vec<String> = tree
            .pairs(id)
            .iter()
            .map(|(name, id)| format!("{} {}: {}", name.line, name.raw, shown(&tree, *id)))
            .collect();
        assert_eq!(
            pairs,
            ["5 b: 5=<3>", "6 a: 6=<4>", "8 b: 8=<5>", "2 c: 2=<1>"]
        );
        // The first node is a text.
        assert!(tree.text(0).is_some() && tree.pairs(0).is_empty());
    }

    /// The names of a map with their lines and values.
    fn names(data: &str, name: &str) -> Vec<String> {
        let tree = Tree::read(data);
        let mut map = tree.map(tree.documents[0]);
        if !name.is_empty() {
            map = tree.map(map[name].1);
        }
        let one =
            |(name, (line, id)): (&str, (u32, Id))| format!("{line} {name}: {}", shown(&tree, id));
        map.into_iter().map(one).collect()
    }

    #[test]
    fn of_two_pairs_with_one_name_the_last_one_counts() {
        assert_eq!(
            names("a: b\nc: d\na: e\n", ""),
            ["3 a: 3=<e>", "2 c: 2=<d>"]
        );
        // What a map brings in from others counts after its own, and of
        // several maps the first one counts.
        let data = "x: &x {a: 1, b: 1, c: 1}\ny: &y {<<: *x, b: 2, d: 2}\none:\n  a: 3\n  <<: *y\ntwo:\n  <<: [*x, *y]\n  \"<<\": 4\n";
        assert_eq!(
            names(data, "one"),
            ["4 a: 4=<3>", "2 b: 2=<2>", "1 c: 1=<1>", "2 d: 2=<2>"]
        );
        assert_eq!(
            names(data, "two"),
            [
                "8 <<: 8=<4>",
                "1 a: 1=<1>",
                "1 b: 1=<1>",
                "1 c: 1=<1>",
                "2 d: 2=<2>"
            ]
        );
        // Neither a list nor a text has names, and a map has no items.
        let tree = Tree::read("- a\n");
        assert!(tree.map(tree.documents[0]).is_empty());
        let tree = Tree::read("a: b\n");
        assert!(tree.items(tree.documents[0]).is_empty() && tree.text(9).is_none());
    }

    #[test]
    fn no_text_takes_long_or_goes_too_deep() {
        let begin = crate::worktime::used();
        for (data, is_cut) in [
            ("- ".repeat(100_000), true),
            ("[".repeat(100_000), true),
            ("{a: ".repeat(100_000), true),
            (format!("[{}]", "a,".repeat(200_000)), false),
            (format!("[{}]", "a,".repeat(MOST + 1)), true),
            (format!("a: {}\n", "b ".repeat(500_000)), false),
            (format!("a: |\n{}", " b\n".repeat(500_000)), false),
            (format!("a: b\n{}", " c\n".repeat(300_000)), false),
            (format!("{}a: b\n", "\n".repeat(500_000)), false),
        ] {
            assert_eq!(Tree::read(&data).is_cut(), is_cut, "{}", &data[..20]);
        }
        let used = crate::worktime::used() - begin;
        assert!(used.as_secs() < 60, "{used:?}");
    }

    #[test]
    fn a_text_that_is_cut_anywhere_breaks_nothing() {
        let data = "%YAML 1.2\n--- # é\n- &a {b: [c, 'd''é'], \"e\\\"\": *f}\n- g: |2-\n    é\n  h: >\n   i\n  j:\n  - !k l\n    m # n\n...\n";
        for end in (0..=data.len()).filter(|end| data.is_char_boundary(*end)) {
            for behind in ["", "\n", "é", ":", "\"", "}", "\r", "\t- "] {
                let _ = read(&format!("{}{behind}", &data[..end]));
            }
        }
    }
}
