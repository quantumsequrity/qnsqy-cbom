//! Settings of Elasticsearch and Cassandra in a file that has another name:
//! a copy, a template of Ansible, the values of a chart, a ConfigMap.
//!
//! Each map that holds the settings of one of the two is a part of its own, so
//! that a switch in one of them says nothing of another one.
use super::super::{by_line, settings_of, trim, yaml, Row};
use super::{has_tls, CLIENTS, NODES};
use crate::model::Found;
use std::borrow::Cow;
use std::collections::HashSet;

/// What stands in a text with such settings, in lower case.
pub(super) const WORDS: &[&str] = &[
    "xpack.security",
    "xpack:",
    "client_encryption_options",
    "server_encryption_options",
];

/// How many of these parts a file may have, and how deep texts may stand in
/// one another (a file in a ConfigMap in a list of a template).
const MOST_PARTS: usize = 256;
const DEEPEST: usize = 4;

/// The settings of one server.
pub(super) struct Part<'a> {
    pub(super) product: &'static str,
    pub(super) rows: Vec<Row<'a>>,
    /// The text that they stand in, and the number of its first line
    pub(super) data: &'a str,
    pub(super) first: u32,
    /// They are a whole file. Of others, such as those that an operator of
    /// Kubernetes takes, it is not known what the server gets besides.
    pub(super) own: bool,
}

/// The parts of a file.
#[derive(Default)]
pub(super) struct Parts<'a> {
    pub(super) all: Vec<Part<'a>>,
    /// Something was not read
    pub(super) cut: bool,
    /// There are more parts than are read
    full: bool,
    /// How many nodes were looked at
    seen: usize,
}

/// Whether a file is one in YAML by its name, or the template or the copy of
/// one (`node.yml.j2`). The file of ScyllaDB has the names of Cassandra, and
/// others below them.
pub(super) fn may_hold(name: &str) -> bool {
    !name.starts_with("scylla") && name.split('.').skip(1).any(|e| matches!(e, "yml" | "yaml"))
}

/// The product whose settings these are.
fn product(rows: &[Row<'_>]) -> Option<&'static str> {
    let any = |is: &dyn Fn(&str, &str) -> bool| {
        rows.iter()
            .filter_map(|(_, key, _)| key.rsplit_once('.'))
            .any(|(scope, field)| is(scope, field))
    };
    let of_nodes = |scope: &str| NODES.first() == Some(&scope);
    if any(&|scope, field| {
        scope.starts_with("xpack.security.")
            && has_tls("Elasticsearch", scope)
            && matches!(field, "enabled" | "supported_protocols" | "cipher_suites")
    }) {
        return Some("Elasticsearch");
    }
    let of_cassandra = any(&|scope, field| {
        (scope == CLIENTS || of_nodes(scope))
            && matches!(
                field,
                "enabled"
                    | "optional"
                    | "internode_encryption"
                    | "protocol"
                    | "accepted_protocols"
                    | "cipher_suites"
            )
    });
    let of_scylla = any(&|scope, field| {
        (scope == CLIENTS || of_nodes(scope))
            && matches!(field, "priority_string" | "certificate" | "keyfile")
    });
    (of_cassandra && !of_scylla).then_some("Cassandra")
}

/// The part of a text that a map takes up which begins on this line: up to the
/// next line that stands less far in, or the next document.
fn lines_of_map<'a>(at: &Place<'a>, line: u32) -> &'a str {
    let skipped = usize::try_from(line.saturating_sub(at.first)).unwrap_or(0);
    let start = at.starts.get(skipped).copied().unwrap_or(0);
    let below = at.data.get(start..).unwrap_or(at.data);
    let mut within = None;
    let mut end = 0;
    for raw in below.split_inclusive('\n') {
        let words = raw.trim_start();
        let indent = raw.len() - words.len();
        let least = *within.get_or_insert(indent + usize::from(words.starts_with("- ")));
        let ends = !words.is_empty() && !words.starts_with('#') && indent < least;
        if end > 0 && (ends || raw.starts_with("---")) {
            break;
        }
        end += raw.len();
    }
    below.get(..end).unwrap_or(below)
}

impl<'a> Parts<'a> {
    fn add(&mut self, rows: Vec<Row<'a>>, data: &'a str, first: u32, own: bool) -> bool {
        let Some(product) = product(&rows) else {
            return false;
        };
        self.all.push(Part {
            product,
            rows,
            data,
            first,
            own,
        });
        true
    }

    /// A text in YAML: a file, or a file that is written inside of one.
    fn text(&mut self, data: &'a str, first: u32, tree: &yaml::Tree<'a>, deep: usize) {
        if deep > DEEPEST {
            self.cut = true;
            return;
        }
        if tree.is_cut() {
            // A template, or the text ends too early. Each document is read by
            // itself.
            let documents = documents_of(data, first);
            if documents.len() > 1 {
                for (line, raw) in documents {
                    let plain = false;
                    let tree = yaml::Tree::within(yaml::Text { line, raw, plain });
                    self.text(raw, line, &tree, deep + 1);
                }
                return;
            }
            // Which item of a list or which map a line belongs to cannot be
            // told line by line.
            self.cut |= names_a_block_again_or_deeper(data);
            let mut told = Found::default();
            let mut rows = by_line(data, first, true, &mut told);
            for (_, _, value) in &mut rows {
                *value = trim(value);
            }
            let texts: Vec<(u32, &'a str)> = rows
                .iter()
                .filter(|(_, _, value)| value.contains('\n'))
                .map(|(line, _, value)| (*line, *value))
                .collect();
            if self.add(rows, data, first, true) {
                self.cut |= told.partly_read;
                return;
            }
            for (line, raw) in texts {
                self.inner(line, raw, deep);
            }
            return;
        }
        let mut seen = HashSet::new();
        let ends = data.match_indices('\n').map(|(at, _)| at + 1);
        let at = Place {
            data,
            first,
            starts: std::iter::once(0).chain(ends).collect(),
            deep,
        };
        for id in tree.documents() {
            self.node(tree, *id, &at, true, &mut seen);
        }
    }

    fn inner(&mut self, line: u32, raw: &'a str, deep: usize) {
        if raw.contains('\n') && super::network::mentions(raw, WORDS) {
            let plain = false;
            let text = yaml::Text { line, raw, plain };
            let tree = yaml::Tree::within(text);
            self.text(raw, line, &tree, deep + 1);
        }
    }

    /// Look for these settings in a node and in all below it. Whether the node
    /// itself holds them.
    fn node(
        &mut self,
        tree: &yaml::Tree<'a>,
        id: yaml::Id,
        at: &Place<'a>,
        own: bool,
        seen: &mut HashSet<yaml::Id>,
    ) -> bool {
        if self.all.len() >= MOST_PARTS {
            self.full = true;
            self.cut = true;
            return false;
        }
        // An alias names a node again.
        if tree.is_tagged(id) || !seen.insert(id) {
            return false;
        }
        if let Some(text) = tree.text(id) {
            if !text.plain {
                self.inner(text.line, text.raw, at.deep);
            }
            return false;
        }
        for item in tree.items(id) {
            self.node(tree, *item, at, false, seen);
        }
        let pairs = tree.pairs(id);
        let begins = |name: &str| {
            let name = trim(name).to_ascii_lowercase();
            name == "xpack"
                || name.starts_with("xpack.")
                || name == CLIENTS
                || NODES.first() == Some(&name.as_str())
        };
        if pairs.iter().any(|(name, _)| begins(name.raw)) {
            let line = pairs.first().map_or(at.first, |(name, _)| name.line);
            let (mut rows, cut) = settings_of(tree, id, line, at.data.len(), &mut self.seen);
            for (_, _, value) in &mut rows {
                *value = trim(value);
            }
            // Only for a part that is kept: a line can hold very many maps.
            let data = if product(&rows).is_some() {
                lines_of_map(at, line)
            } else {
                ""
            };
            if self.add(rows, data, line, own) {
                self.cut |= cut;
                return true;
            }
        }
        for (name, value) in pairs {
            if !trim(name.raw).starts_with("scylla") {
                self.node(tree, value, at, false, seen);
            }
        }
        false
    }
}

/// The text that a node stands in.
struct Place<'a> {
    data: &'a str,
    first: u32,
    /// Where each of its lines begins
    starts: Vec<usize>,
    deep: usize,
}

/// The documents of a text in YAML, each with the number of its first line.
fn documents_of(data: &str, first: u32) -> Vec<(u32, &str)> {
    let mut all = Vec::new();
    let (mut start, mut begins, mut at) = (0, first, 0);
    for (line, raw) in (first..).zip(data.split_inclusive('\n')) {
        at += raw.len();
        if raw.trim_end() == "---" {
            all.extend(data.get(start..at - raw.len()).map(|text| (begins, text)));
            (start, begins) = (at, line.saturating_add(1));
        }
    }
    all.extend(data.get(start..).map(|text| (begins, text)));
    all.retain(|(_, text)| !text.trim().is_empty());
    all
}

/// Whether a block of Cassandra stands in a text more than once, or whether
/// settings of one of the two products stand below another name.
fn names_a_block_again_or_deeper(data: &str) -> bool {
    let mut seen = HashSet::new();
    data.lines().any(|raw| {
        let words = raw.trim_start();
        let own = words.strip_prefix("- ").unwrap_or(words).trim_start();
        let name = trim(own.split(':').next().unwrap_or("")).to_ascii_lowercase();
        let block = name == CLIENTS || NODES.first() == Some(&name.as_str());
        let deeper = own.len() < raw.len() && (block || name.starts_with("xpack.security"));
        deeper || (block && !seen.insert(name))
    })
}

/// The marks around what the programs for templates replace: Jinja (Ansible),
/// Go (Helm) and ERB (Puppet, Chef).
const MARKS: [(&str, &str); 4] = [("{%", "%}"), ("{#", "#}"), ("{{", "}}"), ("<%", "%>")];

/// Whether what stands between `{{` and `}}` is a comment or a command, and not
/// a value.
fn is_a_command(inside: &str) -> bool {
    let inside = inside.trim_start_matches('-').trim_start();
    let word = inside.split(|sign: char| !sign.is_alphanumeric()).next();
    inside.starts_with("/*")
        || inside.starts_with('$') && inside.chars().take(256).any(|sign| sign == '=')
        || matches!(
            word,
            Some(
                "if" | "else"
                    | "end"
                    | "range"
                    | "with"
                    | "define"
                    | "block"
                    | "template"
                    | "include"
                    | "toYaml"
                    | "tpl"
            )
        )
}

/// A text without the lines that hold nothing but commands and comments of a
/// template, each other line where it was. What is left is most often YAML. And
/// whether the template chooses between two texts.
pub(super) fn without_commands(data: Cow<'_, str>) -> (Cow<'_, str>, bool) {
    let has_marks = MARKS.iter().any(|(opens, _)| data.contains(opens));
    if !has_marks || !super::network::mentions(&data, WORDS) {
        return (data, false);
    }
    let mut left = String::with_capacity(data.len());
    let mut chooses = false;
    // Where each mark ends next, so that no part of the text is searched twice.
    let mut ends: [Option<usize>; MARKS.len()] = [Some(0); MARKS.len()];
    let mut at = 0;
    while at < data.len() {
        let mut here = at;
        let mut commands = false;
        // Whether nothing but commands stands up to the end of the line.
        let alone = loop {
            let rest = data.get(here..).unwrap_or("");
            let words = rest.trim_start_matches([' ', '\t', '\r']);
            here += rest.len() - words.len();
            if words.is_empty() || words.starts_with('\n') {
                break commands;
            }
            let mark = MARKS
                .iter()
                .zip(&mut ends)
                .find(|((opens, _), _)| words.starts_with(opens));
            let Some(((opens, closes), end)) = mark else {
                break false;
            };
            let start = here + opens.len();
            if end.is_some_and(|end| end < start) {
                let below = data.get(start..).unwrap_or("");
                *end = below.find(closes).map(|found| start + found);
            }
            let Some(end) = *end else {
                break false;
            };
            let inside = data.get(start..end).unwrap_or("");
            let value = match *opens {
                "{{" => !is_a_command(inside),
                "<%" => inside.starts_with('='),
                _ => false,
            };
            if value {
                break false;
            }
            let word = inside.trim_start_matches(['-', '+', ' ', '\t']);
            chooses |= *opens != "{#" && word.starts_with("el");
            commands = true;
            here = end + closes.len();
        };
        let rest = data.get(at..).unwrap_or("");
        let line = rest.find('\n').map_or(rest.len(), |end| end + 1);
        if alone {
            let taken = data.get(at..here).unwrap_or("");
            left.extend(taken.chars().filter(|sign| *sign == '\n'));
            at = here;
            if data.get(at..).is_some_and(|rest| rest.starts_with('\n')) {
                left.push('\n');
                at += 1;
            }
        } else {
            left.push_str(rest.get(..line).unwrap_or(rest));
            at += line;
        }
    }
    (Cow::Owned(left), chooses)
}

/// The parts of a file that hold settings of the two products. In a template
/// that `chooses`, a switch that stands there twice says nothing.
pub(super) fn parts(data: &str, chooses: bool) -> Parts<'_> {
    let mut parts = Parts::default();
    if super::network::mentions(data, WORDS) {
        parts.text(data, 1, &yaml::Tree::read(data), 0);
    }
    parts.cut |= chooses
        && parts.all.iter().any(|part| {
            let mut seen = HashSet::new();
            part.rows.iter().any(|(_, key, _)| {
                let field = key.rsplit('.').next().unwrap_or(key);
                matches!(field, "enabled" | "optional" | "internode_encryption")
                    && !seen.insert(key)
            })
        });
    parts
}

/// What is left of a file for the general reader of TLS settings, with a blank
/// line in place of each setting that is read here; `None` when so many parts
/// stand there that not all of them were looked at, which is said.
pub(super) fn without_them(data: Cow<'_, str>) -> Option<Cow<'_, str>> {
    let (plain, chooses) = without_commands(Cow::Borrowed(&data));
    let parts = parts(&plain, chooses);
    if parts.all.is_empty() {
        // Without what stands in a comment of the template.
        return Some(match plain {
            Cow::Owned(plain) => Cow::Owned(plain),
            Cow::Borrowed(_) => data,
        });
    }
    if parts.full {
        return None;
    }
    let mut taken = HashSet::new();
    let mut lists = HashSet::new();
    for part in &parts.all {
        for (line, key, _) in &part.rows {
            if key
                .rsplit_once('.')
                .is_some_and(|(scope, _)| has_tls(part.product, scope))
            {
                taken.insert(*line);
                lists.insert(line.saturating_sub(1));
            }
        }
    }
    let mut left = String::with_capacity(data.len());
    for (line, raw) in (1u32..).zip(plain.split_inclusive('\n')) {
        let code = raw.split('#').next().unwrap_or("");
        let (name, value) = code.split_once(':').unwrap_or((code, ""));
        let name = trim(name);
        // The names of the two products would give theirs to other settings.
        let of_the_product = name.starts_with("xpack.security")
            || value.trim().is_empty() && (name == CLIENTS || NODES.first() == Some(&name));
        // The name of a list stands above its first item.
        let of_a_list = lists.contains(&line)
            && ["protocol", "cipher"]
                .iter()
                .any(|word| name.contains(word));
        if !(taken.contains(&line) || of_a_list || of_the_product) {
            left.push_str(raw);
        } else if raw.ends_with('\n') {
            left.push('\n');
        }
    }
    Some(Cow::Owned(left))
}

#[cfg(test)]
mod tests {
    use crate::model::{AssetKind, Found};
    use crate::readers::network::scan;

    const DES3: &str = "TLS_RSA_WITH_3DES_EDE_CBC_SHA";
    const RC4: &str = "TLS_RSA_WITH_RC4_128_SHA";

    /// What a file says of TLS: the product and the line of each entry, and
    /// the switch that is off, or the suites or versions that are in use.
    fn told_by(found: &Found) -> Vec<String> {
        let mut all: Vec<(u32, String)> = Vec::new();
        for asset in &found.assets {
            let AssetKind::Protocol(protocol) = &asset.kind else {
                continue;
            };
            let line = asset.occurrences[0].line.unwrap();
            let says = |name: &str| asset.properties.get(name).cloned();
            let suites = protocol.cipher_suites.iter();
            let suites: Vec<&str> = suites.filter_map(|suite| suite.name.as_deref()).collect();
            let words = match says("tls.switchedOff") {
                Some(off) => {
                    assert!(suites.is_empty() && says("tls.versions").is_none());
                    let server = says("protocol.noEncryption").map_or("", |_| ", no encryption");
                    format!("off: {off}{server}")
                }
                None if suites.is_empty() => says("tls.versions").unwrap(),
                None => suites.join(" "),
            };
            let product = says("tls.product").unwrap();
            all.push((line, format!("{line} {product} {words}")));
        }
        all.sort();
        all.into_iter().map(|(_, words)| words).collect()
    }

    fn told(name: &str, text: &str) -> Vec<String> {
        let found = scan(name, text);
        assert!(!found.partly_read, "{name}: {text}");
        told_by(&found)
    }

    #[test]
    fn the_switch_of_elasticsearch_counts_in_a_file_with_any_name() {
        let on = [
            "3 Elasticsearch TLS 1.0".to_string(),
            format!("5 Elasticsearch {DES3} {RC4}"),
        ];
        let off = |says: &str| {
            vec![format!(
                "2 Elasticsearch off: {says}, line 2, no encryption"
            )]
        };
        for block in ["http", "transport"] {
            for (switch, wanted) in [
                ("enabled: true", on.to_vec()),
                ("enabled: true # false", on.to_vec()),
                ("enabled: false", off("enabled: false")),
                ("enabled: \"false\"", off("enabled: false")),
                ("enabled: 'false' # true", off("enabled: false")),
                (
                    "# enabled: true",
                    vec!["3 Elasticsearch off: enabled is not set".to_string()],
                ),
            ] {
                let text = format!("xpack.security.{block}.ssl:\n  {switch}\n  supported_protocols: [TLSv1.0]\n  cipher_suites:\n    - {DES3}\n    - {RC4}\n");
                for name in [
                    "node.yml",
                    "es-a.yaml",
                    "elasticsearch.yml.j2",
                    "ELASTIC.YML",
                ] {
                    assert_eq!(told(name, &text), wanted, "{name}: {text}");
                }
                // The same with every name in one line, and one below the other.
                let dotted = text
                    .replace(&format!("xpack.security.{block}.ssl:\n"), "a.b: 1\n")
                    .replace(
                        "  enabled",
                        &format!("  xpack.security.{block}.ssl.enabled"),
                    )
                    .replace("  sup", &format!("  xpack.security.{block}.ssl.sup"))
                    .replace("  cip", &format!("  xpack.security.{block}.ssl.cip"))
                    .replace("\n  ", "\n");
                assert_eq!(told("node.yml", &dotted), wanted, "{dotted}");
                let nested = text.replace(
                    &format!("xpack.security.{block}.ssl:"),
                    &format!("xpack: {{security.{block}.ssl.key: a}}\nxpack.security.{block}.ssl:"),
                );
                let below = told("node.yml", &nested).len();
                assert_eq!(below, wanted.len(), "{nested}");
            }
        }
        let nested = format!("xpack:\n  security:\n    http:\n      ssl:\n        enabled: false\n        cipher_suites: [{DES3}]\n");
        let wanted = "5 Elasticsearch off: enabled: false, line 5, no encryption";
        assert_eq!(told("node.yml", &nested), [wanted]);
    }

    #[test]
    fn the_last_switch_of_elasticsearch_counts_and_the_one_above_all_of_them() {
        // `fromXContent` of `Settings.java` puts one value after the other
        // into a table by their whole names.
        let text = format!("xpack.security.http.ssl:\n  enabled: false\n  cipher_suites: [{DES3}]\nxpack.security.http.ssl.enabled: true\n");
        assert_eq!(told("node.yml", &text), [format!("3 Elasticsearch {DES3}")]);
        let text = format!("xpack.security.enabled: false\n{text}network.host: 0.0.0.0\n");
        assert_eq!(
            told("node.yml", &text),
            ["1 Elasticsearch off: xpack.security.enabled: false, line 1, no encryption"]
        );
        // One part off, and the other one on.
        let text = format!("xpack.security.http.ssl.enabled: false\nxpack.security.http.ssl.cipher_suites: [{DES3}]\nxpack.security.transport.ssl.enabled: true\nxpack.security.transport.ssl.cipher_suites: [{RC4}]\n");
        assert_eq!(
            told("node.yml", &text),
            [
                "1 Elasticsearch off: enabled: false, line 1".to_string(),
                format!("4 Elasticsearch {RC4}")
            ]
        );
    }

    #[test]
    fn the_switches_of_cassandra_count_in_a_file_with_any_name() {
        let text = |clients: &str, nodes: &str| {
            format!("rpc_address: 10.0.0.1\nclient_encryption_options:\n  {clients}\n  protocol: TLSv1\nserver_encryption_options:\n  {nodes}\n  cipher_suites: [{RC4}]\n")
        };
        let (on, encrypted) = (
            "4 Cassandra TLS 1.0".to_string(),
            format!("7 Cassandra {RC4}"),
        );
        let (all, none) = ("internode_encryption: all", "internode_encryption: none");
        let clients_off = "3 Cassandra off: enabled: false, line 3";
        let nodes_off = "6 Cassandra off: internode_encryption: none, line 6";
        for (clients, nodes, wanted) in [
            ("enabled: true", all, vec![on.clone(), encrypted.clone()]),
            (
                "enabled: false",
                all,
                vec![clients_off.into(), encrypted.clone()],
            ),
            (
                "enabled: \"false\"",
                all,
                vec![clients_off.into(), encrypted.clone()],
            ),
            ("enabled: true", none, vec![on.clone(), nodes_off.into()]),
            (
                "enabled: true",
                "internode_encryption: \"none\"",
                vec![on, nodes_off.into()],
            ),
            (
                "enabled: false",
                none,
                vec![format!("{clients_off}, no encryption"), nodes_off.into()],
            ),
            (
                "# enabled: true",
                all,
                vec!["4 Cassandra off: enabled is not set".into(), encrypted],
            ),
        ] {
            for name in ["ring.yaml", "cassandra-node1.yml"] {
                assert_eq!(
                    told(name, &text(clients, nodes)),
                    wanted,
                    "{clients}, {nodes}"
                );
            }
        }
        // SnakeYAML keeps the last of two blocks.
        let off =
            format!("client_encryption_options:\n  enabled: false\n  cipher_suites: [{DES3}]\n");
        let on = format!("client_encryption_options:\n  enabled: true\n  cipher_suites: [{RC4}]\n");
        assert_eq!(
            told("ring.yaml", &format!("{off}{on}")),
            [format!("6 Cassandra {RC4}")]
        );
        assert_eq!(
            told("ring.yaml", &format!("{on}{off}")),
            ["5 Cassandra off: enabled: false, line 5, no encryption"]
        );
    }

    #[test]
    fn each_server_of_a_file_has_switches_of_its_own() {
        // In a chart: a whole file as a text, beside settings of others.
        let text = format!("elastic:\n  elasticsearch.yml: |\n    #xpack.security.http.ssl.enabled: true\n    xpack.security.http.ssl:\n      enabled: false\n      cipher_suites:\n        - {DES3}\n  other.yml: |\n    xpack.security.http.ssl:\n      enabled: true\n      cipher_suites:\n        - {RC4}\nweb:\n  nginx.conf: |\n    server {{ listen 443 ssl; ssl_protocols TLSv1; }}\n");
        assert_eq!(
            told("values.yaml", &text),
            [
                "5 Elasticsearch off: enabled: false, line 5, no encryption".to_string(),
                format!("12 Elasticsearch {RC4}"),
                "15 nginx TLS 1.0".to_string(),
            ]
        );
        // In a list: what the server gets besides is not known.
        let node = |on: &str, suite: &str| {
            format!("  - name: a\n    config:\n      xpack.security.transport.ssl.enabled: {on}\n      xpack.security.transport.ssl.cipher_suites: [{suite}]\n")
        };
        let text = format!("nodeSets:\n{}{}", node("false", DES3), node("true", RC4));
        assert_eq!(
            told("nodes.yaml", &text),
            [
                "4 Elasticsearch off: enabled: false, line 4".to_string(),
                format!("9 Elasticsearch {RC4}")
            ]
        );
        // Documents, and one of another product.
        let ring = |on: &str| {
            format!("client_encryption_options:\n  enabled: {on}\n  cipher_suites: [{DES3}]\n---\n")
        };
        let text = format!(
            "{}{}tls:\n  cipher_suites: [{RC4}]\n",
            ring("true"),
            ring("false")
        );
        let found = scan("all.yaml", &text);
        assert_eq!(
            told_by(&found)[..2],
            [
                format!("3 Cassandra {DES3}"),
                "6 Cassandra off: enabled: false, line 6, no encryption".to_string()
            ]
        );
        assert_eq!(told_by(&found).len(), 3);
        assert!(!told_by(&found)[2].contains("Cassandra"));
        // A template, which is no YAML as it stands.
        let text = format!("name: {{{{ name }}}}\n{{% if tls %}}\nclient_encryption_options:\n    enabled: false\n    cipher_suites: [{DES3}]\n{{% endif %}}\n");
        assert_eq!(
            told("ring.yaml.j2", &text),
            ["4 Cassandra off: enabled: false, line 4, no encryption"]
        );
    }

    /// The settings of a ring, `deep` spaces in.
    fn ring(deep: usize, on: bool) -> String {
        let (enabled, nodes) = if on {
            ("true", "all")
        } else {
            ("false", "none")
        };
        let text = format!("client_encryption_options:\n  enabled: {enabled}\n  protocol: TLSv1\nserver_encryption_options:\n  internode_encryption: {nodes}\n  cipher_suites: [{RC4}]\n");
        let lines = text.lines().map(|line| format!("{:deep$}{line}\n", ""));
        lines.collect()
    }

    #[test]
    fn each_server_of_a_template_has_switches_of_its_own() {
        let (on, off) = (ring(0, true), ring(0, false));
        let of = |first: u32, on: bool| {
            if on {
                vec![
                    format!("{} Cassandra TLS 1.0", first + 2),
                    format!("{} Cassandra {RC4}", first + 5),
                ]
            } else {
                vec![
                    format!(
                        "{} Cassandra off: enabled: false, line {0}, no encryption",
                        first + 1
                    ),
                    format!(
                        "{} Cassandra off: internode_encryption: none, line {0}",
                        first + 4
                    ),
                ]
            }
        };
        // Documents, in every order, below commands of Jinja, Go and ERB, and
        // in a file that is no YAML without them either.
        for (opens, closes) in [
            ("{% if a %}", "{% endif %}"),
            ("{{- if .a }}", "{{- end }}"),
            ("<% if @a -%>", "<% end -%>"),
            ("filler: [a", "filler: [b"),
            ("{#", "#}\n---"),
        ] {
            for (one, two) in [(true, false), (false, true)] {
                let text = |on_: bool| if on_ { &on } else { &off };
                let all = format!("{opens}\n---\n{}---\n{}{closes}\n", text(one), text(two));
                let wanted = if opens == "{#" {
                    Vec::new()
                } else {
                    [of(3, one), of(10, two)].concat()
                };
                assert_eq!(told_by(&scan("ring.yaml.j2", &all)), wanted, "{all}");
            }
        }
        // Items of a list, and maps in a map.
        for is_on in [true, false] {
            let wanted: Vec<String> = [of(4, is_on), of(11, !is_on)]
                .concat()
                .iter()
                // Of a part of another map not all is known.
                .map(|said| said.replace(", no encryption", ""))
                .collect();
            let (one, two) = (ring(4, is_on), ring(4, !is_on));
            let maps = format!("{{% if a %}}\nrings:\n  a:\n{one}  b:\n{two}{{% endif %}}\n");
            assert_eq!(told("ring.yaml.j2", &maps), wanted, "{maps}");
            let items = format!(
                "{{% for a in b %}}\nrings:\n  - name: a\n{one}  - name: b\n{two}{{% endfor %}}\n"
            );
            assert_eq!(told("ring.yaml.j2", &items), wanted, "{items}");
        }
        // A value alone on its line is no command.
        let text = "client_encryption_options:\n  enabled:\n    {{ tls }}\n  protocol: TLSv1\n";
        assert_eq!(told("ring.yaml.j2", text), ["4 Cassandra TLS 1.0"]);
    }

    #[test]
    fn a_template_that_leaves_open_what_counts_is_read_in_part() {
        let (on, off) = (ring(0, true), ring(0, false));
        for text in [
            // One of the two is taken by the one who fills it in.
            format!("{{% if a %}}\n{on}{{% else %}}\n{off}{{% endif %}}\n"),
            format!("{{{{ if .a }}}}\n{off}{{{{ else if .b }}}}\n{on}{{{{ end }}}}\n"),
            // No YAML, and more than one ring in it.
            format!("filler: [a\nrings:\n  a:\n{}", ring(4, true)),
            format!("a: {{{{ b }}}}: 'c\n- {}", ring(2, false).trim_start()),
        ] {
            assert!(scan("ring.yaml.j2", &text).partly_read, "{text}");
        }
        // Only the settings beside the ring are chosen.
        let text = format!("{{% if a %}}\na: 1\n{{% else %}}\na: 2\n{{% endif %}}\n{on}");
        assert_eq!(told("ring.yaml.j2", &text).len(), 2);
    }

    #[test]
    fn what_stands_beside_a_server_is_read_too() {
        for is_on in [true, false] {
            let text = format!(
                "{}gateway:\n  tls:\n    cipher_suites: [{DES3}]\n",
                ring(0, is_on)
            );
            let said = told("all.yaml", &text);
            assert_eq!(said.len(), 3, "{said:?}");
            assert!(said[2].contains(DES3) && !said[2].contains("Cassandra"));
        }
    }

    #[test]
    fn very_many_maps_on_one_line_cost_little() {
        let maps = vec!["{client_encryption_options: 1}"; 20_000].join(",");
        let text = format!("[{maps}]\n{}---\n{}", "#\n".repeat(50_000), ring(0, true));
        let start = std::time::Instant::now();
        // A line of this length is passed over, and that is said.
        assert!(scan("all.yaml", &text).partly_read);
        assert!(start.elapsed().as_secs() < 30);
    }

    #[test]
    fn a_file_with_very_many_servers_is_read_in_part_and_says_so() {
        let one = format!("- a:\n    client_encryption_options:\n      enabled: false\n      cipher_suites: [{DES3}]\n");
        let found = scan("all.yaml", &one.repeat(20_000));
        assert!(found.partly_read);
        let said = told_by(&found);
        assert_eq!(said.len(), super::MOST_PARTS);
        assert!(said.iter().all(|one| one.contains("off: enabled: false")));
    }

    #[test]
    fn what_is_cut_off_is_said_and_what_only_looks_alike_is_left() {
        let text = format!(
            "client_encryption_options:\n  enabled: true\n  cipher_suites: [{RC4},\n    TLS_RSA_WI"
        );
        let found = scan("ring.yaml", &text);
        assert!(found.partly_read);
        assert!(told_by(&found)[0].starts_with(&format!("3 Cassandra {RC4}")));
        for (name, text) in [
            // A schema, and ScyllaDB with settings of its own.
            ("crd.yaml", "client_encryption_options:\n  type: object\n  properties:\n    enabled: {type: boolean}\n"),
            ("ring.yaml", "client_encryption_options:\n  enabled: false\n  certificate: /a\n"),
            ("scylla.yaml", "client_encryption_options:\n  enabled: false\n"),
            ("ring.yaml", "# client_encryption_options:\n#   enabled: false\n"),
            ("node.yml", "#xpack.security.http.ssl.enabled: false\n"),
        ] {
            assert!(told(name, text).is_empty(), "{text}");
        }
    }
}
