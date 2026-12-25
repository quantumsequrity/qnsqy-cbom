//! SSH settings: `sshd_config`, `ssh_config` and their fragment files.
//!
//! OpenSSH lists its algorithms by name in five settings. A list either
//! replaces the built-in default or changes it (`+` adds, `-` removes, `^`
//! moves to the front). The default list itself is not in the file: it
//! belongs to the OpenSSH version, so this reader reports the names the
//! file gives and says when the rest is the default.
//!
//! A keyword can stand in a file more than once, and OpenSSH takes the first
//! value ([`keep_the_first`]). The others name nothing that is in use: they
//! are kept as facts, each with its line.

use super::conftext::{self, Line, Sep};
use super::{keys, Ctx};
use crate::error::Result;
use crate::fsio::FileView;
use crate::knowledge::ssh_names;
use crate::model::{
    AlgorithmSpec, Asset, AssetKind, Basis, Found, Occurrence, ProtocolAsset, ProtocolType, Related,
};
use crate::parse::looks_like_text;
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// What this reader looks for.
pub const ABOUT: &str = "SSH settings in sshd_config and ssh_config: key exchange, ciphers, \
     message authentication, host key and public key algorithms";

/// The longest value kept as a fact.
const MAX_FACT: usize = 600;
/// The most names kept from one list.
const MAX_ITEMS: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum What {
    Kex,
    Cipher,
    Mac,
    Key,
}

/// The settings that list algorithms: the name in lower case, the name as
/// OpenSSH writes it, the role of the algorithms, the kind of name, and
/// whether the setting's name alone shows that a file is an SSH
/// configuration.
static SETTINGS: &[(&str, &str, &str, What, bool)] = &[
    (
        "kexalgorithms",
        "KexAlgorithms",
        "keyExchange",
        What::Kex,
        true,
    ),
    ("ciphers", "Ciphers", "encryption", What::Cipher, false),
    ("macs", "MACs", "mac", What::Mac, false),
    (
        "hostkeyalgorithms",
        "HostKeyAlgorithms",
        "hostKey",
        What::Key,
        true,
    ),
    (
        "pubkeyacceptedalgorithms",
        "PubkeyAcceptedAlgorithms",
        "publicKey",
        What::Key,
        true,
    ),
    (
        "pubkeyacceptedkeytypes",
        "PubkeyAcceptedKeyTypes",
        "publicKey",
        What::Key,
        true,
    ),
    (
        "hostbasedacceptedalgorithms",
        "HostbasedAcceptedAlgorithms",
        "publicKey",
        What::Key,
        true,
    ),
    (
        "hostbasedacceptedkeytypes",
        "HostbasedAcceptedKeyTypes",
        "publicKey",
        What::Key,
        true,
    ),
    (
        "hostbasedkeytypes",
        "HostbasedKeyTypes",
        "publicKey",
        What::Key,
        true,
    ),
    (
        "casignaturealgorithms",
        "CASignatureAlgorithms",
        "signature",
        What::Key,
        true,
    ),
];

/// The keyword that a setting is today: OpenSSH renamed some of them and
/// still takes the old names (`servconf.c` and `readconf.c`).
fn keyword(setting: &'static str) -> &'static str {
    match setting {
        "PubkeyAcceptedKeyTypes" => "PubkeyAcceptedAlgorithms",
        "HostbasedAcceptedKeyTypes" | "HostbasedKeyTypes" => "HostbasedAcceptedAlgorithms",
        other => other,
    }
}

/// The keywords of [`SETTINGS`] that sshd takes in a `Match` block
/// (sshd_config(5), `Match`: "Only a subset of keywords may be used").
const IN_A_MATCH_BLOCK: &[&str] = &[
    "CASignatureAlgorithms",
    "HostbasedAcceptedAlgorithms",
    "PubkeyAcceptedAlgorithms",
];

fn spec_of(what: What, name: &str) -> Option<AlgorithmSpec> {
    match what {
        What::Kex => ssh_names::kex(name),
        What::Cipher => ssh_names::cipher(name),
        What::Mac => ssh_names::mac(name),
        What::Key => ssh_names::key_algorithm(name),
    }
}

fn clip(text: &str) -> String {
    conftext::shown(text, MAX_FACT)
}

/// One list of algorithm names.
#[derive(Debug)]
struct List {
    setting: &'static str,
    /// Its line, which is the line of each of its algorithms
    line: u32,
    role: &'static str,
    what: What,
    /// How the list relates to the default: empty when it replaces it
    change: Option<&'static str>,
    written: String,
    known: Vec<AlgorithmSpec>,
    unknown: Vec<String>,
    /// It has more names than are read
    cut: bool,
}

/// The settings of one part of a file: the top, or a `Match` or `Host`
/// block.
#[derive(Debug, Default)]
struct Block {
    context: String,
    line: u32,
    lists: Vec<List>,
    notes: BTreeMap<String, String>,
    /// Whether its first `Protocol` line names version 1
    protocol_one: Option<bool>,
    protocol_two: bool,
    /// The first `Include` of the block, and the line it stands in
    include: Option<(u32, String)>,
    /// The values that do not count, by setting
    void: BTreeMap<&'static str, Vec<String>>,
    /// It has more lists than are read
    cut: bool,
}

impl Block {
    /// Whether a block of a client's file stands for every host: the top of
    /// the file, `Host *` and `Match all`.
    fn is_for_every_host(&self) -> bool {
        let mut words = self.context.split_whitespace();
        let Some(kind) = words.next() else {
            return true;
        };
        let words: Vec<&str> = words.map(conftext::unquote).collect();
        if kind.eq_ignore_ascii_case("match") {
            matches!(words.as_slice(), [one] if one.eq_ignore_ascii_case("all"))
        } else {
            words.contains(&"*") && !words.iter().any(|word| word.starts_with('!'))
        }
    }

    /// Say that a value does not count, and why.
    fn is_void(&mut self, list: &List, why: &str) {
        self.void
            .entry(list.setting)
            .or_default()
            .push(format!("line {}: {}: {why}", list.line, list.written));
    }
}

/// Take out the values that do not count.
///
/// "Unless noted otherwise, for each keyword, the first obtained value will
/// be used" (sshd_config(5)). The keywords of a `Match` block "override those
/// set in the global section", and of several blocks that hold "only the
/// first instance of the keyword is applied". On the client "the first
/// obtained value will be used" over the whole file (ssh_config(5)): what
/// stands before the first `Host`, or for `Host *`, makes every later value
/// of its keyword void.
fn keep_the_first(blocks: &mut [Block], side: Option<&'static str>) {
    let client = side == Some("client")
        || (side.is_none()
            && blocks
                .iter()
                .any(|b| b.context.to_ascii_lowercase().starts_with("host")));
    // The line of the first value, by the block and the keyword, and by the
    // keyword for the values that hold for every host.
    let mut first: HashMap<(String, &'static str), u32> = HashMap::new();
    let mut always: HashMap<&'static str, u32> = HashMap::new();
    for block in blocks.iter_mut() {
        let universal = client && block.is_for_every_host();
        // Two blocks with the same words on their first line hold for the
        // same connections. A long line is not kept in full.
        let same = if block.context.len() < MAX_FACT {
            block.context.to_ascii_lowercase()
        } else {
            format!("line {}", block.line)
        };
        for list in std::mem::take(&mut block.lists) {
            let word = keyword(list.setting);
            let here = (same.clone(), word);
            if let Some(line) = always.get(word).or_else(|| first.get(&here)) {
                block.is_void(&list, &format!("not in effect, line {line} comes first"));
                continue;
            }
            first.insert(here, list.line);
            if universal {
                always.insert(word, list.line);
            }
            block.lists.push(list);
        }
    }
    if client {
        return;
    }
    // `Match all` holds for every connection to a server and overrides the
    // top of the file.
    let mut over: HashMap<&'static str, u32> = HashMap::new();
    for block in blocks.iter().skip(1).filter(|b| b.is_for_every_host()) {
        for list in &block.lists {
            let word = keyword(list.setting);
            if IN_A_MATCH_BLOCK.contains(&word) {
                over.entry(word).or_insert(list.line);
            }
        }
    }
    if let Some(top) = blocks.first_mut() {
        for list in std::mem::take(&mut top.lists) {
            match over.get(keyword(list.setting)) {
                Some(line) => top.is_void(
                    &list,
                    &format!("not in effect, Match all overrides it in line {line}"),
                ),
                None => top.lists.push(list),
            }
        }
    }
}

fn read_list(
    setting: &'static str,
    role: &'static str,
    what: What,
    line: u32,
    value: &str,
) -> List {
    let value = conftext::unquote(value);
    let (change, names) = match value.chars().next() {
        Some('+') => (
            Some("added to the OpenSSH default list"),
            value.get(1..).unwrap_or(""),
        ),
        Some('-') => (
            Some("removed from the OpenSSH default list"),
            value.get(1..).unwrap_or(""),
        ),
        Some('^') => (
            Some("placed first in the OpenSSH default list"),
            value.get(1..).unwrap_or(""),
        ),
        _ => (None, value),
    };
    let mut list = List {
        setting,
        line,
        role,
        what,
        change,
        written: clip(value),
        known: Vec::new(),
        unknown: Vec::new(),
        cut: false,
    };
    // A removal names what is taken out of the default, often by pattern:
    // it enables nothing.
    if value.starts_with('-') {
        return list;
    }
    for name in names.split(|c: char| c == ',' || c.is_whitespace()) {
        let name = name.trim();
        if name.is_empty() || (what == What::Kex && ssh_names::is_kex_marker(name)) {
            continue;
        }
        match spec_of(what, name) {
            Some(spec) if list.known.contains(&spec) => {}
            Some(spec) if list.known.len() < MAX_ITEMS => list.known.push(spec),
            None if list.unknown.len() < MAX_ITEMS => list.unknown.push(name.to_string()),
            _ => {
                list.cut = true;
                break;
            }
        }
        let old_hash = ssh_names::kex_with_sha1(name).filter(|_| what == What::Kex);
        if let Some(hash) = old_hash {
            if !list.known.contains(&hash) && list.known.len() < MAX_ITEMS {
                list.known.push(hash);
            }
        }
    }
    list
}

/// Which side of SSH a file configures, from its name and place.
fn side(name: &str, rel: &str) -> Option<&'static str> {
    let name = name.to_ascii_lowercase();
    let rel = rel.to_ascii_lowercase();
    if name == "sshd_config" || rel.contains("sshd_config.d/") {
        Some("server")
    } else if name == "ssh_config"
        || rel.contains("ssh_config.d/")
        || (name == "config" && (rel.starts_with(".ssh/") || rel.contains("/.ssh/")))
    {
        Some("client")
    } else {
        None
    }
}

/// The value of a setting in a text: names joined by commas, up to the first
/// word that no comma joins to the one before. What follows are words of a
/// sentence. OpenSSH takes no blank between two names; people write one.
fn in_a_text(value: &str) -> &str {
    let mut end = 0;
    for word in value.split_whitespace() {
        let Some(at) = value.get(end..).and_then(|rest| rest.find(word)) else {
            break;
        };
        end += at + word.len();
        if !word.ends_with(',') {
            break;
        }
    }
    value.get(..end).unwrap_or(value)
}

/// Whether a value says something: with nothing behind the keyword it is a
/// word of a list, and OpenSSH refuses it too. In a text it has to hold a name
/// that is known, or a pattern of names that it takes away.
fn counts(list: &List, value: &str, told: bool) -> bool {
    let value = conftext::unquote(value);
    if !told {
        return !value.is_empty();
    }
    let known =
        |name: &str| spec_of(list.what, name).is_some() || (name.len() > 1 && name.contains('*'));
    match value.strip_prefix('-') {
        Some(names) => names.split(',').any(|name| known(name.trim())),
        None => !list.known.is_empty(),
    }
}

/// The parts of a file. `told` says that it is a text about settings.
fn blocks(lines: &[Line], told: bool) -> Vec<Block> {
    let mut all = vec![Block::default()];
    for line in lines {
        if line.sep == Sep::Colon {
            continue;
        }
        let key = line.key_lower();
        if key == "match" || key == "host" {
            all.push(Block {
                context: clip(&line.raw),
                line: line.number,
                ..Block::default()
            });
            continue;
        }
        let Some(block) = all.last_mut() else {
            continue;
        };
        if let Some((_, setting, role, what, _)) = SETTINGS.iter().find(|s| s.0 == key) {
            let value = if told {
                in_a_text(&line.value)
            } else {
                line.value.as_str()
            };
            let list = read_list(setting, role, *what, line.number, value);
            if !counts(&list, value, told) {
                continue;
            }
            if block.line == 0 {
                block.line = line.number;
            }
            if block.lists.len() < MAX_ITEMS {
                block.lists.push(list);
            } else {
                block.cut = true;
            }
            continue;
        }
        match key.as_str() {
            "protocol" if block.protocol_one.is_none() => {
                let versions = conftext::words(&line.value);
                block.protocol_one = Some(versions.contains(&"1"));
                block.protocol_two = versions.contains(&"2");
                if block.line == 0 {
                    block.line = line.number;
                }
            }
            "requiredrsasize" => {
                block
                    .notes
                    .entry("ssh.setting.RequiredRSASize".to_string())
                    .or_insert_with(|| clip(&line.value));
            }
            "include" if block.include.is_none() => {
                block.include = Some((line.number, clip(&line.value)));
            }
            _ => {}
        }
    }
    all
}

/// What the rest of the file says of the key exchange, for the top of it.
#[derive(Debug, Default)]
struct Elsewhere {
    /// The line of a list that holds for every host
    for_all: Option<u32>,
    /// The line of a list that holds for some hosts
    for_some: Option<u32>,
}

impl Elsewhere {
    fn of(blocks: &[Block]) -> Self {
        let line_of = |every: bool| {
            blocks
                .iter()
                .skip(1)
                .filter(|block| block.is_for_every_host() == every)
                .flat_map(|block| &block.lists)
                .find(|list| list.what == What::Kex)
                .map(|list| list.line)
        };
        Self {
            for_all: line_of(true),
            for_some: line_of(false),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn emit(
    block: &Block,
    top: Option<&Elsewhere>,
    included: Option<&(u32, String)>,
    whole_file: bool,
    side: Option<&'static str>,
    rel: &str,
    file_name: &str,
    basis: Basis,
    out: &mut Found,
) {
    let protocol_one = block.protocol_one == Some(true);
    // The top of a file whose settings all stand under `Host *` has nothing
    // to say.
    let whole = whole_file && top.is_some_and(|rest| rest.for_all.is_none());
    if block.lists.is_empty() && block.void.is_empty() && !protocol_one && !whole {
        return;
    }
    let mut occurrence = Occurrence::at(rel).symbol("OpenSSH".to_string());
    if block.line > 0 {
        occurrence = occurrence.line(block.line);
    }
    // Historical Protocol accepts a list. There is no single version
    // for a mixed list, and malformed values are not defaults.
    let version = match (block.protocol_one, block.protocol_two) {
        (None, _) | (Some(false), true) => Some("2"),
        (Some(true), false) => Some("1"),
        (Some(true), true) => None,
        (Some(false), false) => {
            out.partly_read = true;
            None
        }
    };
    let mut protocol = ProtocolAsset::new(ProtocolType::Ssh, version);
    let mut references: BTreeSet<String> = BTreeSet::new();
    for list in &block.lists {
        out.partly_read |= list.cut;
        let place = occurrence.clone().line(list.line);
        for spec in &list.known {
            let reference = keys::emit_algorithm(out, spec, basis, &place, &[], None);
            let related = Related::new(list.role, &reference);
            if !protocol.related.contains(&related) {
                protocol.related.push(related);
            }
            references.insert(reference);
        }
    }
    let id = keys::public_id(
        format!("ssh settings\0{rel}\0{}\0{}", block.context, block.line).as_bytes(),
    );
    let bom_ref = format!("crypto/protocol/ssh/{id}");
    let name = if block.context.is_empty() {
        format!("SSH settings: {file_name}")
    } else {
        format!("SSH settings: {file_name}, {}", block.context)
    };
    let mut asset = Asset::new(
        bom_ref.clone(),
        name,
        AssetKind::Protocol(Box::new(protocol)),
        basis,
        occurrence,
    )
    .with("kind", "protocol-settings")
    .with("ssh.side", side.unwrap_or("not known from the file name"))
    .described(
        "The algorithms an OpenSSH configuration file names. Where a list is not set, or only \
         changes the default, the default list of the installed OpenSSH version applies and is \
         not in the file.",
    );
    if !block.context.is_empty() {
        asset = asset.with("ssh.context", block.context.clone());
    }
    for list in &block.lists {
        asset = asset.with(&format!("ssh.{}", list.setting), list.written.clone());
        if let Some(change) = list.change {
            asset = asset.with(&format!("ssh.{}.change", list.setting), change);
        }
        if !list.unknown.is_empty() {
            asset = asset.with(
                &format!("ssh.{}.notRecognised", list.setting),
                clip(&list.unknown.join(",")),
            );
        }
        if side == Some("server")
            && !block.context.is_empty()
            && !IN_A_MATCH_BLOCK.contains(&keyword(list.setting))
        {
            asset = asset.with(
                &format!("ssh.{}.notAllowed", list.setting),
                "sshd does not take this keyword in a Match block",
            );
        }
    }
    for (setting, values) in &block.void {
        asset = asset.with(
            &format!("ssh.{setting}.notInEffect"),
            clip(&values.join(" | ")),
        );
    }
    if let Some((line, files)) = included.filter(|(at, _)| {
        // It comes first only where a setting stands after it.
        block.lists.iter().any(|list| list.line > *at)
    }) {
        asset = asset.with(
            "ssh.include",
            format!(
                "line {line} includes {files}: where an included file sets one of the keywords \
                 that follow, its value counts, as it comes first"
            ),
        );
    }
    // The key exchange decides whether a recorded session can be decrypted
    // later, so say whether the file fixes it.
    let kex: Vec<&List> = block.lists.iter().filter(|l| l.what == What::Kex).collect();
    if let Some(rest) = top {
        if kex.is_empty() {
            let default = match (rest.for_all.or(rest.for_some), &block.include) {
                (Some(line), _) => format!(
                    "the top of the file does not set KexAlgorithms, line {line} does for some \
                     connections: the OpenSSH default list applies to the others"
                ),
                (None, Some((line, _))) => format!(
                    "the file does not set KexAlgorithms: the OpenSSH default list applies, \
                     unless a file that line {line} includes sets it"
                ),
                (None, None) => {
                    "the file does not set KexAlgorithms: the OpenSSH default list applies"
                        .to_string()
                }
            };
            asset = asset.with("ssh.keyExchange.default", default);
        } else if kex.iter().any(|l| l.change.is_some()) {
            asset = asset.with(
                "ssh.keyExchange.default",
                "KexAlgorithms changes the OpenSSH default list: the rest of that list applies \
                 and is not in the file",
            );
        }
    }
    if protocol_one {
        asset = asset.with("protocol.weakVersion", "SSH protocol 1 is enabled");
    }
    for (name, value) in &block.notes {
        asset = asset.with(name, value.clone());
    }
    out.add(asset);
    for reference in references {
        out.uses(&bom_ref, &reference);
    }
}

/// Read one file.
pub fn read(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    if !looks_like_text(view.head()) {
        return Ok(());
    }
    let rel = view.rel().to_string();
    let name = view.written_name().to_string();
    let named_side = side(&name, view.place());
    let told = super::told_in_a_text(view);
    let Some(data) = view.full(cx.limits.max_file_bytes)? else {
        return Ok(());
    };
    let text = crate::parse::text(data);
    if named_side.is_none() {
        let lower = text.to_ascii_lowercase();
        if !lower.contains("algorithms") && !lower.contains("keytypes") {
            return Ok(());
        }
    }
    let (lines, cut) = conftext::lines(&text, cx.limits);
    if named_side.is_none() {
        // Any other file counts only when it has a setting whose name is
        // OpenSSH's alone.
        let anchored = lines
            .iter()
            .any(|l| l.sep != Sep::Colon && SETTINGS.iter().any(|s| s.4 && s.0 == l.key_lower()));
        if !anchored {
            out.partly_read |= cut
                && conftext::leaves_out(&text, cx.limits, |l| {
                    l.sep != Sep::Colon && SETTINGS.iter().any(|s| s.4 && s.0 == l.key_lower())
                });
            return Ok(());
        }
    }
    let lower_name = name.to_ascii_lowercase();
    let whole_file = !told && (lower_name == "sshd_config" || lower_name == "ssh_config");
    let mut all = blocks(&lines, told);
    keep_the_first(&mut all, named_side);
    let elsewhere = Elsewhere::of(&all);
    // On the client an `Include` that holds for every host comes before
    // everything that follows it.
    let mut for_all: Option<&(u32, String)> = None;
    let before = out.assets.len();
    for (index, block) in all.iter().enumerate() {
        if named_side == Some("client") && block.is_for_every_host() && for_all.is_none() {
            for_all = block.include.as_ref();
        }
        out.partly_read |= block.cut;
        emit(
            block,
            // An example in a text does not say what it leaves out.
            (index == 0 && !told).then_some(&elsewhere),
            for_all.or(block.include.as_ref()),
            whole_file,
            named_side,
            &rel,
            &name,
            if told { Basis::Mentioned } else { Basis::Read },
            out,
        );
    }
    if out.assets.len() > before || named_side.is_some() {
        out.partly_read |= cut;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::Limits;

    fn scan(name: &str, text: &str) -> Found {
        let limits = Limits::default();
        let mut view = FileView::from_bytes(name, text.as_bytes().to_vec(), &limits);
        let cx = Ctx {
            limits: &limits,
            now_unix: 1_700_000_000,
        };
        let mut out = Found::new();
        read(&mut view, &cx, &mut out).unwrap();
        out
    }

    fn protocols(found: &Found) -> Vec<&Asset> {
        found
            .assets
            .iter()
            .filter(|a| matches!(a.kind, AssetKind::Protocol(_)))
            .collect()
    }

    fn related(asset: &Asset) -> Vec<(String, String)> {
        match &asset.kind {
            AssetKind::Protocol(p) => p
                .related
                .iter()
                .map(|r| (r.role.clone(), r.reference.clone()))
                .collect(),
            _ => Vec::new(),
        }
    }

    #[test]
    fn a_list_that_is_too_long_is_said_to_be_left_out() {
        let list = vec!["aes256-gcm@openssh.com"; 4_000].join(",");
        for name in ["sshd_config", "ssh_config", "hardening.conf"] {
            let text = format!("PubkeyAcceptedAlgorithms {list}\n");
            assert!(scan(name, &text).partly_read, "{name}");
        }
        let text = format!("{list} PubkeyAcceptedAlgorithms\n");
        assert!(!scan("notes.conf", &text).partly_read);
    }

    #[test]
    fn a_server_configuration_with_every_list() {
        let found = scan(
            "sshd_config",
            "# comment\nPort 22\nKexAlgorithms mlkem768x25519-sha256,curve25519-sha256,ext-info-s\n\
             Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,made-up-cipher\n\
             MACs hmac-sha2-256-etm@openssh.com\nHostKeyAlgorithms ssh-ed25519,rsa-sha2-512\n\
             PubkeyAcceptedAlgorithms=ssh-ed25519\n",
        );
        let p = protocols(&found);
        assert_eq!(p.len(), 1);
        let asset = p[0];
        assert_eq!(asset.name, "SSH settings: sshd_config");
        assert_eq!(asset.properties["ssh.side"], "server");
        assert_eq!(
            asset.properties["ssh.Ciphers.notRecognised"],
            "made-up-cipher"
        );
        assert!(!asset.properties.contains_key("ssh.keyExchange.default"));
        let roles: Vec<String> = related(asset).into_iter().map(|r| r.0).collect();
        assert_eq!(roles.iter().filter(|r| *r == "keyExchange").count(), 2);
        assert_eq!(roles.iter().filter(|r| *r == "encryption").count(), 2);
        assert_eq!(roles.iter().filter(|r| *r == "mac").count(), 1);
        assert_eq!(roles.iter().filter(|r| *r == "hostKey").count(), 2);
        assert_eq!(roles.iter().filter(|r| *r == "publicKey").count(), 1);
        assert_eq!(asset.occurrences[0].line, Some(3));
        let names: Vec<&str> = found.assets.iter().map(|a| a.name.as_str()).collect();
        assert!(names.contains(&"mlkem768x25519-sha256"));
        assert!(names.contains(&"x25519"));
        assert!(names.contains(&"Ed25519"));
    }

    #[test]
    fn a_list_that_changes_the_default_says_so() {
        let found = scan(
            "sshd_config",
            "KexAlgorithms +diffie-hellman-group1-sha1\nCiphers -aes*-cbc,3des-cbc\nMACs ^hmac-sha2-512\n",
        );
        let asset = protocols(&found)[0];
        assert_eq!(
            asset.properties["ssh.KexAlgorithms.change"],
            "added to the OpenSSH default list"
        );
        assert!(asset.properties["ssh.keyExchange.default"].starts_with("KexAlgorithms changes"));
        assert_eq!(
            asset.properties["ssh.Ciphers.change"],
            "removed from the OpenSSH default list"
        );
        // A removal enables nothing; the added group with its hash and the
        // moved MAC are listed.
        assert_eq!(related(asset).len(), 3);
        assert!(found.assets.iter().any(|a| a.name == "FFDHE-modp1024"));
        assert!(found.assets.iter().any(|a| a.name == "SHA-1"));
        // The hash belongs to the method: SHA-256 is not named SHA-1, and a
        // method that is taken away brings none.
        for list in [
            "KexAlgorithms diffie-hellman-group14-sha256\n",
            "KexAlgorithms -diffie-hellman-group14-sha1\n",
        ] {
            let found = scan("sshd_config", list);
            assert!(found.assets.iter().all(|a| a.name != "SHA-1"), "{list}");
        }
    }

    #[test]
    fn match_blocks_are_separate_and_the_default_is_stated() {
        let found = scan(
            "etc/ssh/sshd_config",
            "PermitRootLogin no\nMatch User legacy\n    PubkeyAcceptedAlgorithms +ssh-rsa\n",
        );
        let p = protocols(&found);
        assert_eq!(p.len(), 2);
        assert_eq!(p[0].name, "SSH settings: sshd_config");
        assert!(p[0].properties["ssh.keyExchange.default"].starts_with("the file does not set"));
        assert_eq!(p[1].name, "SSH settings: sshd_config, Match User legacy");
        assert!(!p[1].properties.contains_key("ssh.keyExchange.default"));
        assert!(found.assets.iter().any(|a| a.name == "RSA-PKCS1-1.5-SHA-1"));
    }

    /// The lines of the lists that a block names, with the names that count.
    fn in_effect(found: &Found, context: &str) -> Vec<(u32, String)> {
        let block = protocols(found)
            .into_iter()
            .find(|a| {
                a.properties
                    .get("ssh.context")
                    .map(String::as_str)
                    .unwrap_or("")
                    == context
            })
            .unwrap_or_else(|| panic!("no block {context:?}"));
        let of = related(block);
        found
            .assets
            .iter()
            .filter(|a| of.iter().any(|(_, reference)| *reference == a.bom_ref))
            .map(|a| (a.occurrences[0].line.unwrap(), a.name.clone()))
            .collect()
    }

    #[test]
    fn the_first_value_of_a_keyword_counts() {
        let found = scan(
            "sshd_config",
            "KexAlgorithms mlkem768x25519-sha256\nCiphers aes256-gcm@openssh.com\n\
             KexAlgorithms diffie-hellman-group1-sha1\nCiphers 3des-cbc\n\
             PubkeyAcceptedKeyTypes ssh-ed25519\nPubkeyAcceptedAlgorithms +ssh-dss\n",
        );
        assert_eq!(
            in_effect(&found, ""),
            [
                (1, "mlkem768x25519-sha256".to_string()),
                (2, "AES-256-GCM".to_string()),
                (5, "Ed25519".to_string()),
            ]
        );
        let p = &protocols(&found)[0].properties;
        assert_eq!(
            p["ssh.KexAlgorithms.notInEffect"],
            "line 3: diffie-hellman-group1-sha1: not in effect, line 1 comes first"
        );
        assert_eq!(
            p["ssh.Ciphers.notInEffect"],
            "line 4: 3des-cbc: not in effect, line 2 comes first"
        );
        assert_eq!(
            p["ssh.PubkeyAcceptedAlgorithms.notInEffect"],
            "line 6: +ssh-dss: not in effect, line 5 comes first"
        );
        assert_eq!(p["ssh.KexAlgorithms"], "mlkem768x25519-sha256");
        // Nothing about Triple DES, SHA-1 or the 1024-bit group.
        assert_eq!(rules(found), ["quantum/signature"]);
    }

    #[test]
    fn match_blocks_of_a_server_override_the_top_of_the_file() {
        let text = "PubkeyAcceptedAlgorithms ssh-ed25519\nMatch User a\n\
                    PubkeyAcceptedAlgorithms rsa-sha2-512\nPubkeyAcceptedAlgorithms ssh-dss\n\
                    Match User b\nPubkeyAcceptedAlgorithms rsa-sha2-256\n\
                    match user A\nPubkeyAcceptedAlgorithms ssh-rsa\n";
        let found = scan("sshd_config", text);
        assert_eq!(in_effect(&found, ""), [(1, "Ed25519".to_string())]);
        assert_eq!(
            in_effect(&found, "Match User a"),
            [(3, "RSA-PKCS1-1.5-SHA-512".to_string())]
        );
        assert_eq!(
            in_effect(&found, "Match User b"),
            [(6, "RSA-PKCS1-1.5-SHA-256".to_string())]
        );
        // The same words again hold for the same connections.
        assert_eq!(in_effect(&found, "match user A"), []);
        let all = scan(
            "sshd_config",
            &format!("{text}Match all\nPubkeyAcceptedAlgorithms sk-ssh-ed25519@openssh.com\n"),
        );
        assert_eq!(in_effect(&all, ""), []);
        assert!(
            protocols(&all)[0].properties["ssh.PubkeyAcceptedAlgorithms.notInEffect"]
                .ends_with("Match all overrides it in line 10")
        );
        // sshd refuses a file with one of these in a block.
        let found = scan("sshd_config", "Match User a\nCiphers aes256-ctr\n");
        assert!(protocols(&found)[1]
            .properties
            .contains_key("ssh.Ciphers.notAllowed"));
    }

    #[test]
    fn on_a_client_what_holds_for_every_host_comes_before_what_follows() {
        let found = scan(
            ".ssh/config",
            "Host old\n Ciphers aes128-ctr\nHost *\n Ciphers aes256-gcm@openssh.com\n\
             Host older\n Ciphers 3des-cbc\n MACs hmac-sha2-256\nHost old\n Ciphers aes192-ctr\n",
        );
        assert_eq!(
            in_effect(&found, "Host old"),
            [(2, "AES-128-CTR".to_string())]
        );
        assert_eq!(
            in_effect(&found, "Host *"),
            [(4, "AES-256-GCM".to_string())]
        );
        assert_eq!(
            in_effect(&found, "Host older"),
            [(7, "HMAC-SHA-256".to_string())]
        );
        assert!(!found.assets.iter().any(|a| a.name.starts_with("3DES")));
        // `Host * !old` is not for every host.
        let found = scan(
            ".ssh/config",
            "Host * !old\n Ciphers aes256-ctr\nHost old\n Ciphers 3des-cbc\n",
        );
        assert_eq!(in_effect(&found, "Host old").len(), 1);
        // The top of a file that sets everything under `Host *`.
        let found = scan(
            "ssh_config",
            "Host *\n KexAlgorithms mlkem768x25519-sha256\n",
        );
        assert_eq!(protocols(&found).len(), 1);
        assert_eq!(rules(found), ["quantum/post-quantum"]);
        let found = scan("ssh_config", "Host a\n KexAlgorithms curve25519-sha256\n");
        assert!(protocols(&found)[0].properties["ssh.keyExchange.default"]
            .contains("line 2 does for some connections"));
    }

    #[test]
    fn an_include_before_a_setting_is_said() {
        let found = scan(
            "sshd_config",
            "Include /etc/ssh/sshd_config.d/*.conf\nCiphers aes256-ctr\n",
        );
        let p = &protocols(&found)[0].properties;
        assert!(p["ssh.include"].starts_with("line 1 includes /etc/ssh/sshd_config.d/*.conf:"));
        assert!(
            p["ssh.keyExchange.default"].ends_with("unless a file that line 1 includes sets it")
        );
        let found = scan("sshd_config", "Ciphers aes256-ctr\nInclude a.conf\n");
        assert!(!protocols(&found)[0].properties.contains_key("ssh.include"));
        let found = scan(".ssh/config", "Include a\nHost b\n Ciphers aes256-ctr\n");
        assert!(protocols(&found)[0].properties.contains_key("ssh.include"));
    }

    #[test]
    fn a_list_longer_than_what_is_kept_says_so() {
        let names = |count: usize| {
            let names: Vec<String> = (0..count).map(|n| format!("a{n}@b")).collect();
            format!("Ciphers {}\n", names.join(","))
        };
        assert!(!scan("sshd_config", &names(MAX_ITEMS)).partly_read);
        assert!(scan("sshd_config", &names(MAX_ITEMS + 1)).partly_read);
        let many = "MACs hmac-sha2-256\n".repeat(MAX_ITEMS + 1);
        assert!(scan("sshd_config", &many).partly_read);
    }

    #[test]
    fn protocol_one_is_a_weak_version() {
        let found = scan("sshd_config", "Protocol 2,1\n");
        assert_eq!(
            protocols(&found)[0].properties["protocol.weakVersion"],
            "SSH protocol 1 is enabled"
        );
        let found = scan("sshd_config", "Protocol 2\n");
        assert!(!protocols(&found)[0]
            .properties
            .contains_key("protocol.weakVersion"));
    }

    #[test]
    fn client_files_and_fragments() {
        let found = scan(
            ".ssh/config",
            "Host old\n  KexAlgorithms diffie-hellman-group14-sha1\n",
        );
        let p = protocols(&found);
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].properties["ssh.side"], "client");
        assert_eq!(p[0].properties["ssh.context"], "Host old");
        let found = scan(
            "etc/ssh/sshd_config.d/50-crypto.conf",
            "Ciphers aes256-ctr\n",
        );
        assert_eq!(protocols(&found)[0].properties["ssh.side"], "server");
    }

    fn rules(found: Found) -> Vec<&'static str> {
        let mut inv = crate::model::Inventory::new(100);
        inv.absorb(found);
        inv.finish();
        crate::assess::assess(&mut inv);
        inv.findings.iter().map(|f| f.rule).collect()
    }

    /// A name that only begins like a method is said, and nothing is made of it.
    #[test]
    fn a_method_with_something_behind_its_name_is_not_recognised() {
        let read = |text: &str| {
            let found = scan("sshd_config", text);
            let unknown = protocols(&found)
                .iter()
                .filter_map(|p| p.properties.get("ssh.KexAlgorithms.notRecognised").cloned())
                .collect::<Vec<String>>()
                .join(";");
            (
                unknown,
                rules(found).contains(&"lifecycle/hash-function-ends"),
            )
        };
        let (whole, foo) = (
            "diffie-hellman-group14-sha1",
            "diffie-hellman-group14-sha1-foo",
        );
        for (text, unknown, sha1) in [
            (format!("KexAlgorithms {whole}\n"), "", true),
            (format!("KexAlgorithms {foo}\n"), foo, false),
            (format!("KexAlgorithms {foo},{whole}\n"), foo, true),
            (format!("#KexAlgorithms {foo}\nPort 22\n"), "", false),
            (format!("KexAlgorithms -{foo}\n"), "", false),
            // The first line counts.
            (
                format!("KexAlgorithms curve25519-sha256\nKexAlgorithms {foo}\n"),
                "",
                false,
            ),
            // Cut off within the name.
            (
                "KexAlgorithms diffie-hellman-group14-sh".to_string(),
                "diffie-hellman-group14-sh",
                false,
            ),
        ] {
            assert_eq!(read(&text), (unknown.to_string(), sha1), "{text}");
        }
    }

    #[test]
    fn the_key_exchange_decides_the_quantum_finding() {
        let r = rules(scan("sshd_config", "KexAlgorithms curve25519-sha256\n"));
        assert_eq!(r, vec!["quantum/harvest-now-decrypt-later"]);
        let r = rules(scan(
            "sshd_config",
            "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n",
        ));
        assert_eq!(r, vec!["quantum/classical-fallback"]);
        let r = rules(scan("sshd_config", "KexAlgorithms mlkem768x25519-sha256\n"));
        assert_eq!(r, vec!["quantum/post-quantum"]);
        let r = rules(scan("sshd_config", "Port 22\n"));
        assert_eq!(r, vec!["review/key-exchange-by-default"]);
        let r = rules(scan(
            "sshd_config",
            "Protocol 1\nKexAlgorithms diffie-hellman-group1-sha1\n",
        ));
        assert!(r.contains(&"weak/protocol-version"), "{r:?}");
        assert!(r.contains(&"weak/key-size"), "{r:?}");
    }

    #[test]
    fn other_files_need_a_setting_that_is_openssh_alone() {
        assert!(scan("app.conf", "Ciphers aes256-ctr\nMACs hmac-sha2-256\n").is_empty());
        assert!(scan("notes.yaml", "KexAlgorithms: curve25519-sha256\n").is_empty());
        let found = scan(
            "hardening.conf",
            "KexAlgorithms curve25519-sha256\nCiphers aes256-ctr\n",
        );
        let p = protocols(&found);
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].properties["ssh.side"], "not known from the file name");
        assert_eq!(related(p[0]).len(), 2);
    }
}

#[cfg(test)]
#[test]
fn audit_device_16() {
    use crate::readers::{
        device_checks::{rule, version},
        network::scan,
    };
    let f = scan("sshd_config", "#Protocol 2\nProtocol\t1\nProtocol 2\n");
    assert!(version(&f, "1") && !version(&f, "2"));
    assert!(rule(f, "weak/protocol-version"));
    assert!(version(&scan("sshd_config", "Protocol 2\n"), "2"));
    let mixed = scan("sshd_config", "Protocol 2,1\n");
    assert!(!version(&mixed, "2") && rule(mixed, "weak/protocol-version"));
}
