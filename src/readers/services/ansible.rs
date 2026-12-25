//! The keys, parameters and certificates that a playbook or a role of Ansible
//! makes with the collection `community.crypto`.
//!
//! By the pages of its modules (version 3.6.0) and the pages of Ansible on
//! playbook keywords, blocks, conditionals, module defaults, tags and check
//! mode. A task counts where Ansible looks for one: in the lists of a play, of
//! a role and of a block. One that makes nothing is left out: a task that is a
//! comment or the text of another value, and one with `when: false`,
//! `check_mode: true` or `state: absent`. What is left out in this way is said
//! to the check for settings that nobody reads (see [`aside`]).
use super::yaml::{Id, Text, Tree};
use super::{trim, Setting, DEFAULT};
use crate::knowledge::names::{self, CurveText};
use crate::knowledge::ssh_names;
use crate::model::{AlgorithmSpec, Curve, Family, Found, ProtocolType};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::ops::Range;

mod aside;

use aside::{place, Aside};

const LABEL: &str = "Ansible crypto module";

/// What a module makes. The names are those of its settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Makes {
    /// A key by `type`, `size` and `curve`
    Key,
    /// Parameters for Diffie-Hellman of this `size`
    Parameters,
    /// Something that is signed, over the hash in `digest`
    Signed,
    /// A certificate: its `provider` says which setting names the hash
    Certificate,
    /// A certificate of OpenSSH, with a `signature_algorithm`
    SshCertificate,
}

/// The modules that are read. `openssl_certificate` is an older name.
const MODULES: [(&str, Makes); 11] = [
    ("openssl_privatekey", Makes::Key),
    ("openssl_privatekey_pipe", Makes::Key),
    ("openssh_keypair", Makes::Key),
    ("openssl_dhparam", Makes::Parameters),
    ("openssl_csr", Makes::Signed),
    ("openssl_csr_pipe", Makes::Signed),
    ("x509_crl", Makes::Signed),
    ("x509_certificate", Makes::Certificate),
    ("x509_certificate_pipe", Makes::Certificate),
    ("openssl_certificate", Makes::Certificate),
    ("openssh_cert", Makes::SshCertificate),
];

/// A file without one of these words has none of the modules.
pub(super) const WORDS: &[&str] = &[
    "openssl_privatekey",
    "openssh_keypair",
    "openssl_dhparam",
    "openssl_csr",
    "x509_crl",
    "x509_certificate",
    "openssl_certificate",
    "openssh_cert",
];

/// The lists of tasks in a play and in a block.
const LISTS: [&str; 7] = [
    "pre_tasks",
    "tasks",
    "post_tasks",
    "handlers",
    "block",
    "rescue",
    "always",
];

/// The settings of the modules that this reader knows. The others of a module
/// (`signature_algorithms`, `privatekey_path`) it does not read.
const SETTINGS: [&str; 10] = [
    "path",
    "state",
    "type",
    "size",
    "curve",
    "digest",
    "provider",
    "selfsigned_digest",
    "ownca_digest",
    "signature_algorithm",
];

/// The settings of other modules whose text goes to a person and nowhere else.
const SAID: [(&str, &str); 2] = [("debug", "msg"), ("fail", "msg")];

/// The settings of other modules whose text is written to a file.
const WRITTEN: [(&str, &str); 3] = [
    ("copy", "content"),
    ("blockinfile", "block"),
    ("blockinfile", "content"),
];

/// Whether a name is that of a module that comes with Ansible itself.
fn is_own_module(name: &str, module: &str) -> bool {
    let own = ["ansible.builtin.", "ansible.legacy."];
    let own = own.iter().find_map(|start| name.strip_prefix(start));
    own.unwrap_or(name) == module
}

/// Whether a name brings tasks of another file in, which get the defaults that
/// are set around it.
fn brings_others(name: &str) -> bool {
    let own = name.rsplit('.').next().unwrap_or(name);
    name == "roles" || own.starts_with("include") || own.starts_with("import_")
}

/// How deep blocks are followed, and how many names in the maps of a file are
/// looked at. An alias can name the same ones again and again, and a file
/// without them has fewer.
const DEEPEST: usize = 64;
const MOST: usize = 1_000_000;

/// The most tasks of one file that are reported.
const MOST_TASKS: usize = 4_096;

/// A module by its own name, or with the name of its collection in front.
fn module(name: &str) -> Option<(&'static str, Makes)> {
    let own = name.rsplit('.').next().unwrap_or(name);
    MODULES.iter().find(|(module, _)| *module == own).copied()
}

/// The settings of a task, each with its line.
type Settings<'a> = BTreeMap<&'a str, (u32, &'a str)>;

#[derive(Debug, PartialEq, Eq)]
struct Task<'a> {
    line: u32,
    module: &'static str,
    makes: Makes,
    set: Settings<'a>,
    /// A variable stands for all settings or for some: one that is not named
    /// here need not be at its default.
    open: bool,
    asked: bool,
}

/// What stands around a task and holds for it.
#[derive(Clone, Default)]
struct Around {
    depth: usize,
    /// Nothing is changed: `check_mode: true`
    check: bool,
    /// It runs only when one of its tags is asked for: `tags: never`
    asked: bool,
    /// What `module_defaults` sets for the modules that are read. The last one
    /// of a module counts, and it stands for all that the others set.
    defaults: Vec<Preset>,
}

/// What `module_defaults` sets for one module.
#[derive(Clone, Copy)]
struct Preset {
    module: &'static str,
    set: Id,
    /// The map that names the module
    within: Id,
}

/// How much of a task that makes nothing is left out.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Out {
    /// All that it says to its module
    Whole,
    /// The settings that this reader knows
    Known,
}

/// The names in a map, each with its line and its value.
type Map<'a> = BTreeMap<&'a str, (u32, Id)>;

/// The texts of a node: its own, or those of a list.
fn texts<'t, 'a>(tree: &'t Tree<'a>, id: Id) -> impl Iterator<Item = Text<'a>> + 't {
    let nodes = std::iter::once(id).chain(tree.items(id).iter().copied());
    nodes.filter_map(|id| tree.text(id))
}

struct Playbook<'t, 'a> {
    tree: &'t Tree<'a>,
    /// It is a text that a task writes, and no task in it runs.
    shown: bool,
    /// What makes nothing
    aside: Aside,
    /// The same of the defaults, as long as no task of another file is brought
    /// in that may use them
    defaults_aside: Vec<(Id, usize)>,
    brings_others: bool,
    /// The texts that a task writes to a file
    texts: Vec<Id>,
    tasks: Vec<Task<'a>>,
    /// How many names may still be looked at
    left: usize,
    cut: bool,
}

impl<'t, 'a> Playbook<'t, 'a> {
    fn new(tree: &'t Tree<'a>, shown: bool) -> Self {
        Self {
            tree,
            shown,
            aside: Aside::default(),
            defaults_aside: Vec::new(),
            brings_others: false,
            texts: Vec::new(),
            tasks: Vec::new(),
            left: MOST,
            cut: false,
        }
    }

    /// Leave the pairs of a map out whose names are wanted.
    fn leave_out(&mut self, map: Id, filled_in: bool, wanted: impl Fn(&str) -> bool) {
        let pairs = self.tree.written(map);
        self.left = self.left.saturating_sub(pairs.len());
        for (number, _) in named(pairs, wanted) {
            self.aside.pair(map, number, filled_in);
        }
    }

    /// The texts that other modules print or write.
    fn others(&mut self, id: Id) {
        let tree = self.tree;
        for (number, (name, value)) in tree.written(id).iter().enumerate() {
            let settings = |list: &[(&str, &'static str)]| {
                let own = list.iter().filter(|(own, _)| is_own_module(name.raw, own));
                own.map(|(_, setting)| *setting).collect::<Vec<_>>()
            };
            let said = settings(&SAID);
            if !said.is_empty() {
                match tree.text(*value) {
                    Some(text) if text.raw.trim_start().starts_with("msg=") => {
                        self.aside.pair(id, number, true);
                    }
                    Some(_) => {}
                    None => self.leave_out(*value, true, |name| said.contains(&name)),
                }
            }
            let written = settings(&WRITTEN);
            if written.is_empty() {
                continue;
            }
            let pairs = tree.written(*value);
            self.left = self.left.saturating_sub(pairs.len());
            let texts = named(pairs, |name| written.contains(&name));
            self.texts.extend(texts.map(|(_, id)| id));
        }
    }

    fn map(&mut self, id: Id) -> Map<'a> {
        let map = self.tree.map(id);
        self.left = self.left.saturating_sub(1 + map.len());
        map
    }

    /// A play, a block or a task.
    fn one(&mut self, id: Id, mut around: Around) {
        self.cut |= self.left == 0 || around.depth >= DEEPEST;
        if self.cut {
            return;
        }
        let tree = self.tree;
        let map = self.map(id);
        let get = |name: &str| map.get(name).map(|(_, id)| *id);
        // All conditions of a list have to hold, and those of a block hold for
        // each of its tasks.
        if get("when").is_some_and(|when| texts(tree, when).any(is_never)) {
            // A play has no condition, and its variables are left alone.
            let is_play = map.contains_key("hosts");
            self.leave_out(id, false, |name| !is_play || LISTS.contains(&name));
            return;
        }
        self.brings_others |= map.keys().any(|name| brings_others(name));
        self.others(id);
        around.depth += 1;
        if let Some(mode) = get("check_mode") {
            around.check = texts(tree, mode).any(is_yes);
        }
        let is_never = |tags: Text<'_>| tags.raw.split(',').any(|tag| tag.trim() == "never");
        around.asked |= get("tags").is_some_and(|tags| texts(tree, tags).any(is_never));
        if let Some(defaults) = get("module_defaults") {
            // A map of modules, or a list of such maps
            for within in std::iter::once(defaults).chain(tree.items(defaults).iter().copied()) {
                let own = self.map(within).into_iter();
                around.defaults.extend(own.filter_map(|(name, (_, set))| {
                    let (module, _) = module(name)?;
                    Some(Preset {
                        module,
                        set,
                        within,
                    })
                }));
            }
        }
        self.lists(&map, &around);
        self.task(id, &map, &around);
    }

    /// The tasks in a play or in a block.
    fn lists(&mut self, map: &Map<'a>, around: &Around) {
        for (_, list) in LISTS.iter().filter_map(|name| map.get(name)) {
            for item in self.tree.items(*list) {
                self.one(*item, around.clone());
            }
        }
    }

    /// The module of a task: a name of its own, or a word behind `action`.
    fn task(&mut self, own: Id, map: &Map<'a>, around: &Around) {
        for (name, (line, id)) in map {
            let mut called = *name;
            let mut more = [None, None];
            if matches!(*name, "action" | "local_action") {
                // `action: NAME size=1024`, or a map with such a text in
                // `module`
                let parts = self.map(*id);
                let part = |name: &str| parts.get(name).map(|(_, id)| *id);
                more = [part("module"), part("args")];
                let text = self.tree.text(part("module").unwrap_or(*id));
                let mut words = text.map_or("", |text| text.raw).split_ascii_whitespace();
                called = words.next().unwrap_or_default();
            }
            let Some((module, makes)) = module(called) else {
                continue;
            };
            let mut task = Task {
                line: *line,
                module,
                makes,
                set: Settings::new(),
                open: false,
                asked: around.asked,
            };
            // What comes later counts.
            let mut defaults = around.defaults.iter().rev();
            let default = defaults.find(|default| default.module == module);
            let args = map.get("args").map(|(_, id)| *id);
            let all = [default.map(|default| default.set), args, Some(*id)];
            let all = all.into_iter().chain(more);
            for id in all.flatten() {
                self.take(&mut task, id);
            }
            let out = if around.check || task.takes_away() {
                Some(Out::Whole)
            } else if self.shown || task.signs_nothing() {
                Some(Out::Known)
            } else {
                None
            };
            if let Some(out) = out {
                self.makes_nothing(own, *id, args, default.copied(), out);
            }
            if around.check || self.shown {
                continue;
            }
            if self.tasks.contains(&task) {
                continue;
            }
            self.cut |= self.left == 0 || self.tasks.len() >= MOST_TASKS;
            if self.cut {
                return;
            }
            self.tasks.push(task);
        }
    }

    /// Leave a task out that makes nothing: its name, what it says to its
    /// module at `value` and below `args`, and the defaults that it has.
    fn makes_nothing(
        &mut self,
        task: Id,
        value: Id,
        args: Option<Id>,
        default: Option<Preset>,
        out: Out,
    ) {
        let tree = self.tree;
        let pairs = tree.written(task);
        self.left = self.left.saturating_sub(pairs.len());
        for (number, (name, id)) in pairs.iter().enumerate() {
            if name.raw == "name" {
                self.aside.pair(task, number, true);
            } else if *id == value || Some(*id) == args {
                self.value(task, number, *id, out, true);
            }
        }
        if let Some(Preset { set, within, .. }) = default {
            // Another task may have the same defaults: only what is known.
            let pairs = tree.written(within);
            self.left = self.left.saturating_sub(pairs.len());
            let places = named(pairs, |name| module(name).is_some());
            for (number, _) in places.filter(|(_, id)| *id == set) {
                self.value(within, number, set, Out::Known, false);
            }
        }
    }

    /// Leave a value out in which settings of a module stand, or those of
    /// them that are known. `(map, number)` is the pair that it belongs to.
    fn value(&mut self, map: Id, number: usize, value: Id, out: Out, of_a_task: bool) {
        let tree = self.tree;
        let mut found = Vec::new();
        let knows = |text: Text<'_>| {
            let mut words = words(text).into_iter().enumerate();
            words.all(|(at, (_, word))| match word.split_once('=') {
                Some((name, _)) => SETTINGS.contains(&name),
                // `action: NAME size=1024`
                None => at == 0 && module(word).is_some(),
            })
        };
        if out == Out::Whole || tree.text(value).is_some_and(knows) {
            found.push((map, number));
        } else {
            for (number, (name, id)) in tree.written(value).iter().enumerate() {
                let inner = tree.written(*id);
                if SETTINGS.contains(&name.raw)
                    || (name.raw == "module" && tree.text(*id).is_some_and(knows))
                {
                    found.push((value, number));
                } else if name.raw == "args" {
                    // Of `action`, which has a map of its own for them
                    let inner = named(inner, |name| SETTINGS.contains(&name));
                    found.extend(inner.map(|(number, _)| (*id, number)));
                }
            }
        }
        let looked_at = tree.written(value).len() + found.len();
        self.left = self.left.saturating_sub(looked_at);
        if of_a_task {
            for (map, number) in found {
                self.aside.pair(map, number, true);
            }
        } else {
            self.defaults_aside.extend(found);
        }
    }

    /// The places of what makes nothing, in the data of the file.
    fn left_out(&mut self, data: &str) -> Vec<Range<usize>> {
        if !self.brings_others {
            for (map, number) in std::mem::take(&mut self.defaults_aside) {
                self.aside.pair(map, number, true);
            }
        }
        let uses = self.aside.uses(self.tree);
        let mut places = self.aside.places(self.tree, &uses, data);
        self.texts.retain(|id| uses.once(*id));
        for text in self.texts.iter().filter(|_| !self.shown) {
            places.extend(
                self.tree
                    .text(*text)
                    .map_or_else(Vec::new, |text| shown(text, data)),
            );
        }
        places
    }

    /// The settings in a node: a map, or the old form `path=/a.pem size=1024`.
    fn take(&mut self, task: &mut Task<'a>, id: Id) {
        if let Some(text) = self.tree.text(id) {
            let words = words(text);
            self.left = self.left.saturating_sub(words.len());
            for (line, word) in words {
                match word.split_once('=') {
                    _ if word.starts_with("{{") => task.open = true,
                    Some((name, value)) => {
                        task.set.insert(name, (line, trim(value)));
                    }
                    None => {}
                }
            }
            return;
        }
        for (name, (line, id)) in self.map(id) {
            // A list or a map is no value of the settings that are read.
            let value = self.tree.text(id).map_or("", |text| text.raw.trim());
            task.set.insert(name, (line, value));
        }
    }
}

/// The pairs whose names are wanted, by their numbers, with their values.
fn named<'p>(
    pairs: &'p [(Text<'_>, Id)],
    wanted: impl Fn(&str) -> bool + 'p,
) -> impl Iterator<Item = (usize, Id)> + 'p {
    let pairs = pairs.iter().enumerate();
    pairs.filter_map(move |(number, (name, id))| wanted(name.raw).then_some((number, *id)))
}

/// Whether a condition never holds: `false` of YAML (1.1, as PyYAML reads it),
/// and the same as an expression of Jinja. `0` is false for the older releases
/// and an error for the others: the task runs in neither.
fn is_never(text: Text<'_>) -> bool {
    match text.raw.trim() {
        "false" | "False" | "0" => true,
        "FALSE" | "no" | "No" | "NO" | "off" | "Off" | "OFF" => text.plain,
        _ => false,
    }
}

fn is_yes(text: Text<'_>) -> bool {
    let words = ["true", "yes", "on", "1", "y", "t"];
    words
        .iter()
        .any(|word| text.raw.trim().eq_ignore_ascii_case(word))
}

/// The words of a text, each with the line on which it begins. A blank within
/// quotes or within the braces of a variable parts nothing.
fn words(text: Text<'_>) -> Vec<(u32, &str)> {
    let mut found = Vec::new();
    let (mut line, mut began) = (text.line, text.line);
    let mut from = 0;
    let mut quote = None;
    let mut braces = 0_usize;
    let mut before = b' ';
    // One blank behind the text ends its last word.
    for (at, byte) in text.raw.bytes().chain(*b" ").enumerate() {
        match byte {
            b'"' | b'\'' if before == b'\\' => {}
            b'"' | b'\'' if quote == Some(byte) => quote = None,
            b'"' | b'\'' if quote.is_none() => quote = Some(byte),
            b'{' => braces += 1,
            b'}' => braces = braces.saturating_sub(1),
            _ => {}
        }
        let parts = quote.is_none() && braces == 0 && byte.is_ascii_whitespace();
        line += u32::from(byte == b'\n');
        if parts || at == text.raw.len() {
            let word = text.raw.get(from..at).unwrap_or_default();
            if !word.is_empty() {
                found.push((began, word));
            }
            from = at + 1;
            began = line;
        }
        before = byte;
    }
    found
}

impl Task<'_> {
    fn get(&self, name: &str) -> Option<(u32, &str)> {
        self.set.get(name).copied()
    }

    /// The size of a new key. One that is no number is a variable, whose value
    /// stands elsewhere.
    fn size(&self, s: &mut Setting) -> Option<u32> {
        let size = self.get("size").map(|(_, size)| size.parse::<u32>().ok());
        let size = size.map(|size| size.filter(|bits| (128..=65_536).contains(bits)));
        match size {
            None if !self.open => s.note("newKey.size", DEFAULT),
            None | Some(None) => s.unknown("newKey.size.notRecognised"),
            Some(_) => {}
        }
        size.flatten()
    }

    fn key(&self, s: &mut Setting) {
        let (line, kind) = match (self.get("type"), self.get("size")) {
            (Some(kind), _) => kind,
            (None, _) if self.open => {
                s.unknown("algorithm.notRecognised");
                return;
            }
            // The default of both modules
            (None, size) => (size.map_or(self.line, |(line, _)| line), "rsa"),
        };
        let kind = kind.to_ascii_lowercase();
        let on_a_curve = AlgorithmSpec::new(Family::Ec);
        let spec = match kind.as_str() {
            "rsa" | "rsa1" => Some(AlgorithmSpec::new(Family::Rsa).maybe_bits(self.size(s))),
            "dsa" => Some(AlgorithmSpec::new(Family::Dsa).maybe_bits(self.size(s))),
            "ecdsa" => {
                let curve = match self.size(s) {
                    Some(256) => Some(Curve::P256),
                    Some(384) => Some(Curve::P384),
                    Some(521) => Some(Curve::P521),
                    Some(_) => {
                        s.unknown("newKey.size.notRecognised");
                        None
                    }
                    None => None,
                };
                Some(on_a_curve.maybe_on(curve))
            }
            "ecc" => {
                let curve = self.get("curve").map(|(_, name)| name);
                Some(match curve.and_then(names::curve_text) {
                    Some(CurveText::Named(curve)) => on_a_curve.on(curve),
                    Some(CurveText::Held(name)) => on_a_curve.set(name),
                    Some(CurveText::Unread) | None => {
                        s.unknown("newKey.curve.notRecognised");
                        on_a_curve
                    }
                })
            }
            "mldsa44-ed25519" => ssh_names::key_algorithm("ssh-mldsa44-ed25519"),
            "ed25519" | "ed448" | "x25519" | "x448" | "ml-dsa-44" | "ml-dsa-65" | "ml-dsa-87" => {
                names::parse(&kind)
            }
            _ => None,
        };
        match spec {
            Some(spec) => s.algorithm(line, "newKey", spec),
            None => s.unknown("algorithm.notRecognised"),
        }
    }

    /// The settings that name what a signature is made with. Those of another
    /// provider than the one that is chosen have no effect.
    fn signed_with(&self) -> &'static [&'static str] {
        let provider = self.get("provider").map(|(_, provider)| provider);
        match (self.makes, provider) {
            (Makes::SshCertificate, _) => &["signature_algorithm"],
            (Makes::Signed, _) => &["digest"],
            (_, Some("selfsigned")) => &["selfsigned_digest"],
            (_, Some("ownca")) => &["ownca_digest"],
            // Somebody else signs, or a certificate that is there is checked.
            (_, Some("acme" | "entrust" | "assertonly")) => &[],
            _ => &["selfsigned_digest", "ownca_digest"],
        }
    }

    /// Whether it takes a file away and makes none.
    fn takes_away(&self) -> bool {
        let state = self.get("state");
        state.is_some_and(|(_, state)| state == "absent")
    }

    /// Whether its provider makes no signature on this computer.
    fn signs_nothing(&self) -> bool {
        self.makes == Makes::Certificate && self.signed_with().is_empty()
    }

    fn emit(&self, rel: &str, out: &mut Found) {
        if self.takes_away() {
            return;
        }
        let mut s = Setting::new(LABEL, ProtocolType::Other, self.line);
        s.note("ansible.module", self.module);
        if self.asked {
            s.note("ansible.runs", "only when one of its tags is asked for");
        }
        match self.makes {
            Makes::Key => self.key(&mut s),
            Makes::Parameters => {
                let line = self.get("size").map_or(self.line, |(line, _)| line);
                let spec = AlgorithmSpec::new(Family::Dh).maybe_bits(self.size(&mut s));
                s.algorithm(line, "newKey", spec);
            }
            Makes::Signed | Makes::Certificate | Makes::SshCertificate => {
                let names = self.signed_with();
                let set: Vec<_> = names.iter().filter_map(|name| self.get(name)).collect();
                if set.is_empty() && (names.is_empty() || !self.open) {
                    return;
                }
                let is_ssh = self.makes == Makes::SshCertificate;
                let specs = set.iter().map(|(line, name)| {
                    let spec = if is_ssh {
                        ssh_names::key_algorithm(name)
                    } else {
                        names::parse(name)
                    };
                    spec.map(|spec| (*line, spec))
                });
                let role = if is_ssh {
                    "signature"
                } else {
                    "signatureDigest"
                };
                for spec in specs.chain(set.is_empty().then_some(None)) {
                    match spec {
                        Some((line, spec)) => s.algorithm(line, role, spec),
                        None => s.unknown("algorithm.notRecognised"),
                    }
                }
            }
        }
        s.emit(rel, out);
    }
}

pub(super) fn read(data: &str, rel: &str, out: &mut Found) {
    let names_a_module = |data: &str| MODULES.iter().any(|(name, _)| data.contains(name));
    if !names_a_module(data) {
        return;
    }
    let tree = Tree::read(data);
    file(&tree, data, rel, out);
    for text in tree.files() {
        if names_a_module(text.raw) {
            file(&Tree::within(text), data, rel, out);
        }
    }
}

/// The places in a playbook of what is not in use, whatever its modules are: a
/// task that never runs, and what `debug` and `fail` print. None where the
/// file is no playbook, or is cut off.
pub(super) fn unused(data: &str, rel: &str) -> Vec<Range<usize>> {
    let says_so = data.contains("when:") || data.contains("msg");
    let is_one = || {
        ["hosts:", "ansible."]
            .iter()
            .any(|word| data.contains(word))
            || ["tasks/", "handlers/"].iter().any(|dir| rel.contains(dir))
            || WORDS.iter().any(|word| data.contains(word))
    };
    if !says_so || !is_one() {
        return Vec::new();
    }
    let tree = Tree::read(data);
    let mut playbook = Playbook::new(&tree, false);
    for document in tree.documents() {
        for item in tree.items(*document) {
            playbook.one(*item, Around::default());
        }
    }
    if tree.is_cut() || playbook.cut {
        return Vec::new();
    }
    playbook.left_out(data)
}

/// The text of a playbook for a reader that knows nothing of tasks: blanks
/// stand where nothing is in use, and every line keeps its number.
pub(in crate::readers) fn without_unused<'t>(text: Cow<'t, str>, rel: &str) -> Cow<'t, str> {
    let mut places = unused(&text, rel);
    if places.is_empty() {
        return text;
    }
    places.sort_by_key(|place| place.start);
    let mut places = places.into_iter().peekable();
    let mut end = 0;
    let blanked = text.char_indices().map(|(at, sign)| {
        while let Some(place) = places.next_if(|place| place.start <= at) {
            end = end.max(place.end);
        }
        if at < end && sign != '\n' {
            ' '
        } else {
            sign
        }
    });
    Cow::Owned(blanked.collect())
}

/// The tasks of a file: of a list of plays or of tasks, and of one play that
/// stands in no list. `data` is the text that the tree was read from.
fn file(tree: &Tree<'_>, data: &str, rel: &str, out: &mut Found) {
    let mut playbook = Playbook::new(tree, false);
    for document in tree.documents() {
        let around = Around::default();
        playbook.lists(&tree.map(*document), &around);
        for item in tree.items(*document) {
            playbook.one(*item, around.clone());
        }
    }
    // What is missing in a file could have changed what is left out.
    if tree.is_cut() || playbook.cut {
        out.partly_read = true;
    } else {
        out.left_out.extend(playbook.left_out(data));
    }
    playbook.tasks.sort_by_key(|task| task.line);
    for task in &playbook.tasks {
        task.emit(rel, out);
    }
}

/// What is left out of a text that a task writes to a file: the tasks in it
/// whose modules are known, for the settings that are. They are read, and
/// nothing says that anybody runs them. Everything else in the text may be
/// the settings of a program, and is looked at like any other line.
fn shown(text: Text<'_>, data: &str) -> Vec<Range<usize>> {
    // Below a `|` or a `>` a text begins with its line. Quotes make one line
    // of several: such a text is no playbook.
    let before = place(&text, data).and_then(|place| place.start.checked_sub(1));
    if before.and_then(|at| data.as_bytes().get(at)) != Some(&b'\n') {
        return Vec::new();
    }
    let tree = Tree::within(text);
    let mut playbook = Playbook::new(&tree, true);
    for document in tree.documents() {
        let around = Around::default();
        playbook.one(*document, around.clone());
        for item in tree.items(*document) {
            playbook.one(*item, around.clone());
        }
    }
    if tree.is_cut() || playbook.cut {
        return Vec::new();
    }
    playbook.left_out(data)
}

#[cfg(test)]
mod aside_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::readers::network::scan;

    /// What is said of a file: each algorithm with its line, and of each entry
    /// of a module its line and what it notes.
    fn all(found: &Found) -> Vec<String> {
        let mut said: Vec<(u32, String)> = found
            .assets
            .iter()
            .map(|asset| {
                let line = asset.occurrences[0].line.unwrap();
                let Some(module) = asset.properties.get("ansible.module") else {
                    return (line, asset.name.clone());
                };
                assert_eq!(asset.name, LABEL);
                let mut said = module.clone();
                for (name, value) in &asset.properties {
                    let value = value.replace("unrecognised or incomplete setting", "?");
                    if !["ansible.module", "kind", "seenIn"].contains(&name.as_str()) {
                        said.push_str(&format!("; {name}={value}"));
                    }
                }
                (line, said)
            })
            .collect();
        said.sort();
        let said = said.into_iter();
        said.map(|(line, said)| format!("{line} {said}")).collect()
    }

    fn said(text: &str) -> Vec<String> {
        let found = scan("site.yml", text);
        assert!(!found.partly_read, "{text}");
        all(&found)
    }

    /// The same of a task whose text begins on line 3.
    fn task(text: &str) -> Vec<String> {
        said(&format!("- hosts: all\n  tasks:\n  - {text}\n"))
    }

    /// A module that makes parameters of 1024 bits, and what is said of it on
    /// line 3.
    const DH: &str = "openssl_dhparam: {path: /a.pem, size: 1024}";
    const DH_SAID: [&str; 2] = ["3 FFDH-1024", "3 openssl_dhparam"];

    #[test]
    fn a_task_that_is_a_comment_or_a_text_makes_nothing() {
        for text in [
            "- hosts: all\n  tasks:\n  # - community.crypto.openssl_privatekey:\n  #     path: /a.pem\n  #     size: 1024\n  - debug: {msg: a}\n",
            "- hosts: all\n  tasks:\n#  - openssl_dhparam: path=/a.pem size=1024\n  - debug: # openssl_dhparam: size=1024\n",
            "- copy:\n    dest: /a.yml\n    content: |\n      - community.crypto.openssl_privatekey:\n          path: /a.pem\n          size: 1024\n",
            "- debug:\n    msg: >-\n      openssl_dhparam: path=/a.pem size=1024\n",
            "- debug:\n    msg: \"write\n      openssl_dhparam: size=1024\"\n",
            "- debug: msg='openssl_dhparam size=1024'\n",
            // The name stands where no task is looked for.
            "- hosts: all\n  vars:\n    openssl_dhparam:\n      size: 1024\n",
            "openssl_dhparam:\n  size: 1024\n",
        ] {
            assert_eq!(said(text), [""; 0], "{text}");
        }
        // A comment and a text beside a task change nothing of it.
        let text = "- openssl_privatekey:\n    path: /a.pem\n    # size: 1024\n    size: 2048 # and not 1024\n    comment: |\n      size: 512\n      type: DSA\n    type: RSA\n";
        assert_eq!(said(text), ["1 openssl_privatekey", "8 RSA-2048"]);
    }

    #[test]
    fn a_task_that_takes_something_away_makes_nothing() {
        for text in [
            "openssl_privatekey: {path: /a.pem, size: 1024, state: absent}",
            "openssl_dhparam:\n      path: /a.pem\n      size: 1024\n      state: \"absent\"",
            "openssh_keypair: path=/a type=dsa state=absent",
            "openssl_csr: path=/a.csr digest=md5 state='absent'",
            "x509_crl: {path: /a.crl, digest: sha1, state: absent}",
            "x509_certificate: {provider: selfsigned, selfsigned_digest: md5}\n    args: {state: absent}",
        ] {
            assert_eq!(task(text), [""; 0], "{text}");
        }
        for state in ["present", "\"{{ filler }}\""] {
            let text = format!("openssl_dhparam: {{size: 1024, state: {state}}}");
            assert_eq!(task(&text), DH_SAID, "{text}");
        }
    }

    #[test]
    fn a_task_whose_condition_never_holds_makes_nothing() {
        for never in [
            "when: false",
            "when: False",
            "when: no",
            "when: NO",
            "when: off",
            "when: 0",
            "when: \"false\"",
            "when: 'False'",
            "when: [a, false]",
            "when: >-\n      false",
            "when:\n    - ansible_facts['os_family'] == \"RedHat\"\n    - False",
            "check_mode: true",
            "check_mode: \"yes\"",
        ] {
            assert_eq!(task(&format!("{DH}\n    {never}")), [""; 0], "{never}");
            let block = format!("block:\n    - block:\n      - {DH}\n    {never}");
            assert_eq!(task(&block), [""; 0], "{never}");
        }
        assert_eq!(task(&format!("when: false\n    {DH}")), [""; 0]);
        // Anything else may hold, and a word in quotes is a variable.
        for may in [
            "when: true",
            "when: yes",
            "when: \"no\"",
            "when: \"false or a\"",
            "when: [a, b]",
            "when: ansible_facts['os_family'] == \"RedHat\"",
            "when: not false",
            "when:",
            "check_mode: false",
            "check_mode: \"{{ filler }}\"",
            "ignore_errors: false",
        ] {
            assert_eq!(task(&format!("{DH}\n    {may}")), DH_SAID, "{may}");
        }
        // The inner word counts, and a condition holds for its block alone.
        let text = format!("- check_mode: yes\n  tasks:\n  - {DH}\n    check_mode: no\n  - {DH}\n- block:\n  - {DH}\n  when: false\n- {DH}\n");
        assert_eq!(
            said(&text),
            [
                "3 FFDH-1024",
                "3 openssl_dhparam",
                "9 FFDH-1024",
                "9 openssl_dhparam"
            ]
        );
    }

    #[test]
    fn a_task_for_a_tag_that_somebody_has_to_ask_for_says_so() {
        let runs = "3 openssl_dhparam; ansible.runs=only when one of its tags is asked for";
        for tags in ["never", "[never, keys]", "\"keys, never\""] {
            let text = format!("{DH}\n    tags: {tags}");
            assert_eq!(task(&text), ["3 FFDH-1024", runs], "{tags}");
        }
        for tags in ["always", "[keys]", "nevermore"] {
            assert_eq!(task(&format!("{DH}\n    tags: {tags}")), DH_SAID, "{tags}");
        }
    }

    #[test]
    fn only_the_hash_of_the_provider_that_signs_is_in_use() {
        let certificate = |provider: &str| {
            task(&format!(
                "x509_certificate:\n      {provider}\n      selfsigned_digest: md5\n      ownca_digest: sha256"
            ))
        };
        for (provider, wanted) in [
            ("provider: selfsigned", vec!["3 x509_certificate", "5 MD5"]),
            ("provider: ownca", vec!["3 x509_certificate", "6 SHA-256"]),
            ("provider: acme", vec![]),
            ("provider: entrust", vec![]),
            ("provider: assertonly", vec![]),
            // It is not said, or it is a variable: both may be in use.
            (
                "path: /a.pem",
                vec!["3 x509_certificate", "5 MD5", "6 SHA-256"],
            ),
            (
                "provider: \"{{ filler }}\"",
                vec!["3 x509_certificate", "5 MD5", "6 SHA-256"],
            ),
        ] {
            assert_eq!(certificate(provider), wanted, "{provider}");
        }
        assert_eq!(
            task("x509_certificate_pipe: {provider: ownca, ownca_digest: sha1}"),
            ["3 SHA-1", "3 x509_certificate_pipe"]
        );
        // The digest is left to the default, or it is not known.
        assert_eq!(task("x509_certificate: {provider: selfsigned}"), [""; 0]);
        assert_eq!(
            task("openssl_csr_pipe: {digest: \"{{ filler }}\"}"),
            ["3 openssl_csr_pipe; algorithm.notRecognised=?"]
        );
        assert_eq!(
            task("community.crypto.x509_crl: {path: /a.crl, digest: sha1}"),
            ["3 SHA-1", "3 x509_crl"]
        );
        assert_eq!(
            task("openssh_cert: {path: /a, signature_algorithm: ssh-rsa}"),
            ["3 RSA-PKCS1-1.5-SHA-1", "3 openssh_cert"]
        );
    }

    #[test]
    fn the_settings_of_a_task_are_read_in_every_form() {
        let wanted = ["3 DSA-1024", "3 openssl_privatekey"];
        for text in [
            "openssl_privatekey: {path: /a.pem, size: 1024, type: DSA}",
            "openssl_privatekey: {\"path\": \"/a.pem\", \"size\": 1024, \"type\": \"DSA\"}",
            "{name: a, openssl_privatekey: {path: /a.pem, size: 1024, type: DSA}}",
            "openssl_privatekey: path=/a.pem size=1024 type=DSA",
            "openssl_privatekey: 'path=\"/a b.pem\" size=\"1024\" type=DSA'",
            "openssl_privatekey: \tpath={{ filler }} size=1024 type=DSA",
            "action: community.crypto.openssl_privatekey path=/a.pem size=1024 type=DSA",
            "local_action: {module: openssl_privatekey, path: /a.pem, size: 1024, type: DSA}",
            "action: {module: openssl_privatekey size=1024, args: {type: DSA}}",
            // What a task says itself counts before `args`.
            "openssl_privatekey: size=1024 type=DSA\n    args: {size: 2048}",
            "openssl_privatekey: {size: 2048, size: 1024, type: RSA, type: DSA}",
        ] {
            assert_eq!(task(text), wanted, "{text}");
        }
        for (text, wanted) in [
            (
                "openssl_privatekey:\n      path: /a.pem\n    args:\n      size: 1024\n      type: DSA",
                ["3 openssl_privatekey", "7 DSA-1024"],
            ),
            (
                "openssh_keypair: path=/a\n    args:\n      type: dsa\n      size: 1024",
                ["3 openssh_keypair", "5 DSA-1024"],
            ),
            (
                "openssl_privatekey: >\n      path=/a.pem\n      type=DSA\n      size=1024",
                ["3 openssl_privatekey", "5 DSA-1024"],
            ),
            (
                "openssl_privatekey: path=/a.pem\n      size=1024\n      type=DSA",
                ["3 openssl_privatekey", "5 DSA-1024"],
            ),
            (
                "openssl_privatekey: {\n      size: 1024, # 2048\n      type: DSA\n    }",
                ["3 openssl_privatekey", "5 DSA-1024"],
            ),
        ] {
            assert_eq!(task(text), wanted, "{text}");
        }
    }

    #[test]
    fn a_setting_that_is_not_in_the_file_is_said() {
        let default = "newKey.size=left to the default";
        for (text, wanted) in [
            (
                "openssl_privatekey: {path: /a.pem}",
                vec!["RSA", &format!("openssl_privatekey; {default}")],
            ),
            (
                "openssl_dhparam: path=/a.pem",
                vec!["FFDH", &format!("openssl_dhparam; {default}")],
            ),
            (
                "openssh_keypair: {type: ecdsa}",
                vec!["EC", &format!("openssh_keypair; {default}")],
            ),
            (
                "openssh_keypair: {type: ecdsa, size: 521}",
                vec!["EC-P-521", "openssh_keypair"],
            ),
            (
                "openssh_keypair: {type: ecdsa, size: 512}",
                vec!["EC", "openssh_keypair; newKey.size.notRecognised=?"],
            ),
            // The size means nothing for this kind.
            (
                "openssh_keypair: {type: ed25519, size: 256}",
                vec!["Ed25519", "openssh_keypair"],
            ),
            (
                "openssl_privatekey: {type: ECC, curve: secp384r1}",
                vec!["EC-P-384", "openssl_privatekey"],
            ),
            (
                "openssl_privatekey: {type: ECC, curve: filler}",
                vec!["EC", "openssl_privatekey; newKey.curve.notRecognised=?"],
            ),
            (
                "openssl_privatekey: {size: \"{{ filler }}\"}",
                vec!["RSA", "openssl_privatekey; newKey.size.notRecognised=?"],
            ),
            (
                "openssl_privatekey: {type: \"{{ filler }}\"}",
                vec!["openssl_privatekey; algorithm.notRecognised=?"],
            ),
            // A variable stands for all of the settings, or for some.
            (
                "openssl_privatekey: \"{{ filler }}\"",
                vec!["openssl_privatekey; algorithm.notRecognised=?"],
            ),
            (
                "openssl_privatekey: {type: RSA}\n    args: \"{{ filler }}\"",
                vec!["RSA", "openssl_privatekey; newKey.size.notRecognised=?"],
            ),
            (
                "openssl_csr: \"{{ filler }}\"",
                vec!["openssl_csr; algorithm.notRecognised=?"],
            ),
        ] {
            let wanted: Vec<String> = wanted.iter().map(|said| format!("3 {said}")).collect();
            assert_eq!(task(text), wanted, "{text}");
        }
    }

    #[test]
    fn the_kinds_of_keys_that_a_quantum_computer_does_not_break_are_known() {
        for (text, wanted) in [
            ("openssl_privatekey: {type: ML-DSA-65}", "3 ML-DSA-65"),
            ("openssl_privatekey_pipe: {type: ML-DSA-87}", "3 ML-DSA-87"),
            (
                "openssh_keypair: {type: mldsa44-ed25519}",
                "3 ssh-mldsa44-ed25519",
            ),
        ] {
            let said = task(text);
            assert!(
                said.len() == 2 && said.contains(&wanted.to_string()),
                "{said:?}"
            );
        }
    }

    #[test]
    fn what_a_play_or_a_block_sets_for_a_module_holds_for_its_tasks() {
        // The innermost defaults stand for all the others of the module.
        let text = "- hosts: all\n  module_defaults:\n    community.crypto.openssl_dhparam:\n      size: 1024\n    openssh_keypair: {type: dsa, size: 1024}\n  tasks:\n  - openssl_dhparam: {path: /a.pem}\n  - openssl_dhparam: {path: /b.pem, size: 2048}\n  - openssh_keypair: {path: /a}\n    module_defaults:\n    - openssh_keypair: {type: ed25519}\n  - block:\n    - openssl_dhparam:\n    module_defaults: {openssl_dhparam: {path: /c.pem}}\n";
        assert_eq!(
            said(text),
            [
                "4 FFDH-1024",
                "7 openssl_dhparam",
                "8 FFDH-2048",
                "8 openssl_dhparam",
                "9 openssh_keypair",
                "11 Ed25519",
                "13 FFDH",
                "13 openssl_dhparam; newKey.size=left to the default",
            ]
        );
    }

    #[test]
    fn a_task_that_an_alias_names_again_is_one() {
        let text = "- hosts: a\n  tasks: &all\n  - openssl_dhparam: &dh\n      size: 1024\n- hosts: b\n  tasks: *all\n- hosts: c\n  tasks:\n  - openssl_dhparam:\n      <<: *dh\n      path: /b.pem\n";
        assert_eq!(
            said(text),
            [
                "3 openssl_dhparam",
                "4 FFDH-1024",
                "4 FFDH-1024",
                "9 openssl_dhparam"
            ]
        );
    }

    #[test]
    fn a_playbook_in_a_map_of_kubernetes_is_read() {
        let text = "apiVersion: v1\nkind: ConfigMap\ndata:\n  site.yml: |\n    ---\n    - hosts: all\n      tasks:\n      - openssl_dhparam:\n          size: 1024\n  other: |\n    - openssh_keypair: {type: dsa}\n      when: false\n";
        let wanted = ["8 openssl_dhparam", "9 FFDH-1024"];
        assert_eq!(said(text), wanted);
        assert_eq!(said(&text.replace("ConfigMap", "Filler")), [""; 0]);
        let list = format!("kind: List\nitems:\n- {}", text.replace('\n', "\n  "));
        assert_eq!(said(&list), ["10 openssl_dhparam", "11 FFDH-1024"]);
    }

    #[test]
    fn what_is_not_read_is_said() {
        let good = format!("- hosts: all\n  tasks:\n  - {DH}\n");
        for bad in ["  - a: b: c\n", "  - \"a\n", "\t- a: b\n", "  -\n   ? a\n"] {
            let found = scan("site.yml", &format!("{good}{bad}"));
            assert!(found.partly_read, "{bad}");
            assert_eq!(all(&found), DH_SAID, "{bad}");
        }
        // Without one of the modules nothing is missing.
        assert!(!scan("site.yml", "- a: b: c\n").partly_read);
        let many = format!(
            "- hosts: all\n  tasks:\n{}",
            format!("  - {DH}\n").repeat(5_000)
        );
        let found = scan("site.yml", &many);
        assert!(found.partly_read);
        // Blocks that name one another, and defaults that are long.
        let mut deep = String::from("- block: &a0 []\n");
        let mut wide = String::from("- block: &a0 [{openssl_dhparam: }]\n");
        for i in 1..200 {
            let last = i - 1;
            deep.push_str(&format!("- block: &a{i}\n  - block: *a{last}\n"));
            wide.push_str(&format!(
                "- block: &a{i}\n  - block: *a{last}\n  - block: *a{last}\n"
            ));
        }
        let begin = crate::worktime::used();
        for text in [deep, wide] {
            assert!(scan("site.yml", &format!("{text}# openssl_dhparam\n")).partly_read);
        }
        let used = crate::worktime::used() - begin;
        assert!(used.as_secs() < 60, "{used:?}");
    }

    #[test]
    fn a_task_of_ansible_says_which_key_it_makes() {
        let text = "- hosts: all\n  tasks:\n  - name: filler\n    community.crypto.openssl_privatekey:\n      path: /a.pem\n      size: 1024\n      type: RSA\n  - community.crypto.openssl_dhparam:\n      path: /dh.pem\n      size: 1024\n  - openssl_csr: path=/a.csr digest=sha1\n  - community.crypto.x509_certificate:\n      selfsigned_digest: md5\n      provider: selfsigned\n  - community.crypto.openssl_privatekey:\n      path: /b.pem\n  - community.crypto.openssh_keypair:\n      type: ed25519\n  - copy:\n      size: 512\n";
        assert_eq!(
            said(text),
            [
                "4 openssl_privatekey",
                "7 RSA-1024",
                "8 openssl_dhparam",
                "10 FFDH-1024",
                "11 SHA-1",
                "11 openssl_csr",
                "12 x509_certificate",
                "13 MD5",
                "15 RSA",
                "15 openssl_privatekey; newKey.size=left to the default",
                "17 openssh_keypair",
                "18 Ed25519",
            ]
        );
        let variable = "- openssl_privatekey:\n    size: \"{{ filler }}\"\n";
        assert_eq!(
            said(variable),
            ["1 openssl_privatekey; newKey.size.notRecognised=?", "2 RSA"]
        );
    }
}
