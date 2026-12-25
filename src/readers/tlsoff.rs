//! Settings that switch TLS off, and what of a file holds then.
//!
//! A server keeps its versions, ciphers and curves in the file also while TLS
//! is switched off, for the whole server or for one virtual host. None of them
//! is in use then. This module knows the switches, follows each to the block
//! that it holds for, and writes one entry that says that TLS is off there.
//! Where the switch holds for the whole server and nothing in the file
//! switches TLS on again, the entry says that the server speaks without
//! encryption.
//!
//! The switches, each from the official manual of its product:
//!
//! - Apache httpd, `mod_ssl`: `SSLEngine` for the server and for a virtual
//!   host, `SSLProxyEngine` for a proxy section too. Both are off by default.
//! - nginx: `ssl` (`ngx_http_ssl_module` and `ngx_mail_ssl_module`, obsolete
//!   since 1.15.0), beside which `listen ... ssl` switches TLS on, and
//!   `proxy_ssl` (`ngx_stream_proxy_module`).
//! - PostgreSQL, "Connections and Authentication": `ssl`, whose value is a
//!   word for yes or no or the start of one ("Setting Parameters").
//! - Pgpool-II, "Secure Socket Layer (SSL)": `ssl`.
//! - Dovecot, "Core Settings": `ssl = no`, "SSL/TLS is completely disabled".
//!   A listener with `ssl = yes` is passed over then (`service.c`).
//! - MySQL, "Server Command Options" and "Program Option Modifiers": `ssl=OFF`,
//!   `skip-ssl`, `disable-ssl`; "Command Options for Connecting to the Server":
//!   `ssl-mode=DISABLED`. MariaDB, "mariadbd Options": `skip-ssl`. The groups
//!   that the server reads are those of "Configuring MariaDB with Option
//!   Files".
//! - lighttpd, "Docs_SSL": `ssl.engine` for the server and for one socket.
//! - Postfix, postconf(5): `smtpd_tls_security_level = none` ("TLS will not be
//!   used") and `smtp_tls_security_level = none` ("unless enabled for specific
//!   destinations via smtp_tls_policy_maps"), which override the older
//!   `smtpd_use_tls`, `smtpd_enforce_tls`, `smtp_use_tls` and
//!   `smtp_enforce_tls`. `smtpd_tls_wrappermode = yes` overrides them all.
//! - Redis, `redis.conf`: `tls-port 0`, while `tls-replication` and
//!   `tls-cluster` use TLS for connections of their own.
//! - vsftpd, vsftpd.conf(5): `ssl_enable`, which is NO by default.
//! - HashiCorp Vault and OpenBao, "`tcp` listener configuration", and Boundary,
//!   "`tcp` listener": `tls_disable` of each listener ("Vault assumes TLS by
//!   default"), which listens on its own computer unless `address` says
//!   something else. In Boundary the settings for TLS are for the purposes
//!   `api` and `ops`: "The cluster and proxy connections use their own
//!   ephemeral TLS stacks". Of two lines the last one counts (`decoder.go` of
//!   HCL 1).
//! - Istio, "Gateway": `mode` of each server. With `PASSTHROUGH`, which holds
//!   without the setting, and with `AUTO_PASSTHROUGH` the gateway passes TLS on
//!   ("We don't need to setup TLS context for passthrough mode", `gateway.go`).
//!   This is no server without encryption.
//!
//! HAProxy uses TLS on each `bind` line that says `ssl`, and the reader of TLS
//! settings takes no other. OpenSSL, OpenVPN, Envoy, Caddy, Traefik, the flags
//! of Go servers and the properties of Java have no switch of this kind: what
//! their files set is in use wherever the program uses TLS.

use super::conftext::{self, Line, Sep};
use super::keys;
use super::tlsconf::{
    APACHE, APACHE_PROXY, DOVECOT, GENERIC, ISTIO, LIGHTTPD, MYSQL, NGINX, NGINX_UP, PGPOOL,
    POSTFIX, POSTFIX_CLI, POSTFIX_CLI_MUST, POSTFIX_SRV, POSTFIX_SRV_MUST, POSTGRES, REDIS, VAULT,
    VSFTPD,
};
use crate::model::{Asset, AssetKind, Basis, Found, Occurrence, ProtocolAsset, ProtocolType};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// The property with the setting that switches TLS off.
pub(crate) const SWITCHED_OFF: &str = "tls.switchedOff";

/// The property with the setting that passes TLS on to another server.
const PASSED_ON: &str = "tls.passedOn";

/// The switch of a gateway that can pass TLS on.
const MODE: &str = "mode";

/// How far a block is followed outwards.
const DEEPEST: usize = 64;
/// How much of the name of a block is kept.
const LONGEST_NAME: usize = 120;
/// How many lines are named one by one.
const MOST_LINES: usize = 12;

/// The block that stands for all groups of an option file that the server of
/// MySQL or MariaDB reads. The numbers of real blocks are places in the file.
const SERVER_GROUPS: usize = usize::MAX;
/// The same for the groups that all programs read that connect to a server.
const CLIENT_GROUPS: usize = usize::MAX - 1;

/// How much a setting counts beside the others of its product.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Weight {
    /// An older setting: it counts where the newer one is not set.
    Older,
    Usual,
    /// TLS is in use whatever the other settings say.
    Always,
}

/// How the value of a switch reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    /// A word for yes or no
    YesNo,
    /// The same for a setting that a newer one overrides
    OlderYesNo,
    /// Off with this word, on with any other; without a value it says nothing
    OffWith(&'static str),
    /// The name alone says it (`skip-ssl`, `ssl`), and `0` behind it turns it
    /// round. No other word does: with `skip-ssl=FALSE` the server is without
    /// TLS.
    Says(bool),
    /// On where it has a value that is no word for no, and else it says nothing
    Needs,
    /// Off with a word for yes (`tls_disable`)
    Disables,
    /// Off with a word for passing TLS on, on with any other (`mode`)
    PassesOn,
}

struct Switch {
    /// As the manual writes it
    name: &'static str,
    sep: Sep,
    /// The settings that are in use only while TLS is on
    products: &'static [&'static str],
    /// The variable that it sets, where several names set one
    variable: &'static str,
    form: Form,
}

const fn switch(
    name: &'static str,
    sep: Sep,
    products: &'static [&'static str],
    variable: &'static str,
    form: Form,
) -> Switch {
    Switch {
        name,
        sep,
        products,
        variable,
        form,
    }
}

/// The products whose files have `ssl = off`. The file says which one it is.
const WITH_SSL: &[&str] = &[POSTGRES, PGPOOL, DOVECOT, MYSQL, GENERIC];

static SWITCHES: &[Switch] = &[
    switch("SSLEngine", Sep::Space, &[APACHE], "engine", Form::YesNo),
    switch(
        "SSLProxyEngine",
        Sep::Space,
        &[APACHE_PROXY],
        "engine",
        Form::YesNo,
    ),
    switch("ssl", Sep::Assign, WITH_SSL, "ssl", Form::YesNo),
    switch("skip-ssl", Sep::Space, &[MYSQL], "ssl", Form::Says(false)),
    switch(
        "disable-ssl",
        Sep::Space,
        &[MYSQL],
        "ssl",
        Form::Says(false),
    ),
    switch("ssl", Sep::Space, &[MYSQL], "ssl", Form::Says(true)),
    switch("enable-ssl", Sep::Space, &[MYSQL], "ssl", Form::Says(true)),
    switch(
        "ssl-mode",
        Sep::Assign,
        &[MYSQL],
        "ssl",
        Form::OffWith("disabled"),
    ),
    switch(
        "ssl.engine",
        Sep::Assign,
        &[LIGHTTPD],
        "engine",
        Form::YesNo,
    ),
    switch(
        "smtpd_tls_security_level",
        Sep::Assign,
        &[POSTFIX_SRV],
        "level",
        Form::OffWith("none"),
    ),
    switch(
        "smtpd_tls_wrappermode",
        Sep::Assign,
        &[POSTFIX_SRV],
        "wrapper",
        Form::Needs,
    ),
    switch(
        "smtpd_use_tls",
        Sep::Assign,
        &[POSTFIX_SRV],
        "use",
        Form::OlderYesNo,
    ),
    switch(
        "smtpd_enforce_tls",
        Sep::Assign,
        &[POSTFIX_SRV],
        "enforce",
        Form::OlderYesNo,
    ),
    switch(
        "smtp_tls_security_level",
        Sep::Assign,
        &[POSTFIX_CLI],
        "level",
        Form::OffWith("none"),
    ),
    switch(
        "smtp_tls_wrappermode",
        Sep::Assign,
        &[POSTFIX_CLI],
        "wrapper",
        Form::Needs,
    ),
    switch(
        "smtp_tls_policy_maps",
        Sep::Assign,
        &[POSTFIX_CLI],
        "maps",
        Form::Needs,
    ),
    switch(
        "smtp_tls_per_site",
        Sep::Assign,
        &[POSTFIX_CLI],
        "sites",
        Form::Needs,
    ),
    switch(
        "smtp_use_tls",
        Sep::Assign,
        &[POSTFIX_CLI],
        "use",
        Form::OlderYesNo,
    ),
    switch(
        "smtp_enforce_tls",
        Sep::Assign,
        &[POSTFIX_CLI],
        "enforce",
        Form::OlderYesNo,
    ),
    switch("tls-port", Sep::Space, &[REDIS], "port", Form::OffWith("0")),
    switch(
        "tls-replication",
        Sep::Space,
        &[REDIS],
        "replication",
        Form::Needs,
    ),
    switch("tls-cluster", Sep::Space, &[REDIS], "cluster", Form::Needs),
    switch(
        "ssl_enable",
        Sep::Assign,
        &[VSFTPD, GENERIC],
        "ssl",
        Form::YesNo,
    ),
    switch(
        "tls_disable",
        Sep::Assign,
        &[VAULT],
        "disable",
        Form::Disables,
    ),
    // The same in JSON.
    switch(
        "tls_disable",
        Sep::Colon,
        &[VAULT],
        "disable",
        Form::Disables,
    ),
    // A part of the settings of a gateway does not say that it is of Istio.
    switch("mode", Sep::Colon, &[ISTIO, GENERIC], MODE, Form::PassesOn),
];

/// The switches of nginx. Its statements end with a semicolon, and other
/// software has lines with the same first word.
static SWITCHES_OF_NGINX: &[Switch] = &[
    switch("ssl", Sep::Space, &[NGINX], "ssl", Form::YesNo),
    switch("starttls", Sep::Space, &[NGINX], "starttls", Form::Needs),
    switch("proxy_ssl", Sep::Space, &[NGINX_UP], "ssl", Form::YesNo),
];

/// The settings that say where a server listens: the product, the name, and
/// what separates it from its value.
static LISTENS: &[(&str, &str, Sep)] = &[
    (POSTGRES, "listen_addresses", Sep::Assign),
    (PGPOOL, "listen_addresses", Sep::Assign),
    (MYSQL, "bind-address", Sep::Assign),
    (MYSQL, "bind_address", Sep::Assign),
    (DOVECOT, "listen", Sep::Assign),
    (POSTFIX_SRV, "inet_interfaces", Sep::Assign),
    (REDIS, "bind", Sep::Space),
];

/// The products that listen on the own computer alone while the setting for
/// it is not in the file: "Connections and Authentication" of PostgreSQL and
/// "Connections and Authentication" of Pgpool-II.
static HERE_BY_ITSELF: &[(&str, &str)] =
    &[(POSTGRES, "listen_addresses"), (PGPOOL, "listen_addresses")];

/// A word for yes or no, or the start of one that leaves no choice.
pub(super) fn yes_or_no(word: &str) -> Option<bool> {
    let word = word.trim().to_ascii_lowercase();
    let starts = |full: &str, least: usize| word.len() >= least && full.starts_with(&word);
    if word == "0" || starts("off", 2) || starts("no", 1) || starts("false", 1) {
        return Some(false);
    }
    if word == "1" || starts("on", 2) || starts("yes", 1) || starts("true", 1) {
        return Some(true);
    }
    match word.as_str() {
        "disable" | "disabled" => Some(false),
        "enable" | "enabled" | "optional" | "required" | "auto" => Some(true),
        _ => None,
    }
}

/// Whether an address, or a list of them, is the own computer and nothing else.
/// An empty list is one too: a socket in the file system is left.
pub(super) fn only_here(value: &str) -> bool {
    value
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | '[' | ']' | '"' | '\''))
        .filter(|word| !word.is_empty())
        .all(|word| {
            // Redis goes on without an address that a minus stands before.
            let word = word.trim_start_matches('-');
            word.eq_ignore_ascii_case("localhost")
                || word.eq_ignore_ascii_case("loopback-only")
                || word.eq_ignore_ascii_case("_local_")
                || word.starts_with('/')
                || word
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|address| address.is_loopback())
        })
}

/// Whether the address of a listener (`127.0.0.1:8200`, `[::1]:8200`) is the
/// own computer. Without a host it is every address.
fn listens_here(address: &str) -> bool {
    let host = match address.strip_prefix('[') {
        Some(rest) => rest.split(']').next().unwrap_or(""),
        None => match address.rsplit_once(':') {
            Some((host, _)) if !host.contains(':') => host,
            _ => address,
        },
    };
    !host.is_empty() && only_here(host)
}

/// What a line says of TLS in its block.
#[derive(Debug, Clone)]
struct Turn {
    line: u32,
    on: bool,
    weight: Weight,
    /// The setting in words of this program: nothing else of the line
    written: String,
    /// The block that the line stands in, for a reader of the report
    context: String,
    /// TLS that is not on here is passed on to another server
    passes_on: bool,
}

/// How a block counts for the switches in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Counts {
    /// For itself and for the blocks inside it
    Itself,
    /// For the block around it (`<IfModule>`)
    Around,
    /// The same, under a condition that is not known here (`<IfDefine>`)
    Perhaps,
    /// A listener of Dovecot, whose `ssl` is another setting
    Listener,
    /// The level of a file at which the settings of a server start
    Start,
    /// A listener of Vault, with a switch of its own. One of the type `unix`
    /// is a socket in the file system.
    Vault { socket: bool },
    /// `listener` without its type, which stands inside it (`type = "tcp"`, or
    /// a block with this name)
    VaultListeners,
}

#[derive(Debug)]
struct Block {
    parent: usize,
    counts: Counts,
    /// The block has no name: an object in JSON
    nameless: bool,
    /// The name and the line, as the report shows them
    shown: String,
}

/// What a listener of Vault says of itself.
#[derive(Debug, Default)]
struct Listener {
    /// Only the own computer reaches its address
    here: Option<bool>,
    /// A socket in the file system
    socket: bool,
    /// Its connections have TLS of their own, whatever the settings say
    own_tls: bool,
}

/// The switches of one file, each with the block that it holds for.
#[derive(Debug, Default)]
pub(super) struct Switches {
    blocks: HashMap<usize, Block>,
    turns: HashMap<(usize, &'static str), BTreeMap<&'static str, Turn>>,
    /// The blocks with one inside them in which TLS is on
    on_inside: HashSet<(usize, &'static str)>,
    /// Whether a server listens on the own computer alone, by the last line
    /// that says where
    here: HashMap<&'static str, bool>,
    /// The servers that take no connection over a network at all
    no_network: HashSet<&'static str>,
    /// What the listeners of Vault say of themselves, by their blocks
    listeners: HashMap<usize, Listener>,
    /// The last block that was opened in each block
    last_inside: HashMap<usize, usize>,
    /// The file is a document or program code: it can hold several examples,
    /// and none of them says that TLS is off in another
    examples: bool,
}

/// The groups of an option file of MySQL or MariaDB.
fn group(name: &str) -> Option<usize> {
    let version = |start: &str| {
        name.strip_prefix(start)
            .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
    };
    match name {
        "mysqld" | "server" | "mariadb" | "mariadbd" | "galera" | "client-server" => {
            Some(SERVER_GROUPS)
        }
        "client" | "client-mariadb" => Some(CLIENT_GROUPS),
        _ if version("mysqld-") || version("mariadb-") || version("mariadbd-") => {
            Some(SERVER_GROUPS)
        }
        _ => None,
    }
}

impl Switches {
    pub(super) fn new(examples: bool) -> Self {
        Self {
            examples,
            ..Self::default()
        }
    }

    /// A block or a section opens. `raw` is its line, `parent` the block that
    /// it stands in, 0 for none.
    pub(super) fn open(&mut self, id: usize, parent: usize, line: u32, raw: &str) {
        let shown = super::tlsconf::block_name(raw, false);
        let name: String = shown
            .chars()
            .take(LONGEST_NAME)
            .collect::<String>()
            .to_ascii_lowercase();
        let (mut parent, mut counts) = (parent, Counts::Itself);
        if raw.starts_with('[') {
            if let Some(all) = group(name.trim_matches(['[', ']'])) {
                (parent, counts) = (all, Counts::Around);
            }
        } else if raw.starts_with('<') {
            let argument = name.split_whitespace().nth(1).unwrap_or("");
            counts = match name.split_whitespace().next().unwrap_or("") {
                "ifmodule" if !argument.starts_with('!') => Counts::Around,
                "global" => Counts::Around,
                word if word.starts_with("if") => Counts::Perhaps,
                _ => Counts::Itself,
            };
        } else {
            counts = match name.split_whitespace().next().unwrap_or("") {
                "inet_listener" => Counts::Listener,
                "http" | "mail" | "stream" if parent == 0 => Counts::Start,
                _ => self.of_vault(raw, parent).unwrap_or(Counts::Itself),
            };
        }
        let nameless = name.is_empty();
        let shown = format!("{}, line {line}", conftext::shown(&shown, LONGEST_NAME));
        let block = Block {
            parent,
            counts,
            nameless,
            shown,
        };
        // A second section of one name goes on with the first.
        self.blocks.entry(id).or_insert(block);
        self.last_inside.insert(parent, id);
    }

    /// Whether a block is a listener of Vault, OpenBao or Boundary, or holds
    /// some of them: `listener "tcp" {`, and `"listener": [{"tcp": {` in JSON.
    /// `raw` is the line that opens it.
    fn of_vault(&self, raw: &str, parent: usize) -> Option<Counts> {
        let name = raw.trim_end_matches('{');
        let name = name.rsplit([';', '{', '}']).next().unwrap_or(name);
        // In a program the settings can begin right behind a quote mark.
        let own = name.rfind("listener").and_then(|at| {
            let (front, own) = name.split_at_checked(at)?;
            (front.ends_with(['\'', '"', '`']) && own.starts_with("listener ")).then_some(own)
        });
        let mut words = own
            .unwrap_or(name)
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .filter(|word| !word.is_empty());
        let counts = |at: &usize| self.blocks.get(at).map(|block| block.counts);
        let of_type = |word: &str| match word {
            "tcp" => Some(Counts::Vault { socket: false }),
            "unix" => Some(Counts::Vault { socket: true }),
            _ => None,
        };
        let outer = |at: usize| {
            let around = self.blocks.get(&at);
            at == 0 || around.is_some_and(|block| block.nameless && block.parent == 0)
        };
        match (words.next(), words.next(), words.next()) {
            (Some("listener"), Some(kind), None) => of_type(kind),
            (Some("listener"), None, None) if outer(parent) => Some(Counts::VaultListeners),
            (Some(kind), None, None) if counts(&parent) == Some(Counts::VaultListeners) => {
                of_type(kind)
            }
            // The next object of the same list.
            (None, ..) => {
                let before = self.last_inside.get(&parent).and_then(counts);
                before.filter(|counts| *counts == Counts::VaultListeners)
            }
            _ => None,
        }
    }

    /// Whether a block is a listener of Vault, OpenBao or Boundary.
    pub(super) fn is_listener(&self, block: usize) -> bool {
        let block = self.blocks.get(&block).map(|block| block.counts);
        matches!(block, Some(Counts::Vault { .. } | Counts::VaultListeners))
    }

    fn parent(&self, block: usize) -> usize {
        self.blocks.get(&block).map_or(0, |block| block.parent)
    }

    /// The block that a line in this one counts for, and whether it counts
    /// only under a condition. `None` for a line that is no switch there.
    fn counts_for(&self, block: usize) -> Option<(usize, bool)> {
        let (mut at, mut perhaps) = (block, false);
        for _ in 0..DEEPEST {
            match self.blocks.get(&at).map(|block| block.counts) {
                Some(Counts::Around) => {}
                Some(Counts::Perhaps) => perhaps = true,
                Some(Counts::Listener) => return None,
                _ => return Some((at, perhaps)),
            }
            at = self.parent(at);
        }
        None
    }

    /// Take a line that may be a switch, or say where the server listens.
    pub(super) fn read(&mut self, line: &Line, block: usize) {
        let key = line.key_lower();
        if key.is_empty() {
            return;
        }
        let value = conftext::unquote(&line.value).trim();
        let listener = self.is_listener(block);
        if listener {
            self.of_listener(&key, value, block);
        }
        self.listens(line, &key, value, block);
        let statement = line.raw.ends_with(';');
        if statement && key == "listen" && line.sep == Sep::Space {
            let mut words = value.split_whitespace();
            if words.any(|word| matches!(word, "ssl" | "quic")) {
                self.turn(line, block, "listen", &[NGINX], true, Weight::Always, "");
            }
            return;
        }
        // An option of MySQL may be written with either sign, and with
        // `loose-` before it.
        let option = key.replace('_', "-");
        let option = option.strip_prefix("loose-").unwrap_or(&option);
        let own = SWITCHES_OF_NGINX.iter().filter(|_| statement);
        let found = own.chain(SWITCHES).find(|switch| {
            if switch.products.first() == Some(&MYSQL) {
                let alone = matches!(switch.form, Form::Says(_));
                switch.name == option && (line.sep == switch.sep || alone)
            } else {
                let name = if switch.name == "ssl" {
                    option
                } else {
                    key.as_str()
                };
                let fits = switch.form != Form::Disables || listener;
                fits && switch.name.eq_ignore_ascii_case(name) && line.sep == switch.sep
            }
        });
        let Some(switch) = found else {
            return;
        };
        let word = value.split_whitespace().next().unwrap_or("");
        let on = match switch.form {
            Form::YesNo | Form::OlderYesNo => yes_or_no(word),
            Form::OffWith(off) => (!word.is_empty()).then(|| !word.eq_ignore_ascii_case(off)),
            // `skip-ssl=0` takes it back.
            Form::Says(on) => Some(on == (word != "0")),
            Form::Needs => (!word.is_empty() && yes_or_no(word) != Some(false)).then_some(true),
            Form::Disables => yes_or_no(word).map(|yes| !yes),
            Form::PassesOn => (!word.is_empty()).then(|| {
                let mut words = ["PASSTHROUGH", "AUTO_PASSTHROUGH"].iter();
                !words.any(|passes| word.eq_ignore_ascii_case(passes))
            }),
        };
        let Some(on) = on else {
            // The last line counts, and it says nothing that is known here.
            self.forget(block, switch);
            return;
        };
        let weight = match switch.form {
            Form::OlderYesNo => Weight::Older,
            Form::Needs => Weight::Always,
            _ => Weight::Usual,
        };
        let off = match switch.form {
            Form::Says(_) => "",
            _ => word,
        };
        let written = match (off, switch.sep) {
            ("", _) => switch.name.to_string(),
            // The word is one of those that `yes_or_no` or the table knows.
            (word, _) if switch.form == Form::PassesOn => {
                format!("{}: {}", switch.name, word.to_ascii_uppercase())
            }
            (word, Sep::Assign) => format!("{} = {}", switch.name, word.to_ascii_lowercase()),
            (word, Sep::Colon) => format!("{}: {}", switch.name, word.to_ascii_lowercase()),
            (word, Sep::Space) => format!("{} {}", switch.name, word.to_ascii_lowercase()),
        };
        let written = if on { String::new() } else { written };
        let (variable, products) = (switch.variable, switch.products);
        self.turn(line, block, variable, products, on, weight, &written);
    }

    /// What a line says of the listener of Vault that it stands in.
    fn of_listener(&mut self, key: &str, value: &str, block: usize) {
        let counts = self.blocks.get(&block).map(|block| block.counts);
        let listener = self.listeners.entry(block).or_default();
        listener.socket |= counts == Some(Counts::Vault { socket: true });
        match key {
            "address" => listener.here = (!value.is_empty()).then(|| listens_here(value)),
            "type" => listener.socket = value.eq_ignore_ascii_case("unix"),
            "purpose" => {
                let mut words = conftext::words(value).into_iter();
                listener.own_tls =
                    !value.is_empty() && words.all(|word| matches!(word, "cluster" | "proxy"));
            }
            _ => {}
        }
    }

    /// Where a server listens.
    fn listens(&mut self, line: &Line, key: &str, value: &str, block: usize) {
        let place = self.counts_for(block).map(|(at, _)| at);
        let of_the_server = |product: &str| {
            let level = if product == MYSQL { SERVER_GROUPS } else { 0 };
            place == Some(level)
        };
        for (product, name, sep) in LISTENS {
            if *name == key && *sep == line.sep && of_the_server(product) {
                self.here.insert(product, only_here(value));
            }
        }
        // "The server permits only local connections"; `port 0` of Redis: it
        // "will not listen on a TCP socket".
        let closed = match key.replace('_', "-").as_str() {
            "skip-networking" => Some((MYSQL, yes_or_no(value) != Some(false))),
            "port" if line.sep == Sep::Space => Some((REDIS, value == "0")),
            _ => None,
        };
        if let Some((product, closed)) = closed.filter(|(product, _)| of_the_server(product)) {
            if closed {
                self.no_network.insert(product);
            } else {
                self.no_network.remove(product);
            }
        }
    }

    /// Take a setting back. In a document an example stays what it is.
    fn forget(&mut self, block: usize, switch: &Switch) {
        let Some((at, false)) = self.counts_for(block) else {
            return;
        };
        if self.examples {
            return;
        }
        for product in switch.products {
            if let Some(turns) = self.turns.get_mut(&(at, *product)) {
                turns.remove(switch.variable);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn turn(
        &mut self,
        line: &Line,
        block: usize,
        variable: &'static str,
        products: &'static [&'static str],
        on: bool,
        weight: Weight,
        written: &str,
    ) {
        let Some((at, perhaps)) = self.counts_for(block) else {
            return;
        };
        // Under a condition TLS may be on. That it may be off changes nothing.
        if perhaps && !on {
            return;
        }
        let always = on && self.examples;
        let place = self.blocks.get(&at).or_else(|| self.blocks.get(&block));
        let turn = Turn {
            line: line.number,
            on,
            weight: if always { Weight::Always } else { weight },
            written: written.to_string(),
            context: place.map(|block| block.shown.clone()).unwrap_or_default(),
            passes_on: variable == MODE,
        };
        for product in products {
            let turns = self.turns.entry((at, *product)).or_default();
            let stays = turns
                .get(variable)
                .is_some_and(|old| old.weight == Weight::Always && turn.weight < old.weight);
            // The last line of a setting counts.
            if !stays {
                turns.insert(variable, turn.clone());
            }
        }
    }

    /// The setting that decides in a block, when there is one in the block
    /// itself.
    fn decides(&self, at: usize, product: &'static str) -> Option<&Turn> {
        // Of two old settings the one that switches TLS on counts.
        let rank = |turn: &Turn| {
            (
                turn.weight,
                turn.weight == Weight::Older && turn.on,
                turn.line,
            )
        };
        self.turns
            .get(&(at, product))?
            .values()
            .max_by_key(|turn| rank(turn))
    }

    /// To be called behind the last line of the file.
    pub(super) fn end(&mut self) {
        let listeners = &self.listeners;
        self.turns.retain(|(block, product), _| {
            *product != VAULT || listeners.get(block).is_none_or(|own| !own.own_tls)
        });
        let mut inside = HashSet::new();
        for (block, product) in self.turns.keys() {
            if !self.decides(*block, product).is_some_and(|turn| turn.on) {
                continue;
            }
            let mut at = *block;
            for _ in 0..DEEPEST {
                if at == 0 {
                    break;
                }
                at = self.parent(at);
                if !inside.insert((at, *product)) {
                    break;
                }
            }
        }
        self.on_inside = inside;
    }

    /// Whether a line of this block itself says if TLS is on for a product.
    pub(super) fn says(&self, product: &'static str, block: usize) -> bool {
        self.decides(block, product).is_some()
    }

    /// The setting that switches TLS off for what stands in this block, and
    /// the block that it stands in. `None` when TLS is on there, when nothing
    /// is said of it, and when a block inside this one switches it on: that
    /// one takes the settings of the block around it.
    fn off_for(&self, product: &'static str, block: usize) -> Option<(usize, &Turn)> {
        let own = self.counts_for(block).map_or(block, |(at, _)| at);
        if self.on_inside.contains(&(own, product)) {
            return None;
        }
        let mut at = own;
        for _ in 0..DEEPEST {
            if let Some(turn) = self.decides(at, product) {
                return (!turn.on).then_some((at, turn));
            }
            if at == 0 {
                break;
            }
            at = self.parent(at);
            // What all clients read is no setting of other software.
            if at == CLIENT_GROUPS && product != MYSQL {
                at = 0;
            }
        }
        // A program that connects to a server reads the group for all clients.
        let client = product == MYSQL && own != SERVER_GROUPS && own != 0;
        self.decides(CLIENT_GROUPS, product)
            .filter(|turn| client && !turn.on)
            .map(|turn| (CLIENT_GROUPS, turn))
    }

    /// The same for the settings of a product, whose name says for which side
    /// of it they are.
    pub(super) fn off(&self, product: &'static str, block: usize) -> Option<Off> {
        let (product, (at, turn)) = match product {
            POSTFIX_SRV_MUST => (POSTFIX_SRV, self.off_for(POSTFIX_SRV, block)?),
            POSTFIX_CLI_MUST => (POSTFIX_CLI, self.off_for(POSTFIX_CLI, block)?),
            // The lists and the curves of Postfix are for both sides.
            POSTFIX => {
                self.off_for(POSTFIX_CLI, block)?;
                (POSTFIX_SRV, self.off_for(POSTFIX_SRV, block)?)
            }
            _ => (product, self.off_for(product, block)?),
        };
        Some(self.entry(product, at, turn))
    }

    fn entry(&self, product: &'static str, at: usize, turn: &Turn) -> Off {
        Off {
            product,
            context: turn.context.clone(),
            line: turn.line,
            setting: turn.written.clone(),
            lines: BTreeSet::new(),
            by_default: false,
            remark: "",
            reach: if turn.passes_on {
                Reach::PassedOn
            } else if !self.is_whole(product, at) {
                Reach::Part
            } else if product == VAULT {
                let listener = self.listeners.get(&at);
                Reach::Listener {
                    here: listener.is_none_or(|own| own.socket || own.here != Some(false)),
                }
            } else if self.no_network.contains(product) || self.here.get(product) == Some(&true) {
                Reach::Here
            } else {
                let unsaid = !self.here.contains_key(product);
                let by_itself = HERE_BY_ITSELF
                    .iter()
                    .find(|(of, _)| *of == product && unsaid)
                    .map(|(_, setting)| *setting);
                Reach::Server(by_itself)
            },
        }
    }

    /// Whether a switch in this block holds for the whole server, and nothing
    /// in the file switches TLS on. Each listener of Vault stands for itself.
    fn is_whole(&self, product: &'static str, at: usize) -> bool {
        let level = match product {
            VAULT => self.is_listener(at),
            // Connections to other servers, those that a gateway passes on, and
            // files whose program is not known
            APACHE_PROXY | NGINX_UP | ISTIO | GENERIC => return false,
            // A part of the settings of nginx has no outer block, and can be
            // meant for one server.
            NGINX => self
                .blocks
                .get(&at)
                .is_some_and(|block| block.counts == Counts::Start),
            MYSQL => at == SERVER_GROUPS,
            _ => at == 0,
        };
        level && !self.examples && !self.on_inside.contains(&(at, product))
    }

    /// The servers for which the file switches TLS off as a whole. `is` says
    /// whether the file is one of a product that shares its words with others.
    pub(super) fn whole(&self, is: impl Fn(&'static str) -> bool) -> Vec<Off> {
        let mut all: Vec<Off> = Vec::new();
        for (at, product) in self.turns.keys() {
            if !self.is_whole(product, *at) || (WITH_SSL.contains(product) && !is(product)) {
                continue;
            }
            if let Some(turn) = self.decides(*at, product).filter(|turn| !turn.on) {
                all.push(self.entry(product, *at, turn));
            }
        }
        all.sort_by_key(|off| (off.line, off.product));
        all
    }
}

/// How far a switch reaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Reach {
    /// One block of the file, or one of several uses
    Part,
    /// One server of a gateway, which passes TLS on to the server behind it
    PassedOn,
    /// The whole server. The setting that says where it listens, when it is
    /// not in the file and the server then listens on the own computer only.
    Server(Option<&'static str>),
    /// The whole server, which listens on the own computer only
    Here,
    /// One listener of a server, and whether only the own computer reaches it
    Listener { here: bool },
}

/// TLS is off for a server or for a part of it.
#[derive(Debug, Clone)]
pub(super) struct Off {
    pub(super) product: &'static str,
    /// The block, in words of the file, or nothing
    pub(super) context: String,
    /// The line that switches it off
    pub(super) line: u32,
    /// The setting, in words of this program
    pub(super) setting: String,
    /// The lines of the settings that are not in use for this reason
    pub(super) lines: BTreeSet<u32>,
    pub(super) reach: Reach,
    /// No line says it: TLS is off until a setting switches it on, and the
    /// file does not have that one
    by_default: bool,
    /// Where the settings are in use all the same, as a sentence, or nothing
    pub(super) remark: &'static str,
}

impl Off {
    pub(super) fn new(product: &'static str, line: u32, setting: &str, reach: Reach) -> Self {
        Self {
            product,
            context: String::new(),
            line,
            setting: setting.to_string(),
            lines: BTreeSet::new(),
            reach,
            by_default: false,
            remark: "",
        }
    }

    /// TLS is off because a setting is not in the file, which `setting` says
    /// (`TLSConnect is not set`). `line` is that of the first setting that is
    /// not in use for this reason.
    pub(super) fn by_default(product: &'static str, line: u32, setting: &str) -> Self {
        Self {
            by_default: true,
            ..Self::new(product, line, setting, Reach::Part)
        }
    }

    /// A server of a gateway without `mode`, whose first value `PASSTHROUGH`
    /// holds then. `line` is that of its first setting.
    pub(super) fn without_a_mode(line: u32, context: &str) -> Self {
        let setting = "mode is not set, which means PASSTHROUGH";
        Self {
            context: context.to_string(),
            by_default: true,
            ..Self::new(ISTIO, line, setting, Reach::PassedOn)
        }
    }

    /// One entry that says so. It names no version, no cipher and no group.
    pub(super) fn emit(&self, rel: &str, basis: Basis, out: &mut Found) {
        let file = rel.rsplit(['/', '!']).next().unwrap_or(rel);
        let key = format!(
            "tls switched off\0{rel}\0{}\0{}\0{}",
            self.product, self.context, self.line
        );
        // What a gateway passes on is still TLS.
        let passed_on = self.reach == Reach::PassedOn;
        let (state, says) = if passed_on {
            ("passed on", PASSED_ON)
        } else {
            ("switched off", SWITCHED_OFF)
        };
        let mut asset = Asset::new(
            format!("crypto/protocol/tls/{}", keys::public_id(key.as_bytes())),
            format!("TLS {state}: {}, {file}", self.product),
            AssetKind::Protocol(Box::new(ProtocolAsset::new(ProtocolType::Tls, None))),
            basis,
            Occurrence::at(rel)
                .line(self.line)
                .symbol(self.product.to_string()),
        )
        .with("kind", "protocol-settings")
        .with("tls.product", self.product)
        .with(
            says,
            if self.by_default {
                self.setting.clone()
            } else {
                format!("{}, line {}", self.setting, self.line)
            },
        )
        .described(if passed_on {
            "The gateway passes the connections on here and takes no part in their TLS. The \
             versions, cipher suites and groups that this file sets for the same place are not in \
             use, and are not listed. Those of the server behind the gateway count."
        } else if self.by_default {
            "This file does not switch TLS on here. The versions, cipher suites and groups that it \
             sets for the same place are not in use, and are not listed."
        } else if matches!(self.product, POSTFIX_SRV | POSTFIX_CLI) {
            "This file switches TLS off. The versions, cipher suites and groups that it sets are \
             not in use and are not listed, unless master.cf switches TLS on for a single service."
        } else {
            "This file switches TLS off here. The versions, cipher suites and groups that it sets \
             for the same place are not in use, and are not listed."
        });
        if let Some(text) = asset
            .description
            .as_mut()
            .filter(|_| !self.remark.is_empty())
        {
            text.push(' ');
            text.push_str(self.remark);
        }
        if !self.context.is_empty() {
            asset = asset.with("tls.context", self.context.clone());
        }
        let mut lines: Vec<String> = self
            .lines
            .iter()
            .filter(|line| self.by_default || **line != self.line)
            .take(MOST_LINES + 1)
            .map(|line| format!("line {line}"))
            .collect();
        if lines.len() > MOST_LINES {
            lines.truncate(MOST_LINES);
            lines.push("others below".to_string());
        }
        if !lines.is_empty() {
            let why = if passed_on {
                "the gateway passes TLS on".to_string()
            } else if self.by_default {
                "nothing in this file switches TLS on for them".to_string()
            } else {
                format!("line {} switches TLS off", self.line)
            };
            asset = asset.with(
                "tls.setting.notInEffect",
                format!("{}: {why}", lines.join(", ")),
            );
        }
        asset = match self.reach {
            Reach::Part | Reach::PassedOn => asset,
            Reach::Server(unsaid) => {
                let place = unsaid.map_or_else(String::new, |setting| {
                    format!(
                        ". Without {setting}, which is not set here, the server listens on this \
                         computer only"
                    )
                });
                asset.with(
                    "protocol.noEncryption",
                    format!(
                        "line {} ({}) switches TLS off, and nothing in this file switches it \
                         on{place}",
                        self.line, self.setting
                    ),
                )
            }
            Reach::Here => asset.with(
                "tls.switchedOff.server",
                "this computer: the server listens on no other address",
            ),
            Reach::Listener { here: false } => asset.with(
                "protocol.noEncryption",
                format!(
                    "line {} ({}) switches TLS off for this listener",
                    self.line, self.setting
                ),
            ),
            Reach::Listener { here: true } => asset.with(
                "tls.switchedOff.server",
                "this computer: the listener has no other address",
            ),
        };
        out.add(asset);
    }
}

#[cfg(test)]
mod tests;
