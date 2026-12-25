//! Explicit listener and channel policy.
use super::{
    fields, items, last_of_each, network, off, only_what_is_left_to_the_default,
    properties_with_lists, say_what_is_whole, suites, text, tls, versions, Ctx, Earlier, FileView,
    Found, Result, Setting, Version,
};
use crate::knowledge::tls_names;
use crate::model::{AlgorithmSpec, Basis, Family, HashAlg, ProtocolType, Unread};
use crate::readers::tlsoff::{only_here, Off, Reach};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

mod by_content;

/// The CipherSpecs of IBM MQ of SSL 3.0, each with its suite (IBM MQ 9.1, "Deprecated CipherSpecs", which gives the hash,
/// the cipher and its bits, and "SSL/TLS CipherSpecs and CipherSuites in IBM MQ
/// classes for Java").
fn suite_of_ssl3(name: &str) -> Option<&'static str> {
    Some(match name {
        "NULL_MD5" => "SSL_RSA_WITH_NULL_MD5",
        "NULL_SHA" => "SSL_RSA_WITH_NULL_SHA",
        "RC2_MD5_EXPORT" => "SSL_RSA_EXPORT_WITH_RC2_CBC_40_MD5",
        "RC4_MD5_EXPORT" => "SSL_RSA_EXPORT_WITH_RC4_40_MD5",
        "RC4_MD5_US" => "SSL_RSA_WITH_RC4_128_MD5",
        "RC4_SHA_US" => "SSL_RSA_WITH_RC4_128_SHA",
        "RC4_56_SHA_EXPORT1024" => "EXP1024-RC4-SHA",
        "DES_SHA_EXPORT" => "SSL_RSA_WITH_DES_CBC_SHA",
        "DES_SHA_EXPORT1024" => "EXP1024-DES-CBC-SHA",
        "TRIPLE_DES_SHA_US" => "SSL_RSA_WITH_3DES_EDE_CBC_SHA",
        "AES_SHA_US" => "TLS_RSA_WITH_AES_128_CBC_SHA",
        _ => return None,
    })
}

/// The CipherSpecs of TLS: the version that a channel with this name speaks,
/// and its suite (IBM MQ 9.4, "TLS CipherSpecs and CipherSuites in IBM MQ
/// classes for Java"; IBM MQ 9.3, "Deprecated CipherSpecs"). Several names end
/// in `SHA256` for the version, and their suite has SHA-1.
fn suite_of_tls(name: &str) -> Option<(&'static str, &'static str)> {
    Some(match name {
        "TLS_RSA_EXPORT_WITH_RC2_40_MD5" => ("TLSv1", "TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5"),
        "TLS_RSA_EXPORT_WITH_RC4_40_MD5" => ("TLSv1", "TLS_RSA_EXPORT_WITH_RC4_40_MD5"),
        "TLS_RSA_WITH_3DES_EDE_CBC_SHA" => ("TLSv1", "TLS_RSA_WITH_3DES_EDE_CBC_SHA"),
        "TLS_RSA_WITH_AES_128_CBC_SHA" => ("TLSv1", "TLS_RSA_WITH_AES_128_CBC_SHA"),
        "TLS_RSA_WITH_AES_256_CBC_SHA" => ("TLSv1", "TLS_RSA_WITH_AES_256_CBC_SHA"),
        "TLS_RSA_WITH_DES_CBC_SHA" => ("TLSv1", "TLS_RSA_WITH_DES_CBC_SHA"),
        "TLS_RSA_WITH_NULL_MD5" => ("TLSv1", "TLS_RSA_WITH_NULL_MD5"),
        "TLS_RSA_WITH_NULL_SHA" => ("TLSv1", "TLS_RSA_WITH_NULL_SHA"),
        "TLS_RSA_WITH_RC4_128_MD5" => ("TLSv1", "TLS_RSA_WITH_RC4_128_MD5"),
        "TLS_RSA_WITH_RC4_128_SHA" => ("TLSv1", "TLS_RSA_WITH_RC4_128_SHA"),
        "TLS_RSA_WITH_NULL_NULL" => ("TLSv1.2", "TLS_NULL_WITH_NULL_NULL"),
        "TLS_RSA_WITH_NULL_SHA256" => ("TLSv1.2", "TLS_RSA_WITH_NULL_SHA256"),
        "TLS_RSA_WITH_RC4_128_SHA256" => ("TLSv1.2", "TLS_RSA_WITH_RC4_128_SHA"),
        "TLS_RSA_WITH_AES_128_CBC_SHA256" => ("TLSv1.2", "TLS_RSA_WITH_AES_128_CBC_SHA256"),
        "TLS_RSA_WITH_AES_256_CBC_SHA256" => ("TLSv1.2", "TLS_RSA_WITH_AES_256_CBC_SHA256"),
        "TLS_RSA_WITH_AES_128_GCM_SHA256" => ("TLSv1.2", "TLS_RSA_WITH_AES_128_GCM_SHA256"),
        "TLS_RSA_WITH_AES_256_GCM_SHA384" => ("TLSv1.2", "TLS_RSA_WITH_AES_256_GCM_SHA384"),
        "ECDHE_ECDSA_3DES_EDE_CBC_SHA256" => ("TLSv1.2", "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA"),
        "ECDHE_ECDSA_AES_128_CBC_SHA256" => ("TLSv1.2", "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256"),
        "ECDHE_ECDSA_AES_128_GCM_SHA256" => ("TLSv1.2", "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"),
        "ECDHE_ECDSA_AES_256_CBC_SHA384" => ("TLSv1.2", "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384"),
        "ECDHE_ECDSA_AES_256_GCM_SHA384" => ("TLSv1.2", "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"),
        "ECDHE_ECDSA_NULL_SHA256" => ("TLSv1.2", "TLS_ECDHE_ECDSA_WITH_NULL_SHA"),
        "ECDHE_ECDSA_RC4_128_SHA256" => ("TLSv1.2", "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA"),
        "ECDHE_RSA_3DES_EDE_CBC_SHA256" => ("TLSv1.2", "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"),
        "ECDHE_RSA_AES_128_CBC_SHA256" => ("TLSv1.2", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256"),
        "ECDHE_RSA_AES_128_GCM_SHA256" => ("TLSv1.2", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"),
        "ECDHE_RSA_AES_256_CBC_SHA384" => ("TLSv1.2", "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384"),
        "ECDHE_RSA_AES_256_GCM_SHA384" => ("TLSv1.2", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"),
        "ECDHE_RSA_NULL_SHA256" => ("TLSv1.2", "TLS_ECDHE_RSA_WITH_NULL_SHA"),
        "ECDHE_RSA_RC4_128_SHA256" => ("TLSv1.2", "TLS_ECDHE_RSA_WITH_RC4_128_SHA"),
        "TLS_AES_128_GCM_SHA256" => ("TLSv1.3", "TLS_AES_128_GCM_SHA256"),
        "TLS_AES_256_GCM_SHA384" => ("TLSv1.3", "TLS_AES_256_GCM_SHA384"),
        "TLS_CHACHA20_POLY1305_SHA256" => ("TLSv1.3", "TLS_CHACHA20_POLY1305_SHA256"),
        "TLS_AES_128_CCM_SHA256" => ("TLSv1.3", "TLS_AES_128_CCM_SHA256"),
        "TLS_AES_128_CCM_8_SHA256" => ("TLSv1.3", "TLS_AES_128_CCM_8_SHA256"),
        _ => return None,
    })
}

/// Two more of SSL 3.0. Their suites derive the keys in another way and are in
/// no registry, so only the algorithms are said: those of this suite.
fn algorithms_of_ssl3(name: &str) -> Option<&'static str> {
    Some(match name {
        "FIPS_WITH_DES_CBC_SHA" => "SSL_RSA_WITH_DES_CBC_SHA",
        "FIPS_WITH_3DES_EDE_CBC_SHA" => "SSL_RSA_WITH_3DES_EDE_CBC_SHA",
        _ => return None,
    })
}

/// The names that stand for all CipherSpecs of a version, or for those of a
/// version and later (IBM, "Enabling CipherSpecs"). Which ciphers these are is
/// left to the queue manager, and with `ANY` the version too.
fn versions_of_an_alias(name: &str) -> Option<&'static str> {
    Some(match name {
        "ANY" => "",
        "ANY_TLS12" => "TLSv1.2",
        "ANY_TLS12_OR_HIGHER" => "TLSv1.2,TLSv1.3",
        "ANY_TLS13" | "ANY_TLS13_OR_HIGHER" => "TLSv1.3",
        _ => return None,
    })
}

/// A command of IBM MQ, put together from its lines.
#[derive(Default)]
struct Command {
    text: String,
    /// Where in the text each line starts, and its number
    starts: Vec<(usize, u32)>,
}

impl Command {
    fn line(&self, at: usize) -> u32 {
        let behind = self.starts.partition_point(|(start, _)| *start <= at);
        self.starts
            .get(behind.saturating_sub(1))
            .map_or(1, |(_, line)| *line)
    }

    /// Whether the last value has no closing parenthesis: the file breaks off
    /// there, or the command is not one that IBM MQ takes.
    fn breaks_off(&self) -> bool {
        let (mut open, mut quoted) = (false, false);
        for c in self.text.chars() {
            match c {
                '\'' => quoted = !quoted,
                '(' if !quoted => open = true,
                ')' if !quoted => open = false,
                _ => {}
            }
        }
        open || quoted
    }

    /// Every name with its value in parentheses, and the line of the name. A
    /// value in quotes may hold a parenthesis.
    fn parameters(&self) -> Vec<(u32, String, String)> {
        let mut all = Vec::new();
        let mut name = (0, 0);
        let mut value: Option<usize> = None;
        let mut quoted = false;
        for (at, c) in self.text.char_indices() {
            match c {
                '\'' => quoted = !quoted,
                _ if quoted => {}
                '(' if value.is_none() => value = Some(at + 1),
                ')' => {
                    if let Some(start) = value.take() {
                        let word = self.text.get(name.0..name.1).unwrap_or("");
                        let inner = self.text.get(start..at).unwrap_or("");
                        let line = self.line(name.0);
                        let inner = inner.trim().trim_matches('\'').trim();
                        all.push((line, word.to_ascii_uppercase(), inner.to_ascii_uppercase()));
                        name = (at + 1, at + 1);
                    }
                }
                _ if value.is_some() || c.is_whitespace() || c == ',' => {}
                _ if name.1 == at && name.0 < at => name.1 = at + c.len_utf8(),
                _ => name = (at, at + c.len_utf8()),
            }
        }
        all
    }
}

/// The commands of a file (IBM, "Building command scripts"): a line that
/// starts with a star is a comment, and a command goes on in the next line
/// behind a plus sign or a hyphen, a word of it too.
fn commands(data: &str) -> Vec<Command> {
    let mut all: Vec<Command> = Vec::new();
    let mut goes_on = None;
    for (i, raw) in data.lines().enumerate() {
        let number = u32::try_from(i + 1).unwrap_or(u32::MAX);
        let line = raw.trim_end();
        if line.trim_start().is_empty() || line.trim_start().starts_with('*') {
            continue;
        }
        let end = line.chars().last().filter(|c| matches!(c, '+' | '-'));
        let line = line.strip_suffix(['+', '-']).unwrap_or(line);
        let line = if goes_on == Some('-') {
            line
        } else {
            line.trim_start()
        };
        if goes_on.is_none() {
            all.push(Command::default());
        }
        if let Some(command) = all.last_mut() {
            command.starts.push((command.text.len(), number));
            command.text.push_str(line);
        }
        goes_on = end;
    }
    all
}

/// The channels of a queue manager, and the policies for messages.
fn message_queues(data: &str, rel: &str, out: &mut Found) {
    for command in commands(data) {
        let mut words = command
            .text
            .split(|c: char| c.is_ascii_whitespace() || c == '(')
            .filter(|word| !word.is_empty())
            .map(str::to_ascii_uppercase);
        let (verb, object) = (words.next(), words.next());
        match (
            verb.as_deref().unwrap_or(""),
            object.as_deref().unwrap_or(""),
        ) {
            ("DEFINE" | "DEF" | "ALTER" | "ALT", "CHANNEL" | "CHL") => channel(&command, rel, out),
            ("SET", "POLICY") => message_policy(&command, rel, out),
            _ => continue,
        }
        out.partly_read |= command.breaks_off();
    }
}

/// The CipherSpec of a channel.
fn channel(command: &Command, rel: &str, out: &mut Found) {
    for (n, name, value) in command.parameters() {
        if name != "SSLCIPH" || value.is_empty() {
            continue;
        }
        let mut s = tls("IBM MQ", n);
        if let Some(list) = versions_of_an_alias(&value) {
            if !list.is_empty() {
                versions(&mut s, list);
            }
        } else if let Some(suite) = suite_of_ssl3(&value) {
            versions(&mut s, "SSLv3");
            suites(&mut s, n, suite);
        } else if let Some((version, suite)) = suite_of_tls(&value) {
            versions(&mut s, version);
            suites(&mut s, n, suite);
        } else if let Some((_, parts)) = algorithms_of_ssl3(&value).and_then(tls_names::suite) {
            versions(&mut s, "SSLv3");
            for spec in parts.algorithms() {
                s.algorithm(n, "algorithm", spec.clone());
            }
            s.note("tls.cipherList", "configured");
        } else {
            suites(&mut s, n, &value);
        }
        s.emit(rel, out);
    }
}

/// How the messages of a queue are signed and encrypted (IBM, "SET POLICY":
/// `SIGNALG` and `ENCALG`, each `NONE` when it is not set).
fn message_policy(command: &Command, rel: &str, out: &mut Found) {
    let mut policy: Option<Setting> = None;
    for (n, name, value) in command.parameters() {
        let lower = value.to_ascii_lowercase();
        let (role, spec, unknown) = match name.as_str() {
            "SIGNALG" => (
                "digest",
                network::digest(&lower).map(HashAlg::spec),
                "mq.policy.signature.notRecognised",
            ),
            "ENCALG" => (
                "encryption",
                match lower.as_str() {
                    "rc2" => Some(AlgorithmSpec::new(Family::Rc2)),
                    other => network::privacy(other),
                },
                "mq.policy.encryption.notRecognised",
            ),
            _ => continue,
        };
        if matches!(lower.as_str(), "" | "none") {
            continue;
        }
        let s = policy
            .get_or_insert_with(|| Setting::new("IBM MQ message policy", ProtocolType::Other, n));
        match spec {
            Some(spec) => s.algorithm(n, role, spec),
            None => s.unknown(unknown),
        }
    }
    if let Some(policy) = policy {
        policy.emit(rel, out);
    }
}

/// A setting: its line, its path and its value.
type Row<'a> = (u32, String, &'a str);

/// The parts of a file of Cassandra with settings for TLS: for clients, for
/// the other nodes (with the name that it had before 1.2) and for JMX.
const CLIENTS: &str = "client_encryption_options";
const NODES: &[&str] = &["server_encryption_options", "encryption_options"];
const JMX: &str = "jmx_server_options.jmx_encryption_options";
/// `cassandra.yaml` since 4.0: "optional defaults to true when enabled is
/// false"; `EncryptionOptions.java`: only when the keystore exists.
const STILL_OPTIONAL: &str = "Cassandra 4.0 and later takes connections with TLS here all the \
     same, with these settings, where optional is not set and the keystore exists.";

/// The parts of a file of Elasticsearch whose TLS is off until it is switched
/// on.
const HTTP: &str = "xpack.security.http.ssl";
const TRANSPORT: &str = "xpack.security.transport.ssl";
/// The start of the names for the transport profiles, which use TLS when the
/// transport does.
const PROFILES: &str = "transport.profiles.";

/// Whether the settings directly below this name are those of TLS. Every set
/// of them ends in `ssl` in Elasticsearch: the ones for HTTP and transport,
/// and those for realms, remote clusters, transport profiles, Watcher, the
/// exporters of the monitoring and the reindexing.
fn has_tls(product: &str, scope: &str) -> bool {
    match product {
        "Elasticsearch" => scope.ends_with(".ssl"),
        "Cassandra" => scope == CLIENTS || scope == JMX || NODES.contains(&scope),
        _ => false,
    }
}

/// Whether a part of a file uses TLS.
enum Use {
    On,
    /// This line switches it off, with the setting in words of this program.
    Off(u32, &'static str),
    /// The setting that would switch it on is not in the file.
    NotSet(&'static str),
}

/// The places at which a file switches TLS off, each with the settings that
/// are not in use for this reason.
///
/// - MongoDB, "Self-Managed Configuration File Options": `net.tls.mode`
///   `disabled`, "The server does not use TLS"; `net.bindIp` is localhost
///   when it is not set.
/// - RabbitMQ, its schema: `listeners.ssl = none`. The listeners of plugins
///   have settings of their own (`management.ssl.port`).
/// - Cassandra, `cassandra.yaml` and `EncryptionOptions.java`: for clients
///   `enabled`, which is false when it is not set; between the nodes
///   `internode_encryption`, which is `none` when it is not set, and beside
///   which `enabled` "has no effect"; `optional: true` takes connections of
///   both kinds. JMX: its TLS settings "only apply when remote connections are
///   enabled" (`remote`).
/// - Elasticsearch, "Security settings": `xpack.security.http.ssl.enabled` and
///   `xpack.security.transport.ssl.enabled` ("The default is false"), and
///   `xpack.security.enabled`; "Networking settings": `network.host` is
///   `_local_` when it is not set.
/// - Kafka, "Listener Configuration": the protocols PLAINTEXT and
///   SASL_PLAINTEXT beside SSL and SASL_SSL.
///
/// Beside them stand the paths of all settings that are not in use. Only where
/// the rows are a whole file (`own`) they say how the server as a whole is.
fn switched_off<'a>(
    product: &'static str,
    rows: &'a [Row<'_>],
    own: bool,
) -> (Vec<Off>, HashSet<&'a str>) {
    // The last line of each name. A file can have thousands of parts.
    let last: HashMap<&str, &Row<'_>> = rows.iter().map(|row| (row.1.as_str(), row)).collect();
    let row = |wanted: &str| last.get(wanted).copied();
    let value = |wanted: &str| row(wanted).map(|(_, _, value)| super::trim(value));
    let is_on = |wanted: &str| value(wanted).is_some_and(|value| !off(value));
    let is_off = |wanted: &str| {
        row(wanted)
            .filter(|(_, _, value)| off(value))
            .map(|(line, _, _)| *line)
    };
    // Whether a setting is one of versions or ciphers.
    let of_tls = |key: &str| {
        ["protocol", "versions", "cipher"]
            .iter()
            .any(|word| key.contains(word))
    };
    // Where the whole server listens, by the last of these settings.
    let reach = |names: &[&str], by_itself: Option<&'static str>| match names
        .iter()
        .find_map(|name| value(name))
    {
        Some(place) if only_here(place) => Reach::Here,
        Some(_) => Reach::Server(None),
        None => Reach::Server(by_itself),
    };
    let mut all = Vec::new();
    let mut unused = HashSet::new();
    // Without a line it is a setting that is not in the file. What it switches
    // off are the versions and ciphers below these names.
    let mut add =
        |line: Option<u32>, setting: &str, reach: Reach, context: &str, starts: &[&str]| {
            let reach = if own { reach } else { Reach::Part };
            let mut lines = BTreeSet::new();
            for (line, key, _) in rows {
                if of_tls(key) && starts.iter().any(|start| key.starts_with(start)) {
                    lines.insert(*line);
                    unused.insert(key.as_str());
                }
            }
            // Of one part of a server only what it sets is of interest.
            if reach == Reach::Part && lines.is_empty() {
                return;
            }
            let mut off = match (line, lines.first()) {
                (Some(line), _) => Off::new(product, line, setting, reach),
                (None, Some(first)) => Off::by_default(product, *first, setting),
                (None, None) => return,
            };
            off.context = context.to_string();
            off.lines = lines;
            all.push(off);
        };
    match product {
        "MongoDB" => {
            for name in ["net.tls.mode", "net.ssl.mode"] {
                if let Some(line) = is_off(name) {
                    let reach = if is_on("net.bindipall") {
                        Reach::Server(None)
                    } else {
                        reach(&["net.bindip"], Some("net.bindIp"))
                    };
                    let starts = ["net.tls.", "net.ssl.", "setparameter.opensslcipher"];
                    add(Some(line), &format!("{name}: disabled"), reach, "", &starts);
                    break;
                }
            }
        }
        "RabbitMQ" => {
            let none = |name: &str| value(name).is_some_and(|value| value == "none" || off(value));
            let line = row("listeners.ssl").map(|(line, _, _)| *line);
            if let Some(line) = line.filter(|_| none("listeners.ssl")) {
                let of_a_plugin = rows
                    .iter()
                    .any(|(_, key, _)| key.contains(".ssl.") && !key.starts_with("listeners.ssl."));
                let mut places = rows
                    .iter()
                    .filter(|(_, key, _)| key.starts_with("listeners.tcp."))
                    .map(|(_, _, value)| super::trim(value).rsplit_once(':'))
                    .peekable();
                let named = places.peek().is_some();
                let here = places.all(|place| place.is_some_and(|(host, _)| only_here(host)));
                let reach = if of_a_plugin || none("listeners.tcp") {
                    Reach::Part
                } else if named && here {
                    Reach::Here
                } else {
                    Reach::Server(None)
                };
                add(
                    Some(line),
                    "listeners.ssl = none",
                    reach,
                    "",
                    &["ssl_options."],
                );
            }
        }
        "Cassandra" => {
            let state = |block: &str| {
                let name = |setting: &str| format!("{block}.{setting}");
                let enabled = |unset: &'static str| {
                    let found =
                        is_off(&name("enabled")).map(|line| Use::Off(line, "enabled: false"));
                    let on = is_on(&name("enabled"));
                    found.unwrap_or(if on { Use::On } else { Use::NotSet(unset) })
                };
                // Connections with TLS and without it are taken.
                if is_on(&name("optional")) {
                    return Use::On;
                }
                if !NODES.contains(&block) {
                    return enabled("enabled is not set");
                }
                match row(&name("internode_encryption")) {
                    Some((line, _, value)) if super::trim(value).eq_ignore_ascii_case("none") => {
                        Use::Off(*line, "internode_encryption: none")
                    }
                    Some(_) => Use::On,
                    // `enabled: true` "has no effect" here.
                    None => match enabled("") {
                        Use::Off(line, setting) => Use::Off(line, setting),
                        _ => Use::NotSet("internode_encryption is not set"),
                    },
                }
            };
            let any_on = std::iter::once(&CLIENTS)
                .chain(NODES)
                .any(|block| matches!(state(block), Use::On));
            let mut whole = if any_on {
                Reach::Part
            } else if ["listen_address", "rpc_address"]
                .iter()
                .all(|name| value(name).is_some_and(only_here))
            {
                Reach::Here
            } else {
                Reach::Server(None)
            };
            for block in std::iter::once(&CLIENTS).chain(NODES) {
                let below = format!("{block}.");
                match state(block) {
                    Use::On => {}
                    Use::Off(line, setting) => {
                        add(Some(line), setting, whole, block, &[&below]);
                        // One of the two entries says it for the server.
                        whole = Reach::Part;
                    }
                    Use::NotSet(setting) => add(None, setting, Reach::Part, block, &[&below]),
                }
            }
            let of_jmx = |name: &str| is_off(&format!("jmx_server_options.{name}"));
            let jmx = match (of_jmx("enabled"), of_jmx("remote")) {
                (Some(line), _) => Use::Off(line, "jmx_server_options.enabled: false"),
                (_, Some(line)) => Use::Off(line, "jmx_server_options.remote: false"),
                _ => match state(JMX) {
                    Use::On if !is_on("jmx_server_options.remote") => {
                        Use::NotSet("jmx_server_options.remote is not set")
                    }
                    other => other,
                },
            };
            let below = format!("{JMX}.");
            match jmx {
                Use::On => {}
                Use::Off(line, setting) => add(Some(line), setting, Reach::Part, JMX, &[&below]),
                Use::NotSet(setting) => add(None, setting, Reach::Part, JMX, &[&below]),
            }
            for off in &mut all {
                let optional = format!("{}.optional", off.context);
                // `applyConfig`: it follows from `enabled`, also between nodes.
                let enabled = is_on(&format!("{}.enabled", off.context));
                if off.context != JMX && row(&optional).is_none() && !enabled {
                    off.remark = STILL_OPTIONAL;
                }
            }
        }
        "Elasticsearch" => {
            let enabled = |block: &str| format!("{block}.enabled");
            let security = is_off("xpack.security.enabled");
            if let Some(line) = security {
                let reach = reach(&["http.host", "network.host"], Some("network.host"));
                let starts = ["xpack.security.", PROFILES];
                add(
                    Some(line),
                    "xpack.security.enabled: false",
                    reach,
                    "",
                    &starts,
                );
            } else {
                let any_on = is_on(&enabled(HTTP)) || is_on(&enabled(TRANSPORT));
                let mut whole = if any_on {
                    Reach::Part
                } else {
                    reach(&["http.host", "network.host"], Some("network.host"))
                };
                for starts in [&[HTTP][..], &[TRANSPORT, PROFILES]] {
                    let block = starts.first().copied().unwrap_or(HTTP);
                    if let Some(line) = is_off(&enabled(block)) {
                        add(Some(line), "enabled: false", whole, block, starts);
                        whole = Reach::Part;
                    } else if !is_on(&enabled(block)) {
                        add(None, "enabled is not set", Reach::Part, block, starts);
                    }
                }
            }
            // The others use TLS wherever they connect, unless they or what
            // they belong to is switched off.
            let mut others: BTreeMap<&str, Vec<(u32, &str)>> = BTreeMap::new();
            for (line, key, _) in rows {
                let Some((scope, field)) = key.rsplit_once('.') else {
                    continue;
                };
                let said = scope == HTTP
                    || scope == TRANSPORT
                    || scope.starts_with(PROFILES)
                    || (security.is_some() && scope.starts_with("xpack.security."));
                if scope.ends_with(".ssl") && of_tls(field) && !said {
                    others.entry(scope).or_default().push((*line, key));
                }
            }
            for (scope, settings) in others {
                let owner = scope.strip_suffix(".ssl").unwrap_or(scope);
                let off = is_off(&enabled(scope)).or_else(|| is_off(&enabled(owner)));
                if let Some(line) = off {
                    let mut off = Off::new(product, line, "enabled: false", Reach::Part);
                    // Without the names that the owner of the file chose.
                    off.context = ["xpack.security.authc.realms", "xpack.monitoring.exporters"]
                        .into_iter()
                        .find(|start| scope.starts_with(start))
                        .unwrap_or(scope)
                        .to_string();
                    off.lines = settings.iter().map(|(line, _)| *line).collect();
                    unused.extend(settings.iter().map(|(_, key)| *key));
                    all.push(off);
                }
            }
        }
        "Kafka" => {
            let set = |name: &str| value(name).map(str::to_ascii_uppercase);
            let protocols: Vec<String> = [
                "listeners",
                "advertised.listeners",
                "listener.security.protocol.map",
                "security.inter.broker.protocol",
                "security.protocol",
            ]
            .iter()
            .filter_map(|name| set(name))
            .collect();
            let plain = protocols.iter().any(|words| words.contains("PLAINTEXT"))
                && !protocols.iter().any(|words| words.contains("SSL"));
            let starts = ["ssl.", "listener.name."];
            for (name, places) in [
                ("listeners", "listeners"),
                ("security.protocol", "bootstrap.servers"),
            ] {
                let Some((line, _, _)) = row(name).filter(|_| plain) else {
                    continue;
                };
                // `PLAINTEXT://localhost:9092,...`
                let here = value(places).is_some_and(|list| {
                    list.split(',').all(|place| {
                        let place = place.rsplit("://").next().unwrap_or(place).trim();
                        place
                            .rsplit_once(':')
                            .is_some_and(|(host, _)| !host.is_empty() && only_here(host))
                    })
                });
                let reach = if here {
                    Reach::Here
                } else {
                    Reach::Server(None)
                };
                // Without a setting for TLS nothing would say that it was
                // meant to be used.
                if rows.iter().any(|(_, key, _)| key.contains("ssl.")) {
                    let setting = format!("{name} without SSL");
                    add(Some(*line), &setting, reach, "", &starts);
                }
                break;
            }
        }
        _ => {}
    }
    (all, unused)
}

pub(crate) fn read(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    if product(view.name()).is_none() {
        return read_by_content(view, cx, out);
    }
    let before = out.assets.len();
    read_settings(view, cx, out)?;
    only_what_is_left_to_the_default(out, before);
    Ok(())
}

/// The product whose settings a file holds, by its name.
fn product(name: &str) -> Option<&'static str> {
    Some(match name {
        "server.properties"
        | "producer.properties"
        | "consumer.properties"
        | "client.properties"
        | "kafka.properties" => "Kafka",
        "elasticsearch.yml" | "elasticsearch.yaml" => "Elasticsearch",
        "mongod.conf" | "mongodb.conf" | "mongod.yaml" => "MongoDB",
        "rabbitmq.conf" => "RabbitMQ",
        "cassandra.yaml" | "cassandra.yml" => "Cassandra",
        _ if name.ends_with(".mqsc") => "IBM MQ",
        _ => return None,
    })
}

/// Whether this reader takes all that a file says of TLS. The general reader
/// knows the lists of suites in it by their name too: it would report them a
/// second time, and also those of a part that is switched off.
pub(in crate::readers) fn owns(name: &str) -> bool {
    matches!(product(name), Some("Elasticsearch" | "Cassandra"))
}

/// What the general reader has to read of a file in YAML with another name:
/// all but the settings of the two products, which are read here. `None` when
/// the file has more of them than are read.
pub(in crate::readers) fn without_ours<'a>(name: &str, text: Cow<'a, str>) -> Option<Cow<'a, str>> {
    if by_content::may_hold(name) {
        by_content::without_them(text)
    } else {
        Some(text)
    }
}

/// Read the settings of Elasticsearch and Cassandra in a file whose name says
/// nothing of them.
fn read_by_content(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    if !by_content::may_hold(view.name()) {
        return Ok(());
    }
    let rel = view.rel().to_string();
    let Some(data) = text(view, cx, by_content::WORDS, out)? else {
        return Ok(());
    };
    let (data, chooses) = by_content::without_commands(Cow::Borrowed(data));
    let parts = by_content::parts(&data, chooses);
    out.partly_read |= parts.cut;
    for part in parts.all {
        let before = out.assets.len();
        say_what_is_whole(&part.rows, out);
        let (rows, earlier) = if part.product == "Cassandra" {
            last_in_yaml(part.data, part.first, part.rows, out)
        } else {
            (part.rows, Earlier::new())
        };
        tell(part.product, &rows, &earlier, part.own, &rel, out);
        only_what_is_left_to_the_default(out, before);
    }
    Ok(())
}

/// How many places that do not count are named for one entry.
const MOST_NAMED: usize = 12;

/// The names above a setting, from the outermost inwards, and its own.
fn paths(key: &str) -> impl Iterator<Item = &str> {
    let ends = key.match_indices('.').map(|(at, _)| at);
    ends.chain([key.len()]).filter_map(|end| key.get(..end))
}

/// Keep the last of two blocks, and of two settings of a block, that a file of
/// Cassandra has under one name: SnakeYAML keeps no other, and Cassandra lets
/// a name stand twice (`cassandra.allow_duplicate_config_keys`, which is true
/// by default). What does not count is said under the name that stands twice.
///
/// What an alias stands for (`*name`, also behind `<<`) is written elsewhere in
/// the file. The line of such a row says nothing of the order. `first` is the
/// number of the first line of `data`.
fn last_in_yaml<'a>(
    data: &str,
    first: u32,
    rows: Vec<Row<'a>>,
    out: &mut Found,
) -> (Vec<Row<'a>>, Earlier) {
    let is_block =
        |path: &str| [CLIENTS, "jmx_server_options", JMX].contains(&path) || NODES.contains(&path);
    // The last line of each of these blocks and of what stands in them.
    let mut last: HashMap<String, u32> = HashMap::new();
    let (mut twice, mut elsewhere) = (HashSet::new(), HashSet::new());
    let mut above: Vec<(usize, Option<String>)> = Vec::new();
    for (line, raw) in (first..).zip(data.lines()) {
        let words = raw.trim_start();
        let Some((name, value)) = words.split_once(':') else {
            continue;
        };
        if name.starts_with(['#', '-']) {
            continue;
        }
        let indent = raw.len() - words.len();
        while above.last().is_some_and(|(level, _)| *level >= indent) {
            above.pop();
        }
        let name = super::trim(name).to_ascii_lowercase();
        let path = match above.last() {
            None => Some(name).filter(|name| is_block(name)),
            Some((_, block)) => block
                .as_ref()
                .filter(|block| is_block(block))
                .map(|block| format!("{block}.{name}")),
        };
        if let Some(path) = &path {
            if last.insert(path.clone(), line).is_some() {
                twice.insert(path.clone());
            }
            if value.trim_start().starts_with('*') {
                elsewhere.extend(paths(path).map(str::to_string));
            }
        }
        above.push((indent, path));
    }
    for path in elsewhere {
        last.remove(&path);
        // Which of the two the rows belong to cannot be told.
        out.partly_read |= twice.contains(&path);
    }
    let mut kept = Vec::with_capacity(rows.len());
    let mut left: BTreeMap<String, (u32, BTreeSet<u32>)> = BTreeMap::new();
    for (line, key, value) in rows {
        let again = paths(&key).find_map(|path| {
            let start = last.get(path).filter(|start| **start > line)?;
            Some((path.to_string(), *start))
        });
        match again {
            None => kept.push((line, key, value)),
            Some((path, start)) if key.contains("protocol") || key.contains("cipher") => {
                let (_, lines) = left.entry(path).or_insert((start, BTreeSet::new()));
                lines.insert(line);
            }
            Some(_) => {}
        }
    }
    let said = |(path, (start, lines)): (String, (u32, BTreeSet<u32>))| {
        let does = if is_block(&path) {
            "starts the block"
        } else {
            "sets it"
        };
        let lines = lines.iter().take(MOST_NAMED);
        let lines: Vec<String> = lines.map(|n| format!("line {n}")).collect();
        let lines = lines.join(", ");
        let text = format!("{lines}: line {start} {does} again, and the last one counts");
        (path, text)
    };
    (kept, left.into_iter().map(said).collect())
}

/// The settings of an entry, with their lines, and what stands beside them
/// in the file and does not count.
type Told<'a> = (Vec<(u32, &'a str)>, Vec<&'a str>);

fn read_settings(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    let Some(product) = product(view.name()) else {
        return Ok(());
    };
    let rel = view.rel().to_string();
    let words = [
        "ssl",
        "tls",
        "encryption_options",
        "disabledprotocols",
        "signalg",
        "encalg",
    ];
    let Some(data) = text(view, cx, &words, out)? else {
        return Ok(());
    };
    if product == "IBM MQ" {
        message_queues(data, &rel, out);
        return Ok(());
    }
    // Kafka reads its file with `load` of `java.util.Properties` (`loadProps`
    // of its `Utils.java`).
    let of_kafka = (product == "Kafka").then(|| properties_with_lists(data));
    let data = of_kafka.as_deref().unwrap_or(data);
    let yaml = matches!(product, "Cassandra" | "MongoDB" | "Elasticsearch");
    let rows = fields(data, yaml, out);
    if yaml {
        say_what_is_whole(&rows, out);
    }
    let (rows, earlier) = match product {
        // Cuttlefish, which reads the file of RabbitMQ: `remove_duplicates`
        // of `cuttlefish_conf.erl` keeps the last line.
        "Kafka" | "RabbitMQ" => last_of_each(rows),
        "Cassandra" => last_in_yaml(data, 1, rows, out),
        _ => (rows, Earlier::new()),
    };
    tell(product, &rows, &earlier, true, &rel, out);
    if product == "Elasticsearch" {
        say_what_is_foreign(&rows, out);
    }
    Ok(())
}

/// Lists of versions or suites under names that this reader does not know as
/// ones of Elasticsearch (`gateway.tls.cipher_suites`). Elasticsearch does not
/// start with a setting that it does not know (`validate` in
/// `AbstractScopedSettings.java`), so the file is one of a plugin or of
/// another program under that name: such a line is said to be not read.
fn say_what_is_foreign(rows: &[Row<'_>], out: &mut Found) {
    let foreign = rows.iter().find(|(_, key, value)| {
        let Some((scope, field)) = key.rsplit_once('.') else {
            return false;
        };
        let of_tls = scope
            .split(['.', '_', '-'])
            .any(|name| matches!(name, "tls" | "ssl"));
        of_tls
            && !has_tls("Elasticsearch", scope)
            && ["cipher", "protocol", "version"]
                .iter()
                .any(|word| field.contains(word))
            && !super::trim(value).is_empty()
    });
    if let Some((line, _, _)) = foreign {
        // Beside settings that were read the file is one read in part.
        out.partly_read |= !out.assets.is_empty();
        out.not_understood.get_or_insert(Unread::Names {
            line: u64::from(*line),
            what: crate::readers::unread::SETTING,
        });
    }
}

/// Report what the settings of one server say of TLS.
fn tell(
    product: &'static str,
    rows: &[Row<'_>],
    earlier: &Earlier,
    own: bool,
    rel: &str,
    out: &mut Found,
) {
    let (switched_off, unused) = switched_off(product, rows, own);
    for off in switched_off {
        off.emit(rel, Basis::Read, out);
    }
    // The lines of one list belong together. One entry for each would say of
    // a version that it is the highest one, with the next one a line below.
    let mut lists: Vec<(bool, Vec<&Row<'_>>)> = Vec::new();
    let mut places: HashMap<&str, usize> = HashMap::new();
    for row in rows {
        let (n, key, v) = (row.0, row.1.as_str(), row.2);
        if unused.contains(key) {
            continue;
        }
        let cipher = match product {
            "Kafka" => {
                if !(key.starts_with("ssl.") || key.starts_with("listener.name.")) {
                    continue;
                }
                if key.ends_with("ssl.enabled.protocols") || key.ends_with("ssl.protocol") {
                    false
                } else if key.ends_with("ssl.cipher.suites") {
                    true
                } else {
                    continue;
                }
            }
            "Elasticsearch" | "Cassandra" => {
                let Some((scope, field)) = key.rsplit_once('.') else {
                    continue;
                };
                if !has_tls(product, scope) {
                    continue;
                }
                match field {
                    "protocol" | "supported_protocols" | "accepted_protocols" => false,
                    "cipher_suites" => true,
                    _ => continue,
                }
            }
            "MongoDB" => {
                if matches!(
                    key,
                    "net.tls.disabledprotocols" | "net.ssl.disabledprotocols"
                ) {
                    let mut s = tls(product, n);
                    let mut removed = Vec::new();
                    for token in items(v) {
                        if let Some(ver) = Version::parse(token) {
                            removed.push(ver.label());
                        } else {
                            s.unknown("tls.exclusions.notRecognised");
                        }
                    }
                    if !removed.is_empty() {
                        s.note("tls.excludedVersions", removed.join(", "));
                    }
                    s.emit(rel, out);
                    continue;
                }
                if key != "setparameter.opensslcipherconfig" {
                    continue;
                }
                true
            }
            "RabbitMQ" => {
                if key.starts_with("ssl_options.versions.") || key == "ssl_options.versions" {
                    false
                } else if key.starts_with("ssl_options.ciphers.") || key == "ssl_options.ciphers" {
                    true
                } else {
                    continue;
                }
            }
            _ => continue,
        };
        let list = match product {
            // `ssl_options.versions.1`, `ssl_options.versions.2`
            "RabbitMQ" if cipher => "ssl_options.ciphers",
            "RabbitMQ" => "ssl_options.versions",
            _ => key,
        };
        let place = *places.entry(list).or_insert_with(|| {
            lists.push((cipher, Vec::new()));
            lists.len() - 1
        });
        if let Some((_, settings)) = lists.get_mut(place) {
            settings.push(row);
        }
    }
    // Two blocks that follow one alias have their settings from the same lines
    // of the file. That is one entry.
    let mut told: HashSet<Told<'_>> = HashSet::new();
    for (cipher, settings) in lists {
        let Some((first, _, _)) = settings.first() else {
            continue;
        };
        // What stands in the file for the same settings and does not count,
        // as far as it helps to find the place.
        let mut twice: Vec<&str> = Vec::new();
        for (_, key, _) in &settings {
            let names = paths(key).filter(|path| product == "Cassandra" || path == key);
            for text in names.filter_map(|path| earlier.get(path)) {
                if twice.len() < MOST_NAMED && !twice.contains(&text.as_str()) {
                    twice.push(text);
                }
            }
        }
        let place = settings.iter().map(|(n, _, v)| (*n, *v)).collect();
        if !told.insert((place, twice.clone())) {
            continue;
        }
        let mut s = tls(product, *first);
        if cipher {
            for (n, _, v) in &settings {
                suites(&mut s, *n, v);
            }
        } else {
            let all: Vec<&str> = settings.iter().map(|(_, _, v)| *v).collect();
            versions(&mut s, &all.join(","));
        }
        if !twice.is_empty() {
            s.note("tls.setting.notInEffect", twice.join("; "));
        }
        s.emit(rel, out);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn disabled_listeners_and_non_server_values_name_no_version_and_no_cipher() {
        // Whether the file switches TLS off, which is said then.
        for (name,text) in [
            ("elasticsearch.yml","xpack.security.http.ssl.enabled: false\nxpack.security.http.ssl.supported_protocols: [TLSv1]"),
            ("cassandra.yaml","server_encryption_options:\n  enabled: false\n  protocol: TLSv1\nother:\n  protocol: TLSv1"),
            ("mongod.conf","net:\n  tls:\n    mode: disabled\nsetParameter:\n  opensslCipherConfig: DES-CBC3-SHA"),
            ("channels.mqsc","* DEFINE CHANNEL('FILLER') SSLCIPH(RC4_MD5_US)"),
            ("rabbitmq.conf","listeners.ssl = none\nssl_options.versions.1 = tlsv1"),
            ("other.properties","ssl.enabled.protocols=TLSv1")
        ]{
            let found=scan(name,text);
            let off=!matches!(name,"channels.mqsc"|"other.properties");
            assert_eq!(found.assets.len(),usize::from(off),"{name}");
            for a in &found.assets {
                assert!(a.properties.contains_key("tls.switchedOff")&&!a.properties.contains_key("tls.versions"),"{name}");
                assert!(a.references().is_empty()&&!a.properties.contains_key("protocol.weakVersion"),"{name}");
            }
        }
    }
    use crate::model::{AssetKind, Family, Found};
    use crate::readers::network::{at, scan, DEFAULT};
    #[test]
    fn database_and_message_settings_preserve_enabled_algorithms_and_versions() {
        for (name,text) in [
            ("server.properties","listeners=SSL://:9093\nssl.enabled.protocols=TLSv1,TLSv1.1\nssl.cipher.suites=TLS_RSA_WITH_3DES_EDE_CBC_SHA"),
            ("elasticsearch.yml","xpack.security.http.ssl.enabled: true\nxpack.security.http.ssl.supported_protocols: [TLSv1.1]\nxpack.security.http.ssl.cipher_suites: [TLS_RSA_WITH_3DES_EDE_CBC_SHA]"),
            ("rabbitmq.conf","listeners.ssl.default=5671\nssl_options.versions.1=tlsv1\nssl_options.ciphers.1=ECDHE-RSA-DES-CBC3-SHA"),
            ("cassandra.yaml","client_encryption_options:\n  protocol: TLSv1\n  cipher_suites: [TLS_RSA_WITH_3DES_EDE_CBC_SHA]\n  enabled: true"),
        ]{
            let found=scan(name,text);
            assert!(at(&found,3,Family::TripleDes),"{name}");
            assert!(found.assets.iter().any(|a|a.properties.contains_key("protocol.weakVersion")),"{name}");
        }
    }

    const DES3: &str = "TLS_RSA_WITH_3DES_EDE_CBC_SHA";
    const RC4: &str = "TLS_RSA_WITH_RC4_128_SHA";

    /// What a file says of TLS: the line of each entry, and the switch that is
    /// off, or the suites or versions that are in use.
    fn told(name: &str, text: &str) -> Vec<String> {
        told_by(&scan(name, text), name)
    }

    fn told_by(found: &Found, name: &str) -> Vec<String> {
        assert!(!found.partly_read, "{name}");
        let mut all: Vec<(u32, String)> = Vec::new();
        for asset in &found.assets {
            let AssetKind::Protocol(protocol) = &asset.kind else {
                continue;
            };
            let line = asset.occurrences[0].line.unwrap();
            let suites = protocol.cipher_suites.iter();
            let suites: Vec<&str> = suites.filter_map(|suite| suite.name.as_deref()).collect();
            let says = |name: &str| asset.properties.get(name).cloned();
            let words = match says("tls.switchedOff") {
                Some(off) => {
                    assert!(suites.is_empty() && says("tls.versions").is_none());
                    let place = says("tls.context").unwrap_or_default();
                    let server = says("protocol.noEncryption").map_or("", |_| ", no encryption");
                    format!("{place} off: {off}{server}")
                }
                None if suites.is_empty() => says("tls.versions").unwrap(),
                None => suites.join(" "),
            };
            all.push((line, format!("{line} {words}")));
        }
        all.sort();
        all.into_iter().map(|(_, words)| words).collect()
    }

    /// `load` of `java.util.Properties`: a backslash at the end of a line joins
    /// the next one with it, but not that of a comment, and a name ends at an
    /// equal sign, a colon or a blank.
    #[test]
    fn the_file_of_kafka_is_read_in_every_form() {
        let wanted = [
            "2 TLS 1.3, TLS 1.1".to_string(),
            format!("5 TLS_AES_128_GCM_SHA256 {DES3}"),
        ];
        let lines = format!("listeners=SSL://0.0.0.0:9093\nssl.enabled.protocols=TLSv1.3,\\\n    TLSv1.1\n# no more \\\nssl.cipher.suites=TLS_AES_128_GCM_SHA256,\\\n\t{DES3}\n");
        assert_eq!(told("server.properties", &lines), wanted);
        for sign in [":", " : ", " ", "\t", " = "] {
            let text = format!("listeners{sign}SSL://0.0.0.0:9093\nssl.enabled.protocols{sign}TLSv1.3,TLSv1.1\n\n\nssl.cipher.suites{sign}TLS_AES_128_GCM_SHA256,{DES3}\n");
            assert_eq!(told("server.properties", &text), wanted, "{sign:?}");
        }
        // A `#` inside of a value starts no comment.
        let text = format!("listeners=SSL://0.0.0.0:9093\nssl.enabled.protocols=TLSv1.3,\\\n  #TLSv1.2,\\\n  TLSv1.1\nssl.cipher.suites=TLS_AES_128_GCM_SHA256,\\\n{DES3}\n");
        assert_eq!(told("server.properties", &text), wanted);
        let text = "listeners=SSL://0.0.0.0:9093\n#ssl.enabled.protocols=TLSv1.3,\\\n    TLSv1.1\n";
        assert!(told("server.properties", text).is_empty());
    }

    const HTTP_SSL: &str = "xpack.security.http.ssl";
    const TRANSPORT_SSL: &str = "xpack.security.transport.ssl";

    #[test]
    fn a_part_of_elasticsearch_is_in_use_when_it_is_switched_on_and_is_told_once() {
        let settings = "  supported_protocols: [\"TLSv1.1\"]\n  cipher_suites:\n    - \"TLS_RSA_WITH_3DES_EDE_CBC_SHA\"\n    - 'TLS_RSA_WITH_RC4_128_SHA'\n";
        let on = ["3 TLS 1.1".to_string(), format!("5 {DES3} {RC4}")];
        let off = |line: u32, says: &str| vec![format!("{line} {HTTP_SSL} off: {says}")];
        let never = off(2, "enabled: false, line 2, no encryption");
        let unset = off(3, "enabled is not set");
        for (switch, wanted) in [
            ("  enabled: true\n", on.to_vec()),
            ("  \"enabled\":\ttrue # false\n", on.to_vec()),
            ("  enabled: ${WITH_TLS}\n", on.to_vec()),
            ("  enabled: false\n", never.clone()),
            ("  enabled: \"false\" # true\n", never.clone()),
            ("  #enabled: true\n", unset.clone()),
            ("  # enabled: false\n", unset),
        ] {
            let text = format!("{HTTP_SSL}:\n{switch}{settings}network.host: 0.0.0.0\n");
            assert_eq!(told("elasticsearch.yml", &text), wanted, "{switch}");
        }
        // The switch may stand behind what it switches off, and the names in
        // one line or one below the other.
        for text in [
            "xpack:\n security:\n  http:\n   ssl:\n    supported_protocols: [TLSv1.1]\n    enabled: false\nhttp.host: _site_\n",
            "xpack.security:\n  authc.api_key.enabled: true\n  http:\n    ssl:\n      cipher_suites: [TLS_RSA_WITH_RC4_128_SHA]\n      enabled: false\nnetwork.host: 0.0.0.0",
        ] {
            assert_eq!(told("elasticsearch.yml", text), off(6, "enabled: false, line 6, no encryption"));
        }
        // Without the network it is this computer only.
        let text = format!("{HTTP_SSL}.enabled: false\n{HTTP_SSL}.supported_protocols: [TLSv1]\nnetwork.host: 127.0.0.1\n");
        assert_eq!(
            told("elasticsearch.yml", &text),
            off(1, "enabled: false, line 1")
        );
    }

    #[test]
    fn each_part_of_elasticsearch_has_a_switch_of_its_own() {
        let text = format!("{HTTP_SSL}.enabled: true\n{HTTP_SSL}.supported_protocols: [TLSv1.2, TLSv1.3]\n{TRANSPORT_SSL}.enabled: false\n{TRANSPORT_SSL}.supported_protocols: [TLSv1.1]\ntransport.profiles.filler.xpack.security.ssl.cipher_suites: [{RC4}]\n");
        let found = scan("elasticsearch.yml", &text);
        assert_eq!(
            told_by(&found, "one of two"),
            [
                "2 TLS 1.2, TLS 1.3".to_string(),
                format!("3 {TRANSPORT_SSL} off: enabled: false, line 3"),
            ]
        );
        let off = found
            .assets
            .iter()
            .find(|a| a.name.contains("off"))
            .unwrap();
        assert_eq!(
            off.properties["tls.setting.notInEffect"],
            "line 4, line 5: line 3 switches TLS off"
        );
        // A part that connects to other servers uses TLS without a switch.
        let realm = "xpack.security.authc.realms.ldap.filler:\n  order: 0\n  ssl:\n    supported_protocols: [TLSv1]\nxpack.monitoring.exporters.filler:\n  enabled: false\n  ssl.supported_protocols: [TLSv1.1]\nxpack.http.ssl.cipher_suites: [TLS_RSA_WITH_RC4_128_SHA]\ncluster.name: ssl.filler\n";
        let exporter = "6 xpack.monitoring.exporters off: enabled: false, line 6".to_string();
        assert_eq!(
            told("elasticsearch.yml", realm),
            [
                "4 TLS 1.0".to_string(),
                exporter.clone(),
                format!("8 {RC4}")
            ]
        );
        // Without the security there is no realm and no TLS of its own.
        let without = format!("{realm}xpack.security.enabled: false\n{HTTP_SSL}.enabled: true\n{HTTP_SSL}.supported_protocols: [TLSv1.1]\nnetwork.host: 0.0.0.0\n");
        assert_eq!(
            told("elasticsearch.yml", &without),
            [
                exporter,
                format!("8 {RC4}"),
                "10  off: xpack.security.enabled: false, line 10, no encryption".to_string(),
            ]
        );
    }

    #[test]
    fn the_lines_of_one_list_are_one_entry() {
        let wanted = ["3 TLS 1.3, TLS 1.2".to_string()];
        for list in [
            "    - TLSv1.3\n    - TLSv1.2\n",
            "  - TLSv1.3\n\n  # - TLSv1.1\n  - \"TLSv1.2\"\n",
        ] {
            let text = format!("{HTTP_SSL}:\n  supported_protocols:\n{list}  enabled: true\n");
            assert_eq!(told("elasticsearch.yml", &text), wanted, "{list}");
        }
        for list in [
            "[TLSv1.3,\n    TLSv1.2]\n",
            "[ TLSv1.3,\n    # TLSv1.1,\n    'TLSv1.2',\n  ]\n",
        ] {
            let text = format!(
                "{HTTP_SSL}:\n  enabled: true\n  supported_protocols: {list}cluster.name: a\n"
            );
            assert_eq!(told("elasticsearch.yml", &text), wanted, "{list}");
        }
        let text =
            format!("{HTTP_SSL}:\n  enabled: true\n  cipher_suites: [\n    {DES3},\n    {RC4}\n");
        let found = scan("elasticsearch.yml", &text);
        assert!(found.partly_read, "the list has no end");
        assert!(at(&found, 4, Family::TripleDes) && at(&found, 5, Family::Rc4));

        let text = "listeners.ssl.default = 5671\nssl_options.versions.1 = tlsv1\nssl_options.versions.2 = tlsv1.2\n#ssl_options.versions.3 = tlsv1.1\nssl_options.versions.1 = tlsv1.3\nssl_options.ciphers.1 = ECDHE-RSA-AES256-GCM-SHA384\nssl_options.ciphers.2 = TLS_AES_256_GCM_SHA384\n";
        let found = scan("rabbitmq.conf", text);
        assert_eq!(
            told_by(&found, "rabbitmq.conf"),
            [
                "3 TLS 1.2, TLS 1.3",
                "6 TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 TLS_AES_256_GCM_SHA384"
            ]
        );
        assert!(found
            .assets
            .iter()
            .any(|a| a.properties.get("tls.setting.notInEffect").is_some_and(
                |text| text == "line 2: line 5 sets it again, and the last one counts"
            )));
        assert!(at(&found, 6, Family::Ecdh) && !at(&found, 7, Family::Ecdh));
    }

    #[test]
    fn a_map_in_braces_is_read_like_one_over_several_lines() {
        let text = format!("xpack.security.transport.ssl: {{enabled: true, supported_protocols: [\"TLSv1.1\"], cipher_suites: ['{DES3}', {RC4}]}}\n");
        let wanted = ["1 TLS 1.1".to_string(), format!("1 {DES3} {RC4}")];
        assert_eq!(told("elasticsearch.yml", &text), wanted);
        let text = "xpack: {security: {http: {ssl: {\"enabled\":false, supported_protocols: [TLSv1]}}, transport: {ssl: {supported_protocols: [TLSv1.1], enabled: true}}}}";
        let wanted = [
            "1 TLS 1.1".to_string(),
            format!("1 {HTTP_SSL} off: enabled: false, line 1"),
        ];
        assert_eq!(told("elasticsearch.yml", text), wanted);
        let text = format!("client_encryption_options: {{enabled: true, protocol: TLSv1.1, cipher_suites: [{DES3}]}} # {RC4}\nserver_encryption_options: {{ internode_encryption: none, protocol: TLSv1 }}\n");
        assert_eq!(
            told("cassandra.yaml", &text),
            [
                "1 TLS 1.1".to_string(),
                format!("1 {DES3}"),
                "2 server_encryption_options off: internode_encryption: none, line 2".to_string(),
            ]
        );
        // What is not understood is said.
        for text in [
            "client_encryption_options: {enabled: true, protocol: 'TLSv1.1}\n",
            "client_encryption_options: {enabled: true, cipher_suites: [}, a]}\n",
            "client_encryption_options: *tls\n",
        ] {
            assert!(scan("cassandra.yaml", text).partly_read, "{text}");
        }
        // One that goes on in the next line is read, or it is said.
        let text = "client_encryption_options: {enabled: true,\n  protocol: TLSv1.1}\n";
        let found = scan("cassandra.yaml", text);
        assert!(found.partly_read || told_by(&found, "") == ["2 TLS 1.1"]);
        // A map that has nothing to do with TLS is no reason for that, and
        // neither is an empty one or a name with a star.
        for text in [
            "client_encryption_options:\n  enabled: false\nfiller: {a: 1,\n  b: 2}\n",
            "client_encryption_options:\n  enabled: false\nfiller: {a: it's, b: {}, c: [}\n",
            "client_encryption_options: {}\ntls: { }\nfiller: \"*.tls.example.com\"\nssl: '*'\n",
        ] {
            assert!(!scan("cassandra.yaml", text).partly_read, "{text}");
        }
    }

    #[test]
    fn names_for_an_alias_templates_and_items_of_lists_keep_their_place() {
        // The name behind `&` is for an alias further down, and what that one
        // stands for is read.
        let text = "client_encryption_options: &tls\n  enabled: true\n  protocol: &old TLSv1.1\n  internode_encryption: all\nserver_encryption_options: *tls\n";
        assert_eq!(told("cassandra.yaml", text), ["3 TLS 1.1"]);
        let both_off = text
            .replace("true", "false")
            .replace("  internode_encryption: all\n", "");
        assert_eq!(
            told("cassandra.yaml", &both_off),
            [
                "2 client_encryption_options off: enabled: false, line 2, no encryption",
                "2 server_encryption_options off: enabled: false, line 2",
            ]
        );
        let ours = "filler: &tls\n  internode_encryption: all\n  protocol: &old TLSv1.1\n";
        for (block, wanted) in [
            ("server_encryption_options: *tls\n", "3 TLS 1.1"),
            ("server_encryption_options:\n  <<: *tls\n", "3 TLS 1.1"),
            (
                "server_encryption_options:\n  <<: *tls\n  protocol: TLSv1\n",
                "6 TLS 1.0",
            ),
            (
                "server_encryption_options:\n  internode_encryption: all\n  protocol: *old\n",
                "3 TLS 1.1",
            ),
        ] {
            assert_eq!(told("cassandra.yaml", &format!("{ours}{block}")), [wanted]);
            // Of two blocks, one of them an alias, it is said that not all
            // was read.
            let twice = format!("{ours}server_encryption_options:\n  enabled: true\n{block}");
            assert!(scan("cassandra.yaml", &twice).partly_read, "{twice}");
        }
        // What a template fills in may switch TLS on.
        for switch in ["{{ .Values.tls }}", "\"{{ tls }}\"", "{% raw %}"] {
            let text =
                format!("{HTTP_SSL}:\n  enabled: {switch}\n  supported_protocols: [TLSv1.1]\n");
            assert_eq!(told("elasticsearch.yml", &text), ["3 TLS 1.1"], "{switch}");
            let text = format!("{{{{- if .Values.tls }}}}\n{text}{{{{- end }}}}\n");
            assert_eq!(told("elasticsearch.yml", &text), ["4 TLS 1.1"], "{switch}");
        }
        // The next name of the same item does not stand below `ssl`, and
        // neither does the next item.
        let text = "xpack.filler:\n- name: a\n  ssl:\n    supported_protocols: [TLSv1.1]\n- ssl:\n    enabled: true\n  supported_protocols: [TLSv1]\n-   ssl:\n      supported_protocols: [TLSv1.2]\n    cipher_suites: [SSL_RSA_WITH_RC4_128_MD5]\n";
        assert_eq!(
            told("elasticsearch.yml", text),
            ["4 TLS 1.1, TLS 1.2".to_string()]
        );
        // A list without an end takes what stands behind it, and that is said
        // when it is not read.
        let text = format!(
            "filler: [a,\n{HTTP_SSL}.enabled: true\n{HTTP_SSL}.supported_protocols: [TLSv1\n"
        );
        let found = scan("elasticsearch.yml", &text);
        assert!(found.partly_read || told_by(&found, "") == ["3 TLS 1.0"]);
    }

    #[test]
    fn the_blocks_of_cassandra_are_in_use_when_they_are_switched_on() {
        let clients = "client_encryption_options";
        let nodes = "server_encryption_options";
        let settings =
            "  accepted_protocols: [TLSv1.1]\n  cipher_suites: [TLS_RSA_WITH_RC4_128_SHA]\n";
        let on = vec!["3 TLS 1.1".to_string(), format!("4 {RC4}")];
        let off = |line: u32, block: &str, says: &str| vec![format!("{line} {block} off: {says}")];
        let never = off(2, clients, "enabled: false, line 2, no encryption");
        let unset = off(3, clients, "enabled is not set");
        let none = "internode_encryption: none, line 2, no encryption";
        let of_nodes = "internode_encryption is not set";
        for (block, switch, wanted) in [
            (clients, "enabled: true", on.clone()),
            (clients, "enabled: Yes # false", on.clone()),
            (clients, "optional: true", on.clone()),
            (clients, "enabled: false", never.clone()),
            (clients, "\"enabled\": 'False'", never),
            (clients, "# enabled: true", unset.clone()),
            (clients, "optional: false", unset),
            (nodes, "internode_encryption: all", on.clone()),
            (nodes, "internode_encryption: rack", on.clone()),
            (nodes, "internode_encryption: none", off(2, nodes, none)),
            (nodes, "#internode_encryption: all", off(3, nodes, of_nodes)),
            (nodes, "enabled: true", off(3, nodes, of_nodes)),
            (nodes, "enabled: true\n  optional: true", {
                vec!["4 TLS 1.1".to_string(), format!("5 {RC4}")]
            }),
            // As it was called before.
            ("encryption_options", "internode_encryption: dc", on),
        ] {
            let text = format!("{block}:\n  {switch}\n{settings}cluster_name: filler\n");
            assert_eq!(told("cassandra.yaml", &text), wanted, "{block}, {switch}");
        }
        // Between the nodes `enabled` has no effect.
        let text = format!(
            "{nodes}:\n  enabled: false\n  internode_encryption: all\n  protocol: TLSv1.1\n"
        );
        assert_eq!(told("cassandra.yaml", &text), ["4 TLS 1.1"]);
        // The block for the others stays as it is, and only this computer is
        // no finding.
        let text = format!("{clients}:\n  enabled: false\n  protocol: TLSv1\n{nodes}:\n  internode_encryption: all\n  protocol: TLSv1.2\n");
        assert_eq!(
            told("cassandra.yaml", &text),
            [
                format!("2 {clients} off: enabled: false, line 2"),
                "6 TLS 1.2".to_string()
            ]
        );
        let text = format!("{clients}:\n  enabled: false\n  protocol: TLSv1\nlisten_address: localhost\nrpc_address: 127.0.0.1\n");
        assert_eq!(
            told("cassandra.yaml", &text),
            [format!("2 {clients} off: enabled: false, line 2")]
        );
    }

    #[test]
    fn a_keystore_lets_cassandra_take_tls_while_it_is_not_switched_on() {
        for (optional, said) in [("", true), ("  optional: false\n", false)] {
            let text = format!(
                "client_encryption_options:\n  enabled: false\n  protocol: TLSv1\n{optional}"
            );
            let found = scan("cassandra.yaml", &text);
            let [entry] = found.assets.as_slice() else {
                panic!("{optional}");
            };
            let words = entry.description.as_deref().unwrap();
            assert_eq!(words.contains("where optional is not set"), said, "{words}");
        }
    }

    #[test]
    fn jmx_of_cassandra_uses_tls_for_remote_connections_only() {
        let block = "jmx_server_options.jmx_encryption_options";
        let text = |remote: &str, enabled: &str| {
            format!("jmx_server_options:\n  enabled: true\n  remote: {remote}\n  jmx_encryption_options:\n    enabled: {enabled}\n    accepted_protocols: [TLSv1]\n")
        };
        let of = |remote: &str, enabled: &str| told("cassandra.yaml", &text(remote, enabled));
        assert_eq!(of("true", "true"), ["6 TLS 1.0"]);
        assert_eq!(
            of("true", "false"),
            [format!("5 {block} off: enabled: false, line 5")]
        );
        assert_eq!(
            of("false", "true"),
            [format!(
                "3 {block} off: jmx_server_options.remote: false, line 3"
            )]
        );
        assert_eq!(
            of("#true", "true"),
            [format!(
                "6 {block} off: jmx_server_options.remote is not set"
            )]
        );
    }

    #[test]
    fn the_last_block_and_the_last_line_of_cassandra_count() {
        let note = |found: &Found| {
            let mut notes = found.assets.iter();
            let note = notes.find_map(|a| a.properties.get("tls.setting.notInEffect"));
            note.cloned().unwrap_or_default()
        };
        // A block that stands twice, on both times.
        let text = "client_encryption_options:\n  enabled: true\n  protocol: TLSv1\n  cipher_suites: [TLS_RSA_WITH_RC4_128_SHA]\nclient_encryption_options:\n  enabled: true\n  protocol: TLSv1.2\n";
        let found = scan("cassandra.yaml", text);
        assert_eq!(told_by(&found, "twice"), ["7 TLS 1.2"]);
        assert_eq!(
            note(&found),
            "line 3, line 4: line 5 starts the block again, and the last one counts"
        );
        // The last one is off: the first one does not switch it on.
        let text = "client_encryption_options:\n  enabled: true\n  protocol: TLSv1\nclient_encryption_options:\n  enabled: false\n  protocol: TLSv1.2\n";
        assert_eq!(
            told("cassandra.yaml", text),
            ["5 client_encryption_options off: enabled: false, line 5, no encryption"]
        );
        // And the other way round.
        let text = "client_encryption_options: {enabled: false, protocol: TLSv1}\nclient_encryption_options:\n  enabled: true\n  protocol: TLSv1.2\n";
        assert_eq!(told("cassandra.yaml", text), ["4 TLS 1.2"]);
        // A line of the same block.
        let text = "client_encryption_options:\n  enabled: false\n  cipher_suites:\n    - TLS_RSA_WITH_RC4_128_SHA\n  protocol: TLSv1\n  protocol: TLSv1.2\n  enabled: true\n  cipher_suites:\n    - TLS_RSA_WITH_3DES_EDE_CBC_SHA\n    - TLS_AES_256_GCM_SHA384\n";
        let found = scan("cassandra.yaml", text);
        assert_eq!(
            told_by(&found, "lines"),
            [
                "6 TLS 1.2".to_string(),
                format!("9 {DES3} TLS_AES_256_GCM_SHA384")
            ]
        );
        assert_eq!(
            note(&found),
            "line 5: line 6 sets it again, and the last one counts"
        );
    }
    #[test]
    fn mongo_exclusions_are_not_enabled_and_mq_channels_name_only_the_cipher() {
        let found=scan("mongod.conf","net:\n  tls:\n    mode: requireTLS\n    disabledProtocols: TLS1_0\nsetParameter:\n  opensslCipherConfig: DES-CBC3-SHA:AES128-SHA");
        assert!(at(&found, 6, Family::TripleDes));
        assert!(!found
            .assets
            .iter()
            .any(|a| a.properties.contains_key("protocol.weakVersion")));
        assert!(found
            .assets
            .iter()
            .any(|a| a.properties.contains_key("tls.excludedVersions")));
        let mq=scan("channels.mqsc","DEFINE CHANNEL('FILLER') SSLCIPH(TRIPLE_DES_SHA_US)\nALTER CHANNEL('FILLER') SSLCIPH(RC4_MD5_US)");
        assert!(at(&mq, 1, Family::TripleDes));
        assert!(at(&mq, 2, Family::Rc4));
    }

    #[test]
    fn the_names_of_ibm_mq_stand_for_suites_of_ssl_3() {
        for (name, cipher, hash) in [
            ("NULL_MD5", None, "HMAC-MD5"),
            ("NULL_SHA", None, "HMAC-SHA-1"),
            ("RC2_MD5_EXPORT", Some(Family::Rc2), "HMAC-MD5"),
            ("RC4_MD5_EXPORT", Some(Family::Rc4), "HMAC-MD5"),
            ("RC4_MD5_US", Some(Family::Rc4), "HMAC-MD5"),
            ("RC4_SHA_US", Some(Family::Rc4), "HMAC-SHA-1"),
            ("RC4_56_SHA_EXPORT1024", Some(Family::Rc4), "HMAC-SHA-1"),
            ("DES_SHA_EXPORT", Some(Family::Des), "HMAC-SHA-1"),
            ("DES_SHA_EXPORT1024", Some(Family::Des), "HMAC-SHA-1"),
            ("TRIPLE_DES_SHA_US", Some(Family::TripleDes), "HMAC-SHA-1"),
            ("AES_SHA_US", Some(Family::Aes), "HMAC-SHA-1"),
            ("FIPS_WITH_DES_CBC_SHA", Some(Family::Des), "HMAC-SHA-1"),
            (
                "FIPS_WITH_3DES_EDE_CBC_SHA",
                Some(Family::TripleDes),
                "HMAC-SHA-1",
            ),
        ] {
            let found = scan(
                "a.mqsc",
                &format!("DEFINE CHANNEL('FILLER') SSLCIPH({name})\n"),
            );
            assert!(cipher.is_none_or(|family| at(&found, 1, family)), "{name}");
            assert!(found.assets.iter().any(|a| a.name == hash), "{name}");
            let entry = found.assets.iter().find(|a| a.name == "IBM MQ").unwrap();
            assert_eq!(entry.properties["tls.versions"], "SSL 3.0", "{name}");
            assert_eq!(
                entry.properties["protocol.weakVersion"], "SSL 3.0 is enabled",
                "{name}"
            );
            assert_eq!(
                entry.properties.contains_key("protocol.noEncryption"),
                cipher.is_none(),
                "{name}"
            );
        }
        // The names that stand for a version leave the ciphers open.
        for (name, versions) in [
            ("ANY_TLS12", "TLS 1.2"),
            ("ANY_TLS12_OR_HIGHER", "TLS 1.2, TLS 1.3"),
            ("ANY_TLS13", "TLS 1.3"),
            ("ANY_TLS13_OR_HIGHER", "TLS 1.3"),
            ("ANY", DEFAULT),
        ] {
            let text = format!("DEFINE CHANNEL('FILLER') SSLCIPH('{name}')\n");
            let found = scan("a.mqsc", &text);
            let [entry] = found.assets.as_slice() else {
                panic!("{name}");
            };
            assert_eq!(entry.properties["tls.versions"], versions, "{name}");
            assert_eq!(entry.properties["tls.cipherList"], DEFAULT, "{name}");
            assert!(!entry
                .properties
                .keys()
                .any(|key| key.contains("notRecognised")));
        }
        // Any other name is a suite, or it is not known.
        let found = scan("a.mqsc", "DEFINE CHANNEL('FILLER') SSLCIPH(TLS_RSA_WITH_AES_128_CBC_SHA)\nDEFINE CHANNEL('FILLER') SSLCIPH(FILLER)\n");
        assert!(at(&found, 1, Family::Aes));
        assert!(found
            .assets
            .iter()
            .any(|a| a.properties.contains_key("tls.cipherSuites.notRecognised")));
    }

    #[test]
    fn the_names_of_ibm_mq_say_the_version_and_the_suite() {
        let one = |name: &str| {
            let text =
                format!("* SSLCIPH(RC4_MD5_US)\nDEFINE CHANNEL('FILLER') +\n SSLCIPH({name})\n");
            let found = scan("a.mqsc", &text);
            let entry = found.assets.iter().find(|a| a.name == "IBM MQ").unwrap();
            assert_eq!(entry.occurrences[0].line, Some(3), "{name}");
            assert!(
                !entry.properties.keys().any(|k| k.contains("notRecognised")),
                "{name}"
            );
            let crate::model::AssetKind::Protocol(protocol) = &entry.kind else {
                panic!("{name}");
            };
            let [suite] = protocol.cipher_suites.as_slice() else {
                panic!("{name}");
            };
            (
                entry.properties["tls.versions"].clone(),
                entry.properties.contains_key("protocol.weakVersion"),
                entry.properties.contains_key("protocol.noEncryption"),
                suite.name.clone().unwrap(),
            )
        };
        let mut names = vec![
            // Here the name of IBM is not the one of the suite.
            (
                "TLS_RSA_WITH_RC4_128_SHA256".to_string(),
                "TLS 1.2",
                "TLS_RSA_WITH_RC4_128_SHA".to_string(),
            ),
            (
                "TLS_RSA_WITH_NULL_NULL".into(),
                "TLS 1.2",
                "TLS_NULL_WITH_NULL_NULL".into(),
            ),
            (
                "TLS_RSA_EXPORT_WITH_RC2_40_MD5".into(),
                "TLS 1.0",
                "TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5".into(),
            ),
        ];
        for key in ["RSA", "ECDSA"] {
            for (ending, suite) in [
                ("AES_128_CBC_SHA256", "AES_128_CBC_SHA256"),
                ("AES_128_GCM_SHA256", "AES_128_GCM_SHA256"),
                ("AES_256_CBC_SHA384", "AES_256_CBC_SHA384"),
                ("AES_256_GCM_SHA384", "AES_256_GCM_SHA384"),
                ("3DES_EDE_CBC_SHA256", "3DES_EDE_CBC_SHA"),
                ("NULL_SHA256", "NULL_SHA"),
                ("RC4_128_SHA256", "RC4_128_SHA"),
            ] {
                names.push((
                    format!("ECDHE_{key}_{ending}"),
                    "TLS 1.2",
                    format!("TLS_ECDHE_{key}_WITH_{suite}"),
                ));
            }
        }
        for (version, list) in [
            (
                "TLS 1.0",
                "EXPORT_WITH_RC4_40_MD5 WITH_3DES_EDE_CBC_SHA WITH_AES_128_CBC_SHA WITH_AES_256_CBC_SHA WITH_DES_CBC_SHA WITH_NULL_MD5 WITH_NULL_SHA WITH_RC4_128_MD5 WITH_RC4_128_SHA",
            ),
            (
                "TLS 1.2",
                "WITH_NULL_SHA256 WITH_AES_128_CBC_SHA256 WITH_AES_256_CBC_SHA256 WITH_AES_128_GCM_SHA256 WITH_AES_256_GCM_SHA384",
            ),
        ] {
            for ending in list.split(' ') {
                let name = format!("TLS_RSA_{ending}");
                names.push((name.clone(), version, name));
            }
        }
        for name in [
            "TLS_AES_128_GCM_SHA256",
            "TLS_AES_256_GCM_SHA384",
            "TLS_CHACHA20_POLY1305_SHA256",
            "TLS_AES_128_CCM_SHA256",
            "TLS_AES_128_CCM_8_SHA256",
        ] {
            names.push((name.into(), "TLS 1.3", name.into()));
        }
        for (name, version, suite) in names {
            let right = (
                version.to_string(),
                version == "TLS 1.0",
                name.contains("NULL"),
                suite,
            );
            assert_eq!(one(&name), right, "{name}");
            assert_eq!(one(&format!("'{}'", name.to_lowercase())), right, "{name}");
        }
    }

    /// IBM MQ, "Deprecated CipherSpecs": the column with the bits of the key.
    #[test]
    fn the_export_names_of_ibm_mq_have_40_or_56_bits() {
        for (name, cipher) in [
            ("RC2_MD5_EXPORT", "RC2-40-CBC"),
            ("RC4_MD5_EXPORT", "RC4-40"),
            ("RC4_56_SHA_EXPORT1024", "RC4-56"),
            ("'DES_SHA_EXPORT1024'", "DES-CBC"),
            ("DES_SHA_EXPORT", "DES-CBC"),
        ] {
            let text = format!("* FILLER\nDEFINE CHANNEL('FILLER') SSLCIPH({name})\n");
            let found = scan("a.mqsc", &text);
            let ciphers: Vec<(&str, Option<u32>)> = found
                .assets
                .iter()
                .filter(|a| {
                    a.spec().is_some_and(|spec| {
                        matches!(spec.family, Family::Rc2 | Family::Rc4 | Family::Des)
                    })
                })
                .map(|a| (a.name.as_str(), a.occurrences[0].line))
                .collect();
            assert_eq!(ciphers, [(cipher, Some(2))], "{name}");
        }
    }

    #[test]
    fn a_command_of_ibm_mq_that_breaks_off_is_read_in_part() {
        let whole = "DEFINE CHANNEL(A) DESCR('a (b, it''s') SSLCIPH(RC4_MD5_US)\n";
        assert!(!scan("a.mqsc", whole).partly_read);
        for cut in [
            "DEFINE CHANNEL(B) SSLCIPH(ECDHE_RSA_AES_2",
            "DEFINE CHANNEL(B) SSLCIPH('ECDHE_RSA",
            "SET POLICY(C) SIGNALG(SHA",
        ] {
            let found = scan("a.mqsc", &format!("{whole}{cut}"));
            assert!(at(&found, 1, Family::Rc4) && found.partly_read, "{cut}");
        }
        // A command that is a comment, or that this reader does not ask.
        for other in ["* DEFINE CHANNEL(B) SSLCIPH(X", "DISPLAY CHANNEL(B"] {
            let found = scan("a.mqsc", &format!("{whole}{other}\n"));
            assert!(!found.partly_read, "{other}");
        }
    }

    #[test]
    fn a_channel_of_ibm_mq_may_be_defined_over_several_lines() {
        // As `dmpmqcfg` writes it, with a comment inside, and the short names.
        let text = "* FILLER\nDEFINE CHANNEL('FILLER') +\n   CHLTYPE(SVRCONN) +\n* SSLCIPH(RC4_MD5_US) +\n\n   SSLPEER('CN=FILLER)') +\n   SSLCIPH(TLS_RSA_WITH_3DES_EDE_CBC_SHA) +\n   REPLACE\nDEF CHL(FILLER) CHLTYPE(SDR) SSLCIPH ( 'RC4_\\\nMD5_US' )\nALT CHL(FILLER) SSLCIPH(TLS_RSA_WITH_AES_+\n     128_CBC_SHA256)\nDEFINE QLOCAL(FILLER) DESCR('SSLCIPH(DES_SHA_EXPORT)')\n".replace("\\\n", "-\n");
        let found = scan("a.mqsc", &text);
        assert!(at(&found, 7, Family::TripleDes));
        assert!(at(&found, 9, Family::Rc4));
        assert!(at(&found, 11, Family::Aes));
        assert!(!found.assets.iter().any(|a| a.name.starts_with("DES")));
        let entries = found.assets.iter().filter(|a| a.name == "IBM MQ");
        assert_eq!(entries.count(), 3);
    }

    #[test]
    fn the_policies_for_the_messages_of_ibm_mq_are_read() {
        let text = "SET POLICY('FILLER') +\n  SIGNALG(SHA1) +\n  SIGNER('CN=FILLER') +\n  ENCALG(3DES)\nSET POLICY('FILLER') SIGNALG(NONE) ENCALG(NONE)\nSET POLICY(FILLER) SIGNALG(MD5) ENCALG(RC2)\nSET POLICY(FILLER) ENCALG(FILLER)\n";
        let found = scan("a.mqsc", text);
        assert!(at(&found, 2, Family::Sha1) && at(&found, 4, Family::TripleDes));
        assert!(at(&found, 6, Family::Md5) && at(&found, 6, Family::Rc2));
        let entries: Vec<_> = found
            .assets
            .iter()
            .filter(|a| a.name == "IBM MQ message policy")
            .collect();
        assert_eq!(entries.len(), 3);
        assert!(entries.iter().any(|a| a
            .properties
            .contains_key("mq.policy.encryption.notRecognised")));
    }

    /// Elasticsearch knows no `gateway.tls`: such a line is said to be not
    /// read, also beside settings that are.
    #[test]
    fn a_setting_that_elasticsearch_does_not_know_is_said() {
        let own = "xpack.security.http.ssl:\n  enabled: true\n  supported_protocols: [TLSv1.2]\n";
        let foreign = "gateway:\n  tls:\n    cipher_suites: [TLS_RSA_WITH_3DES_EDE_CBC_SHA]\n";
        let unread = |text: &str| match scan("elasticsearch.yml", text).not_understood {
            Some(crate::model::Unread::Names { line, .. }) => Some(line),
            _ => None,
        };
        assert_eq!(unread(&format!("{own}{foreign}")), Some(6));
        assert_eq!(unread(foreign), Some(3));
        for (text, partly) in [(format!("{own}{foreign}"), true), (own.to_string(), false)] {
            assert_eq!(
                scan("elasticsearch.yml", &text).partly_read,
                partly,
                "{text}"
            );
        }
        let off = own.replace("true", "false");
        assert_eq!(unread(&format!("{off}{foreign}")), Some(6));
        assert_eq!(
            unread(&format!("{own}gateway.tls.min_version: TLSv1.0\n")),
            Some(4)
        );
        // What it knows, and what is no list.
        assert_eq!(unread(own), None);
        assert_eq!(unread(&off), None);
        assert_eq!(
            unread(&format!("{own}#gateway.tls.min_version: TLSv1.0\n")),
            None
        );
        assert_eq!(
            unread(&format!("{own}gateway.expected_data_nodes: 3\n")),
            None
        );
        // The settings of its own are reported all the same.
        assert!(!scan("elasticsearch.yml", &format!("{own}{foreign}"))
            .assets
            .is_empty());
    }
}
