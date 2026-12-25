//! TLS settings of programs that give them short names of their own: the name
//! of the file, or of a folder above it, says which program it is.
//!
//! The names and their meaning are those of the manuals: mosquitto.conf(5);
//! ocserv(8) and its sample; the configuration pages of Zabbix and PgBouncer;
//! "Transport Section" of Fluentd; the samples `pjsip.conf`, `sip.conf`,
//! `http.conf` and `manager.conf` of Asterisk; sssd-ldap(5); "SSL" of the Elastic Beats and the
//! settings of Kibana; git-config(1) and `CURLOPT_SSLVERSION` of libcurl;
//! "Configure Grafana"; the parameters for TLS of rsyslog (`imtcp`, `imrelp`);
//! `SslProtocols` of .NET, as Kestrel reads it. The words of coturn are read
//! in `coturn.rs`.
//!
//! Of two lines for one setting the last one counts in all of them, by the
//! code that reads their files: `parse_cfg_file` of Zabbix, `cf_set_str` of
//! PgBouncer, `NewKey` of go-ini (Grafana), yaml v2 without `strict` (Beats),
//! `ast_tls_read_conf` of Asterisk, `READ_STRING` of ocserv,
//! `INI_MV1S_OVERWRITE` of SSSD, `v1_parser.rb` of Fluentd, and "last value
//! found" in git-config(1). Mosquitto and Kibana take no such file. Only the
//! lines for `cipher` in `pjsip.conf` add up (`config_transport.c`).
use super::{
    coturn, directory, fields, gitconf, items, lines, off, own_name, say_what_is_whole, text, trim,
    Ctx, FileView, Found,
};
use crate::error::Result;
use crate::model::{Basis, HashAlg, ProtocolType, Unread};
use crate::readers::conftext;
use crate::readers::network::Setting;
use crate::readers::tlsconf::{Policy, Version, ASTERISK};
use crate::readers::tlsoff::{only_here, Off, Reach};
use crate::readers::unread;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use zeroize::Zeroizing;

pub(in crate::readers) const ABOUT: &str = "TLS in the settings of Mosquitto, coturn, ocserv, Zabbix, PgBouncer, Fluentd, Asterisk, SSSD, the Elastic Beats, Kibana, Grafana, Git, rsyslog and the ASP.NET Core server Kestrel";

pub(super) const UNKNOWN: &str = "unrecognised or incomplete setting";

/// The property that says that TLS is in use only when another file switches
/// it on.
pub(super) const NOT_SET: &str = "tls.switch.notSet";

/// The most parts of one file that are told apart.
const MAX_PARTS: usize = 1_000;

/// What a setting says.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Says {
    /// The versions that are allowed
    Versions,
    Lowest,
    Highest,
    /// This version and no other
    Only,
    /// The lowest version in the releases of today, and in the old ones the
    /// only one: these are named
    LowestOrOnly(&'static str),
    /// A word that turns a version off, unless its value says no
    Without(Version),
    /// A list of OpenSSL for TLS 1.2 and earlier, or a priority text of GnuTLS
    Ciphers,
    /// The suites of TLS 1.3
    Suites13,
    /// Suites, one by one
    Suites,
    Groups,
    /// The hash of a certificate, for the media of a call
    Fingerprint,
}

/// The side of the program that a setting is for, its name, and what it says.
type Row = (&'static str, &'static str, Says);

/// `chan_sip.c` copies the settings of its server for each connection that it
/// opens itself (`default_tls_cfg`), the ciphers with them.
static CIPHERS_OF_ASTERISK_AS_CLIENT: Row = (ASTERISK_CLIENT, "tlscipher", Says::Ciphers);

/// How the settings of a program are written.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Form {
    /// `name value`, `name = value`, `name => value` or a word alone
    Lines,
    /// YAML: a setting is known by the end of its path
    Yaml,
    /// The files of Git ([`gitconf`])
    Git,
}

struct Program {
    /// The names of its files. A star stands for any text, and what stands
    /// before a slash is a folder somewhere above the file.
    files: &'static [&'static str],
    form: Form,
    /// The words that start a part with settings of its own, and what ends it
    parts: &'static [(&'static str, &'static str)],
    /// Outside of such a part the names are those of something else
    only_in_parts: bool,
    rows: &'static [Row],
}

const MOSQUITTO: &str = "Mosquitto";
const MOSQUITTO_BRIDGE: &str = "Mosquitto (bridge)";
const ZABBIX: &str = "Zabbix";
const ZABBIX_CERT: &str = "Zabbix (with certificates)";
const ZABBIX_PSK: &str = "Zabbix (with shared keys)";
const PGB_CLIENTS: &str = "PgBouncer (for its clients)";
const PGB_SERVERS: &str = "PgBouncer (connection to PostgreSQL)";
const FLUENTD: &str = "Fluentd";
const PJSIP: &str = "Asterisk (PJSIP)";
const ASTERISK_CLIENT: &str = "Asterisk (client)";
/// The keys for the media of a call, which are agreed on in DTLS.
const MEDIA: &str = "Asterisk media (DTLS-SRTP)";
const BEATS: &str = "Elastic Beats";
const KIBANA: &str = "Kibana";
const GIT: &str = "Git";
const RSYSLOG: &str = "rsyslog";
const KESTREL: &str = "ASP.NET Core (Kestrel)";
const GRAFANA: &str = "Grafana";
const GRAFANA_REDIS: &str = "Grafana (connection to Redis for alerts)";

static PROGRAMS: &[Program] = &[
    Program {
        files: &["mosquitto.conf", "mosquitto/*.conf"],
        form: Form::Lines,
        parts: &[("listener ", ""), ("connection ", "")],
        only_in_parts: false,
        rows: &[
            (
                MOSQUITTO,
                "tls_version",
                Says::LowestOrOnly("Mosquitto 1.6 and earlier"),
            ),
            (MOSQUITTO, "ciphers", Says::Ciphers),
            (MOSQUITTO, "ciphers_tls1.3", Says::Suites13),
            (MOSQUITTO_BRIDGE, "bridge_tls_version", Says::Only),
            (MOSQUITTO_BRIDGE, "bridge_ciphers", Says::Ciphers),
            (MOSQUITTO_BRIDGE, "bridge_ciphers_tls1.3", Says::Suites13),
        ],
    },
    Program {
        files: &["ocserv.conf", "ocserv/*.conf"],
        form: Form::Lines,
        parts: &[("[vhost:", "")],
        only_in_parts: false,
        rows: &[("ocserv", "tls-priorities", Says::Ciphers)],
    },
    Program {
        files: &[
            "zabbix_server*.conf",
            "zabbix_proxy*.conf",
            "zabbix_agent*.conf",
            "zabbix_agent*/*.conf",
            "zabbix_server*/*.conf",
            "zabbix_proxy*/*.conf",
        ],
        form: Form::Lines,
        parts: &[],
        only_in_parts: false,
        rows: &[
            (ZABBIX, "tlscipherall", Says::Ciphers),
            (ZABBIX, "tlscipherall13", Says::Suites13),
            (ZABBIX_CERT, "tlsciphercert", Says::Ciphers),
            (ZABBIX_CERT, "tlsciphercert13", Says::Suites13),
            (ZABBIX_PSK, "tlscipherpsk", Says::Ciphers),
            (ZABBIX_PSK, "tlscipherpsk13", Says::Suites13),
        ],
    },
    Program {
        files: &["pgbouncer.ini", "pgbouncer/*.ini"],
        form: Form::Lines,
        parts: &[],
        only_in_parts: false,
        rows: &[
            (PGB_CLIENTS, "client_tls_protocols", Says::Versions),
            (PGB_CLIENTS, "client_tls_ciphers", Says::Ciphers),
            (PGB_CLIENTS, "client_tls13_ciphers", Says::Suites13),
            (PGB_CLIENTS, "client_tls_ecdhcurve", Says::Groups),
            (PGB_SERVERS, "server_tls_protocols", Says::Versions),
            (PGB_SERVERS, "server_tls_ciphers", Says::Ciphers),
            (PGB_SERVERS, "server_tls13_ciphers", Says::Suites13),
        ],
    },
    Program {
        files: &["fluent*.conf", "td-agent*.conf", "fluent*/*.conf"],
        form: Form::Lines,
        parts: &[("<transport tls", "</transport>")],
        only_in_parts: true,
        rows: &[
            (FLUENTD, "version", Says::Only),
            (FLUENTD, "min_version", Says::Lowest),
            (FLUENTD, "max_version", Says::Highest),
            (FLUENTD, "ciphers", Says::Ciphers),
        ],
    },
    Program {
        files: &["pjsip*.conf"],
        form: Form::Lines,
        parts: &[("[", "")],
        only_in_parts: true,
        rows: &[
            (PJSIP, "method", Says::Only),
            (PJSIP, "cipher", Says::Ciphers),
            (MEDIA, "dtls_cipher", Says::Ciphers),
            (MEDIA, "dtls_fingerprint", Says::Fingerprint),
        ],
    },
    // These two pass over `tlsclientmethod` ("preventing unsupported options
    // from being set", `http.c`).
    Program {
        files: ASTERISK_WEB,
        form: Form::Lines,
        parts: &[("[", "")],
        only_in_parts: false,
        rows: &[
            (ASTERISK, "tlscipher", Says::Ciphers),
            (ASTERISK, "tlsdisablev1", Says::Without(Version::Tls10)),
            (ASTERISK, "tlsdisablev11", Says::Without(Version::Tls11)),
            (ASTERISK, "tlsdisablev12", Says::Without(Version::Tls12)),
        ],
    },
    Program {
        files: &["sip.conf", "*asterisk*/sip*.conf", "asterisk/*.conf"],
        form: Form::Lines,
        parts: &[("[", "")],
        only_in_parts: false,
        rows: &[
            (ASTERISK, "tlscipher", Says::Ciphers),
            (ASTERISK, "tlsdisablev1", Says::Without(Version::Tls10)),
            (ASTERISK, "tlsdisablev11", Says::Without(Version::Tls11)),
            (ASTERISK, "tlsdisablev12", Says::Without(Version::Tls12)),
            (ASTERISK_CLIENT, "tlsclientmethod", Says::Only),
            (MEDIA, "dtlscipher", Says::Ciphers),
            (MEDIA, "dtlsfingerprint", Says::Fingerprint),
        ],
    },
    Program {
        files: &["sssd.conf", "sssd/*.conf"],
        form: Form::Lines,
        parts: &[("[", "")],
        only_in_parts: false,
        rows: &[("SSSD", "ldap_tls_cipher_suite", Says::Ciphers)],
    },
    Program {
        files: &[
            "filebeat*.yml",
            "metricbeat*.yml",
            "packetbeat*.yml",
            "heartbeat*.yml",
            "auditbeat*.yml",
            "winlogbeat*.yml",
            "apm-server*.yml",
            "elastic-agent*.yml",
        ],
        form: Form::Yaml,
        parts: &[],
        only_in_parts: false,
        rows: &[
            (BEATS, "ssl.supported_protocols", Says::Versions),
            (BEATS, "ssl.cipher_suites", Says::Suites),
            (BEATS, "ssl.curve_types", Says::Groups),
        ],
    },
    Program {
        files: &["kibana*.yml"],
        form: Form::Yaml,
        parts: &[],
        only_in_parts: false,
        rows: &[
            (KIBANA, "ssl.supportedprotocols", Says::Versions),
            (KIBANA, "ssl.ciphersuites", Says::Suites),
        ],
    },
    Program {
        files: &[".gitconfig", "gitconfig", ".git/config", "git/config"],
        form: Form::Git,
        parts: &[],
        only_in_parts: true,
        rows: &[
            (
                GIT,
                "sslversion",
                Says::LowestOrOnly("curl 7.53 and earlier"),
            ),
            (GIT, "sslcipherlist", Says::Ciphers),
        ],
    },
    Program {
        files: GRAFANA_FILES,
        form: Form::Lines,
        parts: &[("[server]", "["), ("[unified_alerting]", "[")],
        only_in_parts: true,
        rows: &[
            (GRAFANA, "min_tls_version", Says::Lowest),
            (GRAFANA_REDIS, "ha_redis_tls_min_version", Says::Lowest),
            (GRAFANA_REDIS, "ha_redis_tls_cipher_suites", Says::Suites),
        ],
    },
];

/// The words of Git for the versions (`sslversions` in its `http.c`).
const VERSIONS_OF_GIT: &[&str] = &[
    "sslv2", "sslv3", "tlsv1", "tlsv1.0", "tlsv1.1", "tlsv1.2", "tlsv1.3",
];

/// The web server of Asterisk and its manager. FreePBX splits both.
const ASTERISK_WEB: &[&str] = &["*asterisk*/http*.conf", "*asterisk*/manager*.conf"];

const GRAFANA_FILES: &[&str] = &[
    "grafana*.ini",
    "grafana*/custom.ini",
    "grafana*/defaults.ini",
];

/// Settings that say whether a program uses TLS at all. Without it nothing
/// else that its file says of TLS is in use.
struct Switch {
    /// The files that it can stand in, like those of a [`Program`]
    files: &'static [&'static str],
    /// Those of them that hold all settings of the program: what is not in
    /// such a file is not set
    main: &'static [&'static str],
    /// The words that take in another file
    include: &'static [&'static str],
    /// The sides of the program that it is for. The first one is the name for
    /// all of them.
    sides: &'static [&'static str],
    /// The settings, as the manual writes them. Each of them can switch TLS on.
    names: &'static [&'static str],
    /// The words that leave TLS off
    off: &'static [&'static str],
    /// The words that switch it on, as the program writes them, where it takes
    /// every other one for no. Else any word that is not in `off` does.
    on: &'static [&'static str],
    /// Capital letters make no difference in the words of `on`
    any_case: bool,
    /// Whether TLS is off without these settings
    by_default: bool,
    place: Place,
}

impl Switch {
    /// Why a word leaves TLS off for the setting `name`, or nothing when it
    /// switches TLS on.
    fn leaves_off(&self, name: &str, word: &str) -> Option<String> {
        let is_known = |off: &&&str| off.eq_ignore_ascii_case(word);
        match self.off.iter().find(is_known) {
            _ if self.on.contains(&word) => None,
            _ if self.any_case && self.on.iter().any(|on| on.eq_ignore_ascii_case(word)) => None,
            Some(off) => Some(format!("{name} = {off}")),
            None if self.on.is_empty() => None,
            None => Some(format!(
                "{name} has another value than {}",
                self.on.join(", ")
            )),
        }
    }
}

/// What the program is that a [`Switch`] is for.
enum Place {
    /// One that connects to a server
    Client,
    /// One that takes connections and makes them
    Both,
    /// A server that listens where this setting says. Without the setting, on
    /// this computer only (`true`) or on every address.
    Server(&'static str, bool),
    /// The same for one that is not there at all until the first setting says
    /// yes. The second one is its address.
    ServerIf(&'static str, &'static str),
}

/// The words of Asterisk for yes (`ast_true` in `utils.c`), in letters of any
/// size. Every other word says no.
const AST_TRUE: &[&str] = &["yes", "true", "y", "t", "1", "on"];
const AST_FALSE: &[&str] = &["no", "false", "n", "f", "0", "off"];
/// "Included Files" and `process_text_line` in `config.c` of Asterisk.
const AST_INCLUDE: &[&str] = &["#include", "#tryinclude", "#exec"];

fn ast_true(word: &str) -> bool {
    AST_TRUE.iter().any(|yes| yes.eq_ignore_ascii_case(word))
}

static SWITCHES: &[Switch] = &[
    // "Encryption" in the manual of Zabbix. On a proxy the two settings are
    // for its connection with the server only, and the server has neither:
    // what these two use with a host is set for the host, and not in a file.
    Switch {
        files: &["zabbix_agent*.conf", "zabbix_agent*/*.conf"],
        main: &["zabbix_agent*.conf"],
        include: &["include"],
        sides: &[ZABBIX, ZABBIX_CERT, ZABBIX_PSK],
        names: &["TLSConnect", "TLSAccept"],
        off: &["unencrypted"],
        on: &[],
        any_case: false,
        by_default: true,
        place: Place::Both,
    },
    Switch {
        files: &["pgbouncer.ini", "pgbouncer/*.ini"],
        main: &["pgbouncer.ini"],
        include: &["%include"],
        sides: &[PGB_CLIENTS],
        names: &["client_tls_sslmode"],
        off: &["disable"],
        on: &[],
        any_case: false,
        by_default: true,
        place: Place::Server("listen_addr", true),
    },
    // `prefer` without the setting: TLS where PostgreSQL has it.
    Switch {
        files: &["pgbouncer.ini", "pgbouncer/*.ini"],
        main: &["pgbouncer.ini"],
        include: &["%include"],
        sides: &[PGB_SERVERS],
        names: &["server_tls_sslmode"],
        off: &["disable"],
        on: &[],
        any_case: false,
        by_default: false,
        place: Place::Client,
    },
    // `https`, `h2` and `socket_h2` serve TLS (`http_server.go`), and any
    // other word stands for `http`, also one in capital letters
    // (`setting.go`).
    Switch {
        files: GRAFANA_FILES,
        main: &["grafana*.ini", "grafana*/custom.ini"],
        include: &[],
        sides: &[GRAFANA],
        names: &["protocol"],
        off: &["http", SOCKET],
        on: &["https", "h2", "socket_h2"],
        any_case: false,
        by_default: true,
        place: Place::Server("http_addr", false),
    },
    // `parseBool` of go-ini.
    Switch {
        files: GRAFANA_FILES,
        main: &["grafana*.ini", "grafana*/custom.ini"],
        include: &[],
        sides: &[GRAFANA_REDIS],
        names: &["ha_redis_tls_enabled"],
        off: &["false", "no", "off", "0", "f", "n"],
        on: &[
            "true", "True", "TRUE", "yes", "Yes", "YES", "on", "On", "ON", "1", "t", "T", "y",
        ],
        any_case: false,
        by_default: true,
        place: Place::Client,
    },
    // `tlsenable`: "default no" (`http.conf.sample`, `sip.conf.sample`).
    Switch {
        files: ASTERISK_WEB,
        main: &["http.conf", "manager.conf"],
        include: AST_INCLUDE,
        sides: &[ASTERISK],
        names: &["tlsenable"],
        off: AST_FALSE,
        on: AST_TRUE,
        any_case: true,
        by_default: true,
        place: Place::ServerIf("enabled", "bindaddr"),
    },
    // "Enable server for incoming TLS (secure) connections": the client has
    // no such switch.
    Switch {
        files: &["sip.conf", "*asterisk*/sip*.conf"],
        main: &["sip.conf"],
        include: AST_INCLUDE,
        sides: &[ASTERISK],
        names: &["tlsenable"],
        off: AST_FALSE,
        on: AST_TRUE,
        any_case: true,
        by_default: true,
        place: Place::Server("udpbindaddr", false),
    },
    // A transport is one for UDP until it says something else. Its template
    // can say it (`[name](template)`), so that no file counts as whole.
    Switch {
        files: &["pjsip*.conf"],
        main: &[],
        include: AST_INCLUDE,
        sides: &[PJSIP],
        names: &["protocol"],
        off: &["udp", "tcp", "ws", "wss", "flow"],
        on: &["tls"],
        any_case: true,
        by_default: true,
        place: Place::Client,
    },
];

/// The word of Grafana for a socket in the file system.
const SOCKET: &str = "socket";

/// Whether a name is one of a pattern with a star, with a second one at its
/// end, or without.
fn fits(pattern: &str, name: &str) -> bool {
    match pattern.split_once('*') {
        Some((start, end)) => {
            name.strip_prefix(start)
                .is_some_and(|rest| match end.strip_suffix('*') {
                    Some(middle) => rest.contains(middle),
                    None => rest.ends_with(end),
                })
        }
        None => pattern == name,
    }
}

/// Whether a file is one of these: a name, or a folder and a name.
fn is_one_of(files: &[&str], rel: &str) -> bool {
    let path = rel.to_ascii_lowercase().replace('\\', "/");
    let mut parts: Vec<&str> = path.split(['/', '!']).collect();
    let name = own_name(parts.pop().unwrap_or(""));
    files.iter().any(|file| match file.split_once('/') {
        Some((folder, file)) => fits(file, name) && parts.iter().any(|part| fits(folder, part)),
        None => fits(file, name),
    })
}

/// The program whose settings a file holds.
fn program(rel: &str) -> Option<&'static Program> {
    PROGRAMS
        .iter()
        .find(|program| is_one_of(program.files, rel))
}

fn is_rsyslog(rel: &str) -> bool {
    let path = rel.to_ascii_lowercase().replace('\\', "/");
    let name = own_name(path.rsplit(['/', '!']).next().unwrap_or(""));
    name == "rsyslog.conf" || (name.ends_with(".conf") && path.contains("rsyslog.d/"))
}

fn is_coturn(rel: &str) -> bool {
    is_one_of(&["turnserver.conf"], rel)
}

/// `appsettings.json` and the files beside it for one environment.
fn is_app_settings(rel: &str) -> bool {
    let path = rel.to_ascii_lowercase();
    let name = path.rsplit(['/', '\\', '!']).next().unwrap_or("");
    fits("appsettings*.json", name)
}

/// Whether the settings of a file are those of a program that is known here, so
/// that no other reader has to guess what they are.
pub(in crate::readers) fn owns(rel: &str) -> bool {
    program(rel).is_some() || is_coturn(rel) || is_rsyslog(rel)
}

/// `appsettings.json` can hold settings of other parts of a program, which the
/// reader of general names takes.
fn takes(rel: &str) -> bool {
    owns(rel) || is_app_settings(rel)
}

pub(in crate::readers) fn read(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    let (rel, place) = (view.rel().to_string(), view.place().to_string());
    if !takes(&place) || !crate::parse::looks_like_text(view.head()) {
        return Ok(());
    }
    // `protocol` is the switch of Grafana, and the last three are of coturn.
    let words = [
        "tls",
        "ssl",
        "cipher",
        "method",
        "protocol",
        "dh566",
        "dh1066",
        "ec-curve-name",
        "streamdriver",
    ];
    let Some(data) = text(view, cx, &words, out)? else {
        return Ok(());
    };
    match program(&place) {
        Some(program) => match program.form {
            Form::Lines => by_line(program, data, (&rel, &place), out),
            Form::Yaml => yaml(program, data, &rel, out),
            Form::Git => git(program, data, &rel, out),
        },
        None if is_rsyslog(&place) => rsyslog(data, &rel, out),
        None if is_coturn(&place) => coturn::read(data, &rel, out),
        None => kestrel(data, &rel, out),
    }
    Ok(())
}

/// How many lines that do not count are named for one part.
const MOST_NAMED: usize = 12;

/// Lines that set something, each with its value.
type Lines<'a> = Vec<(u32, &'a str)>;

/// The settings of one part of a file.
#[derive(Default)]
struct Part<'a> {
    place: String,
    /// The lines that count for each setting. Several of them are the items of
    /// one list, or lines that add up.
    rows: BTreeMap<&'static str, (&'static Row, Lines<'a>)>,
    /// The last line of each setting that says whether TLS is used, and where
    said: BTreeMap<&'static str, (u32, &'a str)>,
    /// The lines that a later one sets again, each with that later one
    again: Vec<(&'static Row, u32, u32)>,
}

/// What a [`Switch`] says of a part of a file.
enum State {
    /// TLS is in use, or nothing says that it is not
    On,
    /// It is not in use, and what there is to report of it
    Off(Option<Off>),
    /// It is in use only when another file switches it on, as a sentence
    NotSet(String),
}

/// A switch, for one file.
struct Own {
    switch: &'static Switch,
    /// The file is the main one of the program
    main: bool,
    /// It holds all settings of the program, and takes in no other file
    whole: bool,
}

impl Own {
    fn of(rel: &str, data: &str) -> Vec<Self> {
        let is_for = |switch: &&Switch| is_one_of(switch.files, rel);
        // Whatever its name is, a file in a folder like `zabbix_agentd.d` is a
        // part that the main file takes in.
        let folder = rel.rsplit(['/', '\\', '!']).nth(1).unwrap_or("");
        let own = SWITCHES.iter().filter(is_for).map(|switch| {
            let main = is_one_of(switch.main, rel) && !folder.ends_with(".d");
            let takes_another = || {
                lines(data)
                    .map(|(_, line)| setting(line))
                    .any(|(name, file)| {
                        let is_word = |word: &&str| name.eq_ignore_ascii_case(word);
                        switch.include.iter().any(is_word) && !file.is_empty()
                    })
            };
            Self {
                switch,
                main,
                whole: main && (switch.include.is_empty() || !takes_another()),
            }
        });
        own.collect()
    }

    /// The settings that have to be looked for.
    fn asks(&self) -> impl Iterator<Item = &'static str> {
        let place: [Option<&'static str>; 2] = match self.switch.place {
            Place::Server(setting, _) => [Some(setting), None],
            Place::ServerIf(first, second) => [Some(first), Some(second)],
            Place::Client | Place::Both => [None, None],
        };
        let place = place.into_iter().flatten();
        self.switch.names.iter().copied().chain(place)
    }

    fn state(&self, part: &Part<'_>) -> State {
        let switch = self.switch;
        let mut said: Vec<(u32, String, &str)> = Vec::new();
        let mut unset: Vec<&str> = Vec::new();
        for name in switch.names {
            let Some((line, value)) = part.set(name) else {
                unset.push(name);
                continue;
            };
            // `TLSAccept` of Zabbix is a list.
            let mut words = value
                .split(',')
                .map(|word| switch.leaves_off(name, word.trim()));
            let first = words.next().flatten();
            let Some(why) = first.filter(|_| words.all(|word| word.is_some())) else {
                return State::On;
            };
            said.push((line, why, value));
        }
        let (are, them) = if unset.len() == 1 {
            ("is", "it")
        } else {
            ("are", "them")
        };
        let not_set = format!("{} {are} not set", unset.join(" and "));
        if !unset.is_empty() && !switch.by_default {
            return State::On;
        }
        if !unset.is_empty() && !self.whole {
            return State::NotSet(format!(
                "{not_set} here, and without {them} TLS is not used. Another file of the same \
                 program can set {them}"
            ));
        }
        let product = switch.sides.first().copied().unwrap_or("");
        let rows = part.in_order().into_iter();
        let lines: BTreeSet<u32> = rows
            .filter(|(row, _, _)| switch.sides.contains(&row.0))
            .map(|(_, line, _)| line)
            .collect();
        said.sort_unstable();
        let mut off = if let Some(((line, why, value), before)) = said.split_last() {
            let reach = self.reach(part, value);
            if reach == Reach::Part && lines.is_empty() {
                return State::Off(None);
            }
            let mut words: Vec<String> = Vec::new();
            words.extend((!unset.is_empty()).then_some(not_set));
            for (line, why, _) in before {
                words.push(format!("{why}, line {line}"));
            }
            words.push(why.clone());
            Off::new(product, *line, &words.join(", and "), reach)
        } else {
            let Some(first) = lines.first() else {
                return State::Off(None);
            };
            Off::by_default(product, *first, &not_set)
        };
        off.context.clone_from(&part.place);
        off.lines = lines;
        State::Off(Some(off))
    }

    /// How far a word reaches that switches TLS off.
    fn reach(&self, part: &Part<'_>, word: &str) -> Reach {
        match self.switch.place {
            _ if !self.main => Reach::Part,
            Place::Client => Reach::Part,
            Place::Both => Reach::Server(None),
            Place::ServerIf(setting, _)
                if !part.set(setting).is_some_and(|(_, word)| ast_true(word)) =>
            {
                Reach::Part
            }
            Place::ServerIf(_, setting) => match part.set(setting) {
                Some((_, place)) if only_here(place) => Reach::Here,
                _ => Reach::Server(None),
            },
            Place::Server(_, _) if word == SOCKET => Reach::Here,
            Place::Server(setting, here) => match part.set(setting) {
                Some((_, place)) if only_here(place) => Reach::Here,
                None if here => Reach::Server(Some(setting)),
                _ => Reach::Server(None),
            },
        }
    }
}

/// The number of the line at places of a text that go up.
struct LineCount<'a> {
    data: &'a str,
    at: usize,
    line: u32,
}

impl<'a> LineCount<'a> {
    fn new(data: &'a str) -> Self {
        Self {
            data,
            at: 0,
            line: 1,
        }
    }

    fn at(&mut self, at: usize) -> u32 {
        let between = self.data.get(self.at..at).unwrap_or("");
        let more = between.bytes().filter(|b| *b == b'\n').count();
        self.line = self
            .line
            .saturating_add(u32::try_from(more).unwrap_or(u32::MAX));
        self.at = self.at.max(at);
        self.line
    }
}

impl<'a> Part<'a> {
    /// Take a setting. The last line for it counts, unless this one goes on
    /// with the one before, as the next item of a list does.
    fn take(&mut self, row: &'static Row, line: u32, value: &'a str, goes_on: bool) {
        let (side, name, _) = *row;
        let adds_up = (side, name) == (PJSIP, "cipher");
        let (_, set) = self.rows.entry(name).or_insert_with(|| (row, Vec::new()));
        if !goes_on && !adds_up {
            if let Some((before, _)) = set.first() {
                if self.again.len() < MOST_NAMED {
                    self.again.push((row, *before, line));
                }
            }
            set.clear();
        }
        // A name without a value sets nothing.
        if !value.is_empty() {
            set.push((line, value));
        }
    }

    /// The settings that count, in the order of the file.
    fn in_order(&self) -> Vec<(&'static Row, u32, &'a str)> {
        let rows = self.rows.values();
        let mut all: Vec<_> = rows
            .flat_map(|(row, set)| set.iter().map(|(line, value)| (*row, *line, *value)))
            .collect();
        if all.iter().any(|(row, ..)| row.0 == ASTERISK_CLIENT) {
            let ciphers = self.rows.get(CIPHERS_OF_ASTERISK_AS_CLIENT.1);
            let ciphers = ciphers.into_iter().flat_map(|(_, set)| set);
            all.extend(
                ciphers.map(|(line, value)| (&CIPHERS_OF_ASTERISK_AS_CLIENT, *line, *value)),
            );
        }
        all.sort_by_key(|(_, line, _)| *line);
        all
    }

    /// The last line of a setting that says whether TLS is used, and where.
    /// A name without a value sets nothing.
    fn set(&self, name: &str) -> Option<(u32, &'a str)> {
        let set = self.said.get(name).copied();
        set.filter(|(_, value)| !value.is_empty())
    }

    fn emit(self, switches: &[Own], rel: &str, out: &mut Found) {
        let mut unused: Vec<&str> = Vec::new();
        let mut not_set: BTreeMap<&str, String> = BTreeMap::new();
        for own in switches {
            let sides = own.switch.sides.iter();
            match own.state(&self) {
                State::On => {}
                State::Off(off) => {
                    unused.extend(sides);
                    if let Some(off) = off {
                        off.emit(rel, Basis::Read, out);
                    }
                }
                State::NotSet(text) => not_set.extend(sides.map(|side| (*side, text.clone()))),
            }
        }
        let mut sides: BTreeMap<&'static str, (Policy, BTreeMap<Version, bool>)> = BTreeMap::new();
        for (row, line, value) in self.in_order() {
            let (side, _, says) = *row;
            if unused.contains(&side) {
                continue;
            }
            if says == Says::Fingerprint {
                fingerprint(side, line, value, rel, out);
                continue;
            }
            let (policy, words) = sides
                .entry(side)
                .or_insert_with(|| (Policy::new(side, &self.place, line), BTreeMap::new()));
            match says {
                Says::Without(version) => {
                    words.insert(version, ast_true(value));
                }
                _ => apply(policy, side, line, says, value),
            }
        }
        for (side, (mut policy, words)) in sides {
            // `conf__parse_string` of Mosquitto: "Duplicate %s value".
            let what = match side {
                MOSQUITTO | MOSQUITTO_BRIDGE => "the program takes only one",
                _ => "the last one counts",
            };
            for (row, before, line) in self.again.iter().filter(|(row, _, _)| row.0 == side) {
                policy.not_counted(format!(
                    "line {before} ({}): line {line} sets it again, and {what}",
                    row.1
                ));
            }
            versions_of_asterisk(&mut policy, words, rel);
            if !policy.has_something() {
                continue;
            }
            if let Some(text) = not_set.remove(side) {
                policy.note(NOT_SET, text);
            }
            policy.emit(rel, out);
        }
    }
}

/// The versions of a server of Asterisk by its words `tlsdisablev1` and the
/// like, each with whether it says yes. TLS 1.0 and later are on without them,
/// but for the web server: "Disable TLSv1 support - if not set this defaults
/// to "yes"" (`http.conf.sample`). Where the file has none of these words, what
/// it leaves to the program is not said here.
fn versions_of_asterisk(policy: &mut Policy, mut words: BTreeMap<Version, bool>, rel: &str) {
    if words.is_empty() {
        return;
    }
    if is_one_of(&["http*.conf"], rel) {
        words.entry(Version::Tls10).or_insert(true);
    }
    let without: Vec<Version> = words
        .into_iter()
        .filter_map(|(version, is_off)| is_off.then_some(version))
        .collect();
    if without.is_empty() {
        policy.at_least(Version::Tls10);
        return;
    }
    let labels: Vec<&str> = without.iter().map(|version| version.label()).collect();
    policy.note("tls.versions.off", labels.join(", "));
    for version in without {
        policy.without(version);
    }
}

/// The hash for the fingerprint of the certificate in the description of a
/// call: "valid options are sha-1 and sha-256" (`sip.conf.sample`).
fn fingerprint(label: &'static str, line: u32, value: &str, rel: &str, out: &mut Found) {
    let mut setting = Setting::new(label, ProtocolType::Dtls, line);
    match value.to_ascii_lowercase().as_str() {
        "sha-1" => setting.algorithm(line, "fingerprint", HashAlg::Sha1.spec()),
        "sha-256" => setting.algorithm(line, "fingerprint", HashAlg::Sha256.spec()),
        _ => setting.unknown("algorithm.notRecognised"),
    }
    setting.emit(rel, out);
}

/// A file of Asterisk with blanks in place of its comments, and whether the
/// last one has an end. A semicolon begins one, but for one behind a
/// backslash. One that begins with `;--` ends with `--;`, over several lines
/// too, and can hold another one (`config_text_file_load` in `config.c`).
fn without_comments_of_asterisk(data: &str) -> (String, bool) {
    let bytes = data.as_bytes();
    let is = |at: usize, sign: u8| bytes.get(at) == Some(&sign);
    let mut out = String::with_capacity(data.len());
    let mut depth = 0usize;
    let mut to_the_end = false;
    // Where the comment begins: its own signs do not end it.
    let mut since = 0;
    for (at, sign) in data.char_indices() {
        if sign == '\n' {
            to_the_end = false;
            out.push(sign);
            continue;
        }
        let mut ends = false;
        if sign == ';' && !to_the_end && !(at > 0 && is(at - 1, b'\\')) {
            if is(at + 1, b'-') && is(at + 2, b'-') && !is(at + 3, b'-') {
                depth += 1;
                since = at + 3;
            } else if depth > 0 {
                if at >= since + 2 && is(at - 1, b'-') && is(at - 2, b'-') {
                    depth -= 1;
                    ends = true;
                }
            } else {
                to_the_end = true;
            }
        }
        if depth > 0 || to_the_end || ends {
            out.push(' ');
        } else {
            out.push(sign);
        }
    }
    (out, depth == 0)
}

/// What a line of settings says, without a comment behind it.
pub(super) fn setting(line: &str) -> (&str, &str) {
    let end = [" #", " ;", "\t#", "\t;"]
        .iter()
        .filter_map(|mark| line.find(mark))
        .min()
        .unwrap_or(line.len());
    let line = line.get(..end).unwrap_or(line).trim_end();
    let at = line
        .find(|c: char| c == '=' || c.is_ascii_whitespace())
        .unwrap_or(line.len());
    let (name, rest) = line.split_at_checked(at).unwrap_or((line, ""));
    let rest = rest.trim_start();
    let rest = rest.strip_prefix('=').unwrap_or(rest);
    let rest = rest.strip_prefix('>').unwrap_or(rest);
    (name, trim(rest))
}

/// `place` is the path with the folders above the start of the scan.
fn by_line(program: &'static Program, data: &str, (rel, place): (&str, &str), out: &mut Found) {
    let is_asterisk = program
        .rows
        .iter()
        .any(|(side, _, _)| matches!(*side, ASTERISK | PJSIP));
    let data = if is_asterisk {
        let (data, whole) = without_comments_of_asterisk(data);
        out.partly_read |= !whole;
        Cow::Owned(data)
    } else {
        Cow::Borrowed(data)
    };
    let data: &str = &data;
    let switches = Own::of(place, data);
    let asked: Vec<&'static str> = switches.iter().flat_map(Own::asks).collect();
    // Sections with one name are one section.
    let is_one = program.rows.iter().any(|(side, _, _)| *side == GRAFANA);
    // What stands outside of the parts, and then each part that has a setting.
    let mut parts: Vec<Part<'_>> = vec![Part::default()];
    let mut names: HashMap<String, usize> = HashMap::new();
    // The one around this line, once it has a setting: its place among them,
    // its name, the word that starts it and the line.
    let mut at = Some(0);
    let mut head = (String::new(), "", 0);
    // `[name](+)` of Asterisk goes on with the first section of that name.
    let mut goes_on = false;
    // The words that end the part around this line.
    let mut end: Option<&str> = None;
    for (n, line) in lines(data) {
        if line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        let starts = |(start, _): &&(&str, &str)| lower.starts_with(start);
        if let Some((start, ends)) = program.parts.iter().find(starts) {
            let name = lower.split_inclusive(']').next().unwrap_or(&lower);
            goes_on = is_asterisk
                && line
                    .get(name.len()..)
                    .and_then(|rest| rest.trim_start().strip_prefix('('))
                    .is_some_and(|rest| rest.split([',', ')']).any(|word| word.trim() == "+"));
            head = (name.to_string(), start, n);
            (end, at) = (Some(*ends), None);
            continue;
        }
        if end.is_some_and(|end| !end.is_empty() && lower.starts_with(end)) {
            (end, at) = (None, Some(0));
            continue;
        }
        if program.only_in_parts && end.is_none() {
            continue;
        }
        let (name, value) = setting(line);
        // The files of Grafana may have a colon in place of the equal sign.
        let mut name = name.trim_end_matches(':').to_ascii_lowercase();
        // The older names of the same settings (`ast_tls_read_conf`).
        if is_asterisk && matches!(name.as_str(), "sslenable" | "sslcipher" | "sslclientmethod") {
            name.replace_range(..3, "tls");
        }
        let asked = asked.iter().find(|asked| asked.eq_ignore_ascii_case(&name));
        let row = program.rows.iter().find(|(_, key, _)| *key == name);
        if asked.is_none() && row.is_none() {
            continue;
        }
        let known = at.or_else(|| names.get(&head.0).copied().filter(|_| is_one || goes_on));
        let place = known.unwrap_or(parts.len());
        if known.is_none() {
            if parts.len() > MAX_PARTS {
                out.partly_read = true;
                break;
            }
            let (_, start, first) = head;
            let word = match start.trim_matches(['[', '<', ':', ' ']) {
                "" => "section",
                word if word.ends_with(']') => start,
                word => word,
            };
            parts.push(Part {
                place: format!("{word}, line {first}"),
                ..Part::default()
            });
            names.entry(head.0.clone()).or_insert(place);
        }
        at = Some(place);
        let Some(part) = parts.get_mut(place) else {
            continue;
        };
        if let Some(asked) = asked {
            part.said.insert(asked, (n, value));
        }
        // `ast_tls_read_conf` passes over every other word, and what an
        // earlier line says stands.
        if name == "tlsclientmethod"
            && !["tlsv1", "sslv3", "sslv2"]
                .iter()
                .any(|known| value.eq_ignore_ascii_case(known))
        {
            continue;
        }
        if let Some(row) = row {
            part.take(row, n, value, false);
        }
    }
    for part in parts {
        part.emit(&switches, rel, out);
    }
}

/// Whether the name that a section of Git has in quotes is an address: a
/// scheme with `://` behind it (`url_normalize` in `urlmatch.c`). A section
/// with any other name is for no server.
fn is_an_address(name: &str) -> bool {
    let is_a_sign = |c: char| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-');
    name.split_once("://").is_some_and(|(scheme, _)| {
        scheme.starts_with(|c: char| c.is_ascii_alphabetic()) && scheme.chars().all(is_a_sign)
    })
}

/// Of all sections only `http` has settings for TLS: for every server, or for
/// the address that it has in quotes. Sections with one name are one section.
fn git(program: &'static Program, data: &str, rel: &str, out: &mut Found) {
    let (settings, whole) = gitconf::settings(data);
    out.partly_read |= !whole;
    let mut parts: Vec<Part<'_>> = Vec::new();
    let mut places: HashMap<Option<&str>, usize> = HashMap::new();
    for setting in settings.iter().filter(|setting| setting.section == "http") {
        let address = setting.own.as_deref();
        let row = program.rows.iter().find(|(_, key, _)| *key == setting.name);
        let Some(row) = row.filter(|_| address.is_none_or(is_an_address)) else {
            continue;
        };
        // "missing value for 'http.sslversion'": Git stops there.
        if setting.bare {
            out.partly_read = true;
            continue;
        }
        let place = places.get(&address).copied().unwrap_or(parts.len());
        if place == parts.len() {
            if place >= MAX_PARTS {
                out.partly_read = true;
                break;
            }
            parts.push(Part {
                place: format!("section, line {}", setting.header),
                ..Part::default()
            });
            places.insert(address, place);
        }
        if let Some(part) = parts.get_mut(place) {
            part.take(row, setting.line, &setting.value, false);
        }
    }
    for part in parts {
        part.emit(&[], rel, out);
    }
}

/// The text of a file of Git without what [`git`] has judged, for the reader
/// that says what was not read: no comment, no setting with an empty value,
/// and not the settings for TLS in `http`, nor in `core`, which has none. In
/// other sections they may be those of another program. Nothing for a file of
/// another program.
pub(in crate::readers) fn git_not_read(rel: &str, data: &str) -> Option<Zeroizing<String>> {
    let program = program(rel).filter(|program| matches!(program.form, Form::Git))?;
    let judged = |setting: &gitconf::Setting| {
        let known = || program.rows.iter().any(|(_, key, _)| *key == setting.name);
        !setting.bare
            && (setting.value.is_empty()
                || (matches!(setting.section.as_str(), "http" | "core") && known()))
    };
    Some(gitconf::without(data, judged))
}

/// The switch below each name of a file in YAML. It is on when it is not set
/// (`IsEnabled` in `tlscommon` of the Beats), but not for the server Kibana.
const ENABLED: &str = "ssl.enabled";
const KIBANA_ITSELF: &str = "server.";

/// The item of a list that each line of a file in YAML stands in, as the line
/// that begins it, or 0. An item that is no map belongs to what is around it.
fn items_around(data: &str) -> Vec<u32> {
    let mut open: Vec<(usize, u32)> = Vec::new();
    let around = |(line, raw): (u32, &str)| {
        let words = raw.trim_start();
        if !words.is_empty() && !words.starts_with('#') {
            let indent = raw.len() - words.len();
            while open.last().is_some_and(|(level, _)| *level >= indent) {
                open.pop();
            }
            if words.trim_end() == "-" || (words.starts_with("- ") && words.contains(':')) {
                open.push((indent, line));
            }
        }
        open.last().map_or(0, |(_, line)| *line)
    };
    (1u32..).zip(data.lines()).map(around).collect()
}

fn yaml(program: &'static Program, data: &str, rel: &str, out: &mut Found) {
    let rows = fields(data, true, out);
    say_what_is_whole(&rows, out);
    let texts: Vec<&str> = data.lines().collect();
    let items = items_around(data);
    // The settings below one name in one item of a list.
    let mut groups: Vec<(&str, Part<'_>)> = Vec::new();
    let mut places: HashMap<(u32, &str), usize> = HashMap::new();
    let mut last: Option<(&str, u32)> = None;
    for (line, path, value) in &rows {
        let above = |key: &str| {
            path.strip_suffix(key)
                .filter(|above| above.is_empty() || above.ends_with('.'))
        };
        let row = program.rows.iter().find(|(_, key, _)| above(key).is_some());
        let Some(above) = above(row.map_or(ENABLED, |row| row.1)) else {
            last = None;
            continue;
        };
        // The next item of a list belongs to the line before, but the name in
        // a line between them sets it again.
        let index = usize::try_from(*line).unwrap_or(0).saturating_sub(1);
        let name = path.rsplit('.').next().unwrap_or(path);
        let is_named = |before: u32| {
            let from = usize::try_from(before).unwrap_or(0);
            let between = texts.get(from..=index).unwrap_or(&[]).iter();
            let mut settings = between.filter(|text| !text.trim_start().starts_with('#'));
            settings.any(|text| text.to_ascii_lowercase().contains(name))
        };
        let goes_on = last.is_some_and(|(before, at)| before == path && !is_named(at));
        last = Some((path, *line));
        let place = (items.get(index).copied().unwrap_or(0), above);
        let at = match places.get(&place) {
            Some(at) => *at,
            None if groups.len() >= MAX_PARTS => {
                out.partly_read = true;
                break;
            }
            None => {
                let part = Part {
                    place: format!("settings from line {line}"),
                    ..Part::default()
                };
                groups.push((above, part));
                places.insert(place, groups.len() - 1);
                groups.len() - 1
            }
        };
        let Some((_, part)) = groups.get_mut(at) else {
            continue;
        };
        match row {
            Some(row) => part.take(row, *line, value, goes_on),
            None => {
                part.said.insert(ENABLED, (*line, value));
            }
        }
    }
    let host = rows.iter().rev().find(|(_, path, _)| path == "server.host");
    for (above, part) in groups {
        let is_server = above == KIBANA_ITSELF && program.rows.iter().any(|row| row.0 == KIBANA);
        let set = part.said.get(ENABLED).copied();
        if !set.map_or(is_server, |(_, value)| off(value)) {
            part.emit(&[], rel, out);
            continue;
        }
        let mut sides: BTreeMap<&'static str, BTreeSet<u32>> = BTreeMap::new();
        if is_server && set.is_some() {
            sides.insert(KIBANA, BTreeSet::new());
        }
        for (row, line, _) in part.in_order() {
            sides.entry(row.0).or_default().insert(line);
        }
        for (side, lines) in sides {
            let first = lines.first().copied().unwrap_or(0);
            let mut off = match set {
                Some((line, _)) if is_server => {
                    let reach = match host {
                        Some((_, _, host)) if only_here(host) => Reach::Here,
                        Some(_) => Reach::Server(None),
                        None => Reach::Server(Some("server.host")),
                    };
                    Off::new(side, line, "server.ssl.enabled: false", reach)
                }
                Some((line, _)) => Off::new(side, line, "ssl.enabled: false", Reach::Part),
                None => Off::by_default(side, first, "server.ssl.enabled is not set"),
            };
            off.lines = lines;
            off.emit(rel, Basis::Read, out);
        }
    }
}

fn apply(policy: &mut Policy, product: &'static str, line: u32, says: Says, value: &str) {
    if value.is_empty() {
        return;
    }
    let one = |policy: &mut Policy, set: fn(&mut Policy, Version)| match Version::parse(value) {
        Some(version) => set(policy, version),
        // Words that leave the version to the library (`default` and `sslv23`
        // of Asterisk).
        None if matches!(
            value.to_ascii_lowercase().as_str(),
            "default" | "unspecified" | "sslv23" | "auto"
        ) => {}
        None => policy.note("tls.versions.notRecognised", UNKNOWN),
    };
    match says {
        Says::Versions => {
            let of_libtls = matches!(product, PGB_CLIENTS | PGB_SERVERS);
            versions(policy, value, of_libtls);
        }
        // `setting.go` refuses `TLS1.0` and `TLS1.1`, and the server does not
        // start.
        Says::Lowest if product == GRAFANA && Version::parse(value) < Some(Version::Tls12) => {
            policy.note("tls.versions.notRecognised", UNKNOWN);
            policy.note(
                "tls.versions.note",
                "Grafana takes only TLS1.2 and TLS1.3 here, and does not start with another value",
            );
        }
        // `http.c` compares the words as they are, capital letters too.
        Says::LowestOrOnly(_) if product == GIT && !VERSIONS_OF_GIT.contains(&value) => {
            policy.note("tls.versions.notRecognised", UNKNOWN);
            policy.note(
                "tls.versions.note",
                "Git takes only sslv2, sslv3, tlsv1, tlsv1.0, tlsv1.1, tlsv1.2 and tlsv1.3 here, in \
                 small letters, and with any other word it leaves the version to libcurl",
            );
        }
        Says::Lowest => one(policy, Policy::at_least),
        Says::Highest => one(policy, Policy::at_most),
        Says::Only => {
            one(policy, Policy::version);
            // `tcptls.c`: `TLS_client_method()` whatever the word says.
            if product == ASTERISK_CLIENT && value.eq_ignore_ascii_case("tlsv1") {
                policy.note(
                    "tls.versions.note",
                    "Asterisk built with OpenSSL 1.1.0 or later passes over this word, and takes \
                     every version of the library",
                );
            }
        }
        Says::LowestOrOnly(old) => match Version::parse(value) {
            // curl never knew an "or later" for these two.
            Some(version) if version < Version::Tls10 => policy.version(version),
            Some(version) => {
                policy.at_least(version);
                policy.note(
                    "tls.versions.note",
                    format!("with {old} this is the only version, and not the lowest one"),
                );
            }
            None => policy.note("tls.versions.notRecognised", UNKNOWN),
        },
        Says::Without(_) | Says::Fingerprint => {}
        Says::Ciphers => match (product, value.to_ascii_lowercase().as_str()) {
            // Words of PgBouncer: the first ones leave the list to OpenSSL.
            (PGB_CLIENTS | PGB_SERVERS, "default" | "secure" | "fast" | "normal") => {}
            (PGB_CLIENTS | PGB_SERVERS, "all") => policy.cipher_list(line, "ALL:!aNULL:!eNULL"),
            (PJSIP | ASTERISK | MEDIA, _) => {
                directory::ciphers(policy, line, &value.replace([',', ' '], ":"));
            }
            _ => directory::ciphers(policy, line, value),
        },
        Says::Suites13 => policy.suites13(line, value),
        Says::Suites => {
            for name in items(value) {
                policy.suite(line, &suite_of_go(name));
            }
        }
        Says::Groups => {
            let names: Vec<&str> = items(value)
                .filter(|name| !matches!(name.to_ascii_lowercase().as_str(), "auto" | "none"))
                .collect();
            if !names.is_empty() {
                policy.groups(line, &names.join(":"));
            }
        }
    }
}

/// A list of versions. PgBouncer has the words of libtls for several at once.
fn versions(policy: &mut Policy, value: &str, of_libtls: bool) {
    const ALL: [Version; 4] = [
        Version::Tls10,
        Version::Tls11,
        Version::Tls12,
        Version::Tls13,
    ];
    let mut first = true;
    for word in items(value) {
        let (minus, name) = match word.strip_prefix('!') {
            Some(name) => (true, name),
            None => (false, word),
        };
        // A list that starts with one taken away starts with all of them.
        if minus && of_libtls && first {
            for version in ALL {
                policy.version(version);
            }
        }
        first = false;
        let named: &[Version] = match name.to_ascii_lowercase().as_str() {
            // `tlsv1` stands for every version of TLS 1 (`tls_config.c`).
            "all" | "legacy" | "tlsv1" if of_libtls => &ALL,
            "secure" | "default" if of_libtls => &[Version::Tls12, Version::Tls13],
            _ => match Version::parse(name) {
                Some(Version::Ssl3) => &[Version::Ssl3],
                Some(Version::Tls10) => &[Version::Tls10],
                Some(Version::Tls11) => &[Version::Tls11],
                Some(Version::Tls12) => &[Version::Tls12],
                Some(Version::Tls13) => &[Version::Tls13],
                _ => {
                    policy.note("tls.versions.notRecognised", UNKNOWN);
                    &[]
                }
            },
        };
        for version in named {
            if minus {
                policy.without(*version);
            } else {
                policy.version(*version);
            }
        }
    }
}

/// The Beats write the suites of Go in a way of their own:
/// `ECDHE-RSA-AES-128-CBC-SHA` for `TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA`. Any
/// other name stays as it is.
fn suite_of_go(name: &str) -> String {
    let upper = name.to_ascii_uppercase();
    if let Some(rest) = upper.strip_prefix("TLS-") {
        return format!("TLS_{}", rest.replace('-', "_"));
    }
    let Some((exchange, rest)) = ["ECDHE-ECDSA-", "ECDHE-RSA-", "RSA-"]
        .iter()
        .find_map(|start| Some((*start, upper.strip_prefix(start)?)))
    else {
        return name.to_string();
    };
    let cipher = match rest {
        "3DES-CBC3-SHA" => "3DES_EDE_CBC_SHA".to_string(),
        // The page writes the last number once wrong.
        "CHACHA20-POLY1305" | "CHACHA20-POLY1205" => "CHACHA20_POLY1305_SHA256".to_string(),
        _ if rest.starts_with("AES-") || rest.starts_with("RC4-") => rest.replace('-', "_"),
        _ => return name.to_string(),
    };
    let exchange = exchange.trim_end_matches('-').replace('-', "_");
    format!("TLS_{exchange}_WITH_{cipher}")
}

/// The settings of rsyslog whose text goes to the TLS library.
const HANDED_ON: [&str; 3] = [
    "gnutlsPriorityString",
    "tls.priorityString",
    "tls.tlscfgcmd",
];

/// The settings beside them that say whether that text is used.
const MODE: &str = "StreamDriver.Mode";
const MODE_OF_OMFWD: &str = "StreamDriverMode";
/// The driver by its two names, the one of `omfwd` first
const DRIVERS: [&str; 2] = ["StreamDriver", "StreamDriver.Name"];
/// With the value `strict` a driver that can do TLS has the mode 1 where no
/// mode is set (manual, `StreamDriver.Mode` of `imtcp`).
const DEFAULTS: &str = "compatibility.defaults.secure";
const RELP_TLS: &str = "tls";
const ENABLED_OF_RSYSLOG: &str = "config.enabled";

/// The words that open brackets with settings in `lexer.l` of rsyslog.
const OBJECTS: [&str; 16] = [
    "action",
    "constant",
    "dyn_stats",
    "global",
    "include",
    "input",
    "lookup_table",
    "main_queue",
    "module",
    "parser",
    "percentile_stats",
    "property",
    "ratelimit",
    "ruleset",
    "template",
    "timezone",
];

/// A setting of rsyslog. A value that no quotes stand around, or that is a
/// command or a variable of the system (backquotes), is not known. Neither is
/// one in apostrophes, which rsyslog refuses there.
struct Said<'a> {
    name: &'static str,
    line: u32,
    value: Option<&'a str>,
}

/// The settings that count here from one pair of brackets, `action(...)`. A
/// setting outside of all brackets stands alone, and has no word.
struct Brackets<'a> {
    word: &'static str,
    line: u32,
    said: Vec<Said<'a>>,
}

impl<'a> Brackets<'a> {
    /// Of two settings with one name the last one counts: `grammar.y` puts
    /// each in front of the list, and `nvlstFindNameCStr` takes the first.
    fn last(&self, name: &str) -> Option<&Said<'a>> {
        self.said.iter().rev().find(|said| said.name == name)
    }

    /// `StreamDriverMode` is another name for `omfwd` alone, which looks at
    /// `StreamDriver.Mode` after it.
    fn mode(&self) -> Option<&Said<'a>> {
        self.last(MODE).or_else(|| self.last(MODE_OF_OMFWD))
    }

    /// The setting that switches the whole object off: every word but `on`.
    fn disabled(&self) -> Option<&Said<'a>> {
        self.last(ENABLED_OF_RSYSLOG)
            .filter(|said| said.value.is_some_and(|value| value != "on"))
    }

    /// The line that switches TLS on. "Mode 0 is plain TCP", and the name of a
    /// driver "does not activate TLS by itself" (`omfwd` in the manual).
    /// The driver `ptcp` has the mode 0 alone (`SetMode` in `nsd_ptcp.c`).
    fn with_tls(&self, strict: bool) -> Option<u32> {
        let driver = DRIVERS.iter().find_map(|name| self.last(name));
        let is_plain = driver.is_some_and(|said| said.value == Some("ptcp"));
        let by_mode = self
            .mode()
            .filter(|said| !is_plain && said.value.is_some_and(|mode| !is_zero(mode)));
        let by_default = driver.filter(|said| {
            strict
                && self.mode().is_none()
                && matches!(said.value, Some("gtls" | "ossl" | "mbedtls"))
        });
        let of_relp = || self.last(RELP_TLS).filter(|said| said.value == Some("on"));
        let on = by_mode.or(by_default).or_else(of_relp)?;
        self.disabled().is_none().then_some(on.line)
    }

    /// Whether this is an input with TLS that has no text of its own for the
    /// library, and so takes the one of the module.
    fn takes_that_of_the_module(&self) -> bool {
        let mode = self.mode().and_then(|said| said.value);
        self.word == "input"
            && self.disabled().is_none()
            && mode.is_some_and(|mode| !is_zero(mode))
            && self.last("gnutlsPriorityString").is_none()
    }
}

fn is_zero(value: &str) -> bool {
    value.trim().parse::<u64>() == Ok(0)
}

/// The end of a line of rsyslog, which goes on behind a backslash
/// (`readConfFile`).
fn end_of_line(rest: &str) -> usize {
    let mut end = 0;
    for line in rest.split_inclusive('\n') {
        end += line.len();
        if !line.trim_end().ends_with('\\') {
            return end - usize::from(line.ends_with('\n'));
        }
    }
    end
}

/// The text in the quotes that `rest` begins with, if they have an end.
fn in_quotes(rest: &str) -> Option<&str> {
    let mut signs = rest.char_indices();
    let (_, mark) = signs.next()?;
    while let Some((at, sign)) = signs.next() {
        match sign {
            '\\' => _ = signs.next(),
            _ if sign == mark => return rest.get(mark.len_utf8()..at),
            _ => {}
        }
    }
    None
}

/// The settings of rsyslog that count here, read by the rules of its
/// `lexer.l`: `#` begins a comment to the end of the line, `/*` one up to `*/`,
/// and neither does it in quotes, which can go over several lines. A line that
/// starts with a dollar sign is one setting to its end, and
/// `$IncludeConfig /etc/rsyslog.d/*.conf` opens no comment. The second value
/// says whether the file could be read to its end.
fn brackets(data: &str) -> (Vec<Brackets<'_>>, bool) {
    let mut all: Vec<Brackets<'_>> = Vec::new();
    let mut whole = true;
    let mut count = LineCount::new(data);
    let mut inside: Option<Brackets<'_>> = None;
    // The last name, and whether an equal sign stands behind it.
    let mut name: Option<(usize, &str, bool)> = None;
    let mut before = '\n';
    let mut at = 0;
    while let Some(rest) = data.get(at..).filter(|rest| !rest.is_empty()) {
        if all.len() > MAX_PARTS {
            return (all, false);
        }
        let sign = rest.chars().next().unwrap_or(' ');
        let is_word = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.');
        let mut length = sign.len_utf8();
        let was = std::mem::replace(&mut before, sign);
        match sign {
            '#' => length = end_of_line(rest),
            '/' if rest.starts_with("/*") => {
                // `/*/` opens a comment and does not end it.
                let Some(end) = rest.get(2..).and_then(|rest| rest.find("*/")) else {
                    whole = false;
                    break;
                };
                length = end + 4;
            }
            // The path of a file, which can have a star.
            '/' if inside.is_none() && (was.is_whitespace() || was == '-') => {
                length = rest.find(char::is_whitespace).unwrap_or(rest.len());
            }
            '$' if inside.is_none() && was == '\n' => length = end_of_line(rest),
            '\n' => {}
            // What stands before the first word of a line leaves it the first.
            _ if sign.is_whitespace() => {
                if was == '\n' {
                    before = was;
                }
            }
            '=' => {
                name = name
                    .filter(|name| !name.2)
                    .map(|name| (name.0, name.1, true))
            }
            '"' | '\'' | '`' => {
                let named = name.take().filter(|name| name.2);
                let must_end = inside.is_some() || named.is_some();
                // Outside of brackets a text without a name ends with its line,
                // and an apostrophe can stand alone.
                let line = rest.split('\n').next().unwrap_or("");
                let value = in_quotes(if must_end { rest } else { line });
                if value.is_none() && must_end {
                    whole = false;
                    break;
                }
                length = value.map_or(length, |text| text.len() + 2);
                if let Some((_, named, _)) = named {
                    let line = count.at(at);
                    // `lexer.l` knows no apostrophe around a value.
                    let value = value.filter(|_| sign == '"');
                    keep(&mut inside, &mut all, named, line, value);
                }
            }
            ')' => {
                name = None;
                all.extend(inside.take().filter(|inside| !inside.said.is_empty()));
            }
            '(' => {
                let word = name
                    .take()
                    .filter(|name| !name.2)
                    .and_then(|(at, word, _)| {
                        let word = OBJECTS.iter().find(|w| w.eq_ignore_ascii_case(word))?;
                        Some((at, *word))
                    });
                if let Some((start, word)) = word {
                    // The brackets before these have no end.
                    whole &= inside.is_none();
                    all.extend(inside.take().filter(|inside| !inside.said.is_empty()));
                    inside = Some(Brackets {
                        word,
                        line: count.at(start),
                        said: Vec::new(),
                    });
                }
            }
            _ => {
                let word = rest.split(|c| !is_word(c)).next().unwrap_or("");
                length = length.max(word.len());
                match name.take().filter(|name| name.2) {
                    // A value without quotes, or a list
                    Some((_, named, _)) => {
                        let line = count.at(at);
                        keep(&mut inside, &mut all, named, line, None);
                    }
                    None if !word.is_empty() => name = Some((at, word, false)),
                    None => {}
                }
            }
        }
        at += length;
    }
    whole &= inside.is_none();
    all.extend(inside.filter(|inside| !inside.said.is_empty()));
    (all, whole)
}

/// Keep a setting whose name is known here.
fn keep<'a>(
    inside: &mut Option<Brackets<'a>>,
    all: &mut Vec<Brackets<'a>>,
    name: &str,
    line: u32,
    value: Option<&'a str>,
) {
    let switches = [MODE, MODE_OF_OMFWD, RELP_TLS, ENABLED_OF_RSYSLOG, DEFAULTS];
    let mut known = HANDED_ON.into_iter().chain(switches).chain(DRIVERS);
    let Some(name) = known.find(|known| known.eq_ignore_ascii_case(name)) else {
        return;
    };
    let said = Said { name, line, value };
    match inside {
        Some(inside) => inside.said.push(said),
        None if HANDED_ON.contains(&name) => all.push(Brackets {
            word: "",
            line,
            said: vec![said],
        }),
        None => {}
    }
}

/// rsyslog hands a text to the TLS library: a priority text of GnuTLS, or the
/// commands of OpenSSL, one in each line of the text. The text is not used
/// where the same brackets switch it off: with the mode 0 the stream driver
/// sends without encryption, `tls="off"` does the same for RELP, and
/// `config.enabled` takes the whole object out.
///
/// Where TLS is switched on and no text stands beside it, everything is left
/// to the library: the file is listed as one that says no more than that.
fn rsyslog(data: &str, rel: &str, out: &mut Found) {
    let (all, whole) = brackets(data);
    out.partly_read |= !whole;
    // What is switched off is understood, and is not called unread.
    for object in all.iter().filter(|object| object.disabled().is_some()) {
        let last = object.said.iter().map(|said| said.line).max();
        out.off_lines
            .push((object.line, last.unwrap_or(object.line)));
    }
    let replaced = replaced_modes(data);
    out.off_lines
        .extend(replaced.iter().map(|line| (*line, *line)));
    let has_text = |object: &Brackets<'_>| HANDED_ON.iter().any(|name| object.last(name).is_some());
    if !all.iter().any(has_text) {
        let strict = all.iter().any(|object| {
            object.word == "global"
                && object
                    .last(DEFAULTS)
                    .is_some_and(|said| said.value == Some("strict"))
        });
        if let Some(line) = all.iter().find_map(|object| object.with_tls(strict)) {
            let what = unread::USE;
            out.not_understood.get_or_insert(Unread::Names {
                line: u64::from(line),
                what,
            });
        }
    }
    let module_in_use = all.iter().any(Brackets::takes_that_of_the_module);
    for object in &all {
        // The settings that are off, by the one that switches them off
        let mut unused: BTreeMap<(u32, String), BTreeSet<u32>> = BTreeMap::new();
        for name in HANDED_ON {
            let Some(counts) = object.last(name) else {
                continue;
            };
            let switch = if name == "gnutlsPriorityString" {
                object.mode()
            } else {
                object.last(RELP_TLS)
            };
            let is_off = |said: &&Said<'_>| match said.value {
                Some(value) if said.name == RELP_TLS => value == "off",
                Some(value) => is_zero(value) && !(object.word == "module" && module_in_use),
                None => false,
            };
            if let Some(off) = object.disabled().or_else(|| switch.filter(is_off)) {
                let setting = format!("{} = {}", off.name, off.value.unwrap_or(""));
                let lines = unused.entry((off.line, setting)).or_default();
                let same = object.said.iter().filter(|said| said.name == name);
                lines.extend(same.map(|said| said.line));
                continue;
            }
            // Whether it is in use is not known.
            let enabled = object.last(ENABLED_OF_RSYSLOG);
            out.partly_read |= [switch, enabled]
                .iter()
                .flatten()
                .any(|said| said.value.is_none());
            let Some(value) = counts.value else {
                out.partly_read = true;
                continue;
            };
            let mut policy = Policy::new(RSYSLOG, "", counts.line);
            hand_on(&mut policy, value, counts.line);
            for said in object.said.iter().filter(|said| said.name == name) {
                if !std::ptr::eq(said, counts) {
                    policy.not_counted(format!(
                        "line {} ({name}): line {} sets it again, and the last one counts",
                        said.line, counts.line
                    ));
                }
            }
            policy.emit(rel, out);
        }
        for ((line, setting), lines) in unused {
            let mut off = Off::new(RSYSLOG, line, &setting, Reach::Part);
            off.context = format!("{}, line {}", object.word, object.line);
            off.lines = lines;
            off.emit(rel, Basis::Read, out);
        }
    }
}

/// The old lines for the mode that another one replaces before anything uses
/// them: `$ActionSendStreamDriverMode` is for the actions behind it, and
/// `$InputTCPServerStreamDriverMode` for the inputs behind it.
fn replaced_modes(data: &str) -> Vec<u32> {
    let mut replaced = Vec::new();
    let mut open: [Option<u32>; 2] = [None, None];
    for (number, line) in (1u32..).zip(data.lines()) {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let name = line.split_whitespace().next().unwrap_or("");
        let name = name.to_ascii_lowercase();
        let place = match name.as_str() {
            "$actionsendstreamdrivermode" => open.first_mut(),
            "$inputtcpserverstreamdrivermode" => open.last_mut(),
            // A line that starts an input, or that is an action.
            "$inputtcpserverrun" => {
                open = [None, None];
                None
            }
            name if !name.starts_with('$') => {
                open = [None, None];
                None
            }
            _ => None,
        };
        if let Some(place) = place {
            replaced.extend(place.replace(number));
        }
    }
    replaced
}

/// The text for the library. There are two ways to write a new line in it: a
/// real one, or `\n`. A backslash at the end of a line joins the next one to it.
fn hand_on(policy: &mut Policy, text: &str, first: u32) {
    let mut take = |line: &str, n: u32| {
        for command in line.split("\\n").map(str::trim).filter(|c| !c.is_empty()) {
            match command.split_once('=') {
                Some((name, value)) => {
                    if !policy.command(name.trim(), value.trim(), n) {
                        policy.note("tls.command.notRecognised", UNKNOWN);
                    }
                }
                None => directory::ciphers(policy, n, command),
            }
        }
    };
    let mut joined: Option<(u32, String)> = None;
    for (line, n) in text.split('\n').zip(first..) {
        let (start, before) = joined.take().unwrap_or((n, String::new()));
        let next = if before.is_empty() {
            line
        } else {
            line.trim_start()
        };
        match next.trim_end().strip_suffix('\\') {
            Some(part) => joined = Some((start, before + part)),
            None => take(&(before + next), start),
        }
    }
    if let Some((start, rest)) = joined {
        take(&rest, start);
    }
}

/// The versions for Kestrel, in the words of `SslProtocols` of .NET: one word
/// or a list. The file may be written on one line, and .NET passes over the
/// comments in it (`JsonConfigurationFileParser.cs`). One without an end takes
/// the rest of the file with it.
fn kestrel(data: &str, rel: &str, out: &mut Found) {
    let (data, whole) = conftext::without_comments(data, &['"'], &["//"]);
    let data: &str = &data;
    out.partly_read |= !whole;
    let lower = data.to_ascii_lowercase();
    let mut lines = LineCount::new(data);
    for (seen, (at, key)) in lower.match_indices("\"sslprotocols\"").enumerate() {
        if seen >= MAX_PARTS {
            out.partly_read = true;
            return;
        }
        let Some(rest) = data
            .get(at + key.len()..)
            .map(str::trim_start)
            .and_then(|rest| rest.strip_prefix(':'))
            .map(str::trim_start)
        else {
            continue;
        };
        let end = if rest.starts_with('[') {
            rest.find(']')
        } else {
            rest.get(1..).and_then(|r| r.find('"')).map(|end| end + 1)
        };
        let Some(value) = end.and_then(|end| rest.get(..end)) else {
            out.partly_read = true;
            continue;
        };
        let line = lines.at(at);
        let mut policy = Policy::new(KESTREL, "", line);
        for word in items(value) {
            match word.to_ascii_lowercase().as_str() {
                // The system decides.
                "none" => {}
                "tls" => policy.version(Version::Tls10),
                "default" => {
                    policy.version(Version::Ssl3);
                    policy.version(Version::Tls10);
                }
                _ => match Version::parse(word) {
                    Some(version) => policy.version(version),
                    None => policy.note("tls.versions.notRecognised", UNKNOWN),
                },
            }
        }
        if policy.has_something() {
            policy.emit(rel, out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{program, takes, GRAFANA_REDIS, KESTREL, PGB_CLIENTS, PGB_SERVERS};
    use super::{unread, Unread};
    use crate::model::{Asset, Family, Found};
    use crate::readers::network::{at, scan};

    /// The versions of each entry of a product.
    fn versions(found: &Found, product: &str) -> Vec<String> {
        let mut all: Vec<String> = found
            .assets
            .iter()
            .filter(|a| a.properties.get("tls.product").map(String::as_str) == Some(product))
            .filter_map(|a| a.properties.get("tls.versions").cloned())
            .collect();
        all.dedup();
        all
    }

    fn property<'a>(found: &'a Found, name: &str) -> Vec<&'a str> {
        let values = found.assets.iter().filter_map(|a| a.properties.get(name));
        let mut all: Vec<&str> = values.map(String::as_str).collect();
        all.dedup();
        all
    }

    #[test]
    fn a_file_belongs_to_a_program_by_its_name_or_its_folder() {
        for name in [
            "etc/mosquitto/mosquitto.conf",
            "etc/mosquitto/conf.d/tls.conf",
            "etc/zabbix/zabbix_agentd.d/tls.conf",
            "zabbix_agent2.conf.dpkg-dist",
            "C:\\tools\\turnserver.conf",
            "home/a/.gitconfig",
            "repo/.git/config",
            "etc/asterisk/http.conf",
            "etc/rsyslog.d/50-remote.conf",
            "app/appsettings.Production.json",
        ] {
            assert!(takes(name), "{name}");
        }
        for name in [
            "etc/nginx/http.conf",
            "etc/config",
            "etc/ssh/sshd_config",
            "settings.json",
            "docs/mosquitto.md",
        ] {
            assert!(!takes(name), "{name}");
        }
        assert!(program("etc/rsyslog.conf").is_none());
    }

    #[test]
    fn mosquitto_has_settings_for_each_listener_and_for_a_bridge() {
        let text = "# tls_version sslv3\nlistener 8883\ntls_version tlsv1.1\nciphers DES-CBC3-SHA\nlistener 8884\ntls_version tlsv1.3\nciphers_tls1.3 TLS_AES_128_GCM_SHA256\nconnection FILLER\nbridge_tls_version tlsv1.2\nbridge_ciphers AES128-SHA\n";
        let found = scan("mosquitto.conf", text);
        let first = "TLS 1.1, TLS 1.2, TLS 1.3";
        assert_eq!(versions(&found, "Mosquitto"), [first, "TLS 1.3"]);
        assert_eq!(versions(&found, "Mosquitto (bridge)"), ["TLS 1.2"]);
        assert!(at(&found, 4, Family::TripleDes) && at(&found, 7, Family::Aes));
        assert!(at(&found, 10, Family::Aes));
        assert!(property(&found, "tls.versions.note")[0].contains("1.6 and earlier"));
        let places = property(&found, "tls.context");
        assert!(places.contains(&"listener, line 2") && places.contains(&"connection, line 8"));
    }

    #[test]
    fn coturn_turns_versions_on_and_off_with_words() {
        let old = "listening-port=3478\nno-tlsv1\nno-tlsv1_1\ncipher-list=\"AES128-SHA\"\nec-curve-name=prime256v1\n";
        let found = scan("turnserver.conf", old);
        assert_eq!(property(&found, "tls.versions.off"), ["TLS 1.0, TLS 1.1"]);
        assert!(property(&found, "protocol.weakVersion").is_empty());
        assert!(at(&found, 4, Family::Aes) && at(&found, 5, Family::Ecdh));
        // The second word sets the lowest version after the first one.
        let found = scan("turnserver.conf", "tlsv1\ntlsv1_1\n");
        let weak = property(&found, "protocol.weakVersion");
        assert_eq!(weak, ["TLS 1.1 is enabled"]);
    }

    #[test]
    fn a_priority_text_of_gnutls_is_read_where_a_program_takes_one() {
        let text =
            "tls-priorities = \"NORMAL:%SERVER_PRECEDENCE:-VERS-SSL3.0:+VERS-TLS1.0:+3DES-CBC\"\n";
        let found = scan("ocserv.conf", text);
        assert!(at(&found, 1, Family::TripleDes));
        assert_eq!(property(&found, "tls.versions.off"), ["SSL 3.0"]);
        assert_eq!(
            property(&found, "protocol.weakVersion"),
            ["TLS 1.0 is enabled"]
        );
        let text = "TLSConnect=psk\nTLSCipherPSK=NONE:+VERS-TLS1.2:+AES-128-CBC:+SHA1\nTLSCipherCert=EECDH+aRSA+AES128\nTLSCipherAll13=TLS_AES_128_GCM_SHA256\n";
        let found = scan("zabbix_agentd.conf", text);
        assert_eq!(versions(&found, "Zabbix (with shared keys)"), ["TLS 1.2"]);
        assert!(at(&found, 2, Family::Aes) && at(&found, 4, Family::Aes));
    }

    #[test]
    fn pgbouncer_uses_tls_for_its_clients_only_when_it_is_told_to() {
        let text = "[pgbouncer]\nclient_tls_sslmode = require\nclient_tls_protocols = tlsv1.0, tlsv1.2\nclient_tls_ciphers = DES-CBC3-SHA\nserver_tls_protocols = all:!tlsv1.0\nserver_tls_ciphers = fast\n";
        let found = scan("pgbouncer.ini", text);
        assert_eq!(versions(&found, PGB_CLIENTS), ["TLS 1.0, TLS 1.2"]);
        assert_eq!(versions(&found, PGB_SERVERS), ["TLS 1.1, TLS 1.2, TLS 1.3"]);
        assert!(at(&found, 4, Family::TripleDes));
        let text = "client_tls_sslmode = allow\nclient_tls_protocols = !tlsv1.0:!tlsv1.1\n";
        let found = scan("pgbouncer.ini", text);
        assert_eq!(versions(&found, PGB_CLIENTS), ["TLS 1.2, TLS 1.3"]);
        // Without the word there is no TLS, and nothing old is said to be on.
        let found = scan("pgbouncer.ini", "client_tls_protocols = all\n");
        assert_eq!(found.assets.len(), 1);
        assert!(property(&found, "tls.switchedOff")[0].contains("is not set"));
        assert!(property(&found, "protocol.weakVersion").is_empty());
    }

    #[test]
    fn a_name_of_fluentd_counts_only_in_its_part_for_tls() {
        let text = "<source>\n  @type forward\n  version TLS1_1\n  <transport tls>\n    min_version TLS1_1\n    max_version TLSv1_2\n    ciphers DES-CBC3-SHA # FILLER\n  </transport>\n</source>\n<transport tcp>\n  version TLS1_1\n</transport>\n";
        let found = scan("fluent.conf", text);
        assert_eq!(versions(&found, "Fluentd"), ["TLS 1.1, TLS 1.2"]);
        assert!(at(&found, 7, Family::TripleDes));
        assert!(scan("fluent.conf", "version TLS1_1\n").assets.is_empty());
    }

    #[test]
    fn asterisk_names_a_method_and_ciphers_with_commas() {
        let text = "[FILLER]\ntype=transport\nprotocol=tls\nmethod=tlsv1_1\ncipher=DES-CBC3-SHA,AES128-SHA ; FILLER\n[other]\nmethod=sslv23\n;method=sslv3\n";
        let found = scan("pjsip.conf", text);
        assert_eq!(versions(&found, "Asterisk (PJSIP)"), ["TLS 1.1"]);
        assert!(at(&found, 5, Family::TripleDes) && at(&found, 5, Family::Aes));
        let text = "[general]\ntlsenable=yes\ntlscipher=RC4-SHA\ntlsdisablev1=yes\ntlsdisablev11=no\ntlsclientmethod=sslv3\n";
        let found = scan("sip.conf", text);
        assert_eq!(property(&found, "tls.versions.off"), ["TLS 1.0"]);
        assert_eq!(versions(&found, "Asterisk (client)"), ["SSL 3.0"]);
        assert!(at(&found, 3, Family::Rc4));
    }

    /// Each entry for TLS: its product, its line, its versions and what is off.
    fn entries(name: &str, text: &str) -> Vec<(String, u32, String, String)> {
        let found = scan(name, text);
        let get = |a: &crate::model::Asset, name: &str| {
            a.properties.get(name).cloned().unwrap_or_default()
        };
        let mut all: Vec<_> = found
            .assets
            .iter()
            .filter(|a| a.properties.contains_key("tls.product"))
            .map(|a| {
                let line = a.occurrences.first().and_then(|o| o.line).unwrap_or(0);
                let product = get(a, "tls.product");
                let off = get(a, "tls.switchedOff");
                (
                    product,
                    line,
                    a.name.split(' ').take(2).collect::<Vec<_>>().join(" "),
                    off,
                )
            })
            .collect();
        all.sort();
        all
    }

    fn entry(product: &str, line: u32, name: &str, off: &str) -> (String, u32, String, String) {
        (product.into(), line, name.into(), off.into())
    }

    #[test]
    fn each_setting_of_asterisk_is_one_entry() {
        let text = "[a]\ntype=transport\nprotocol=TLS\nmethod=tlsv1_1\ncipher=DES-CBC3-SHA\n[b]\ntype=endpoint\ndtls_cipher=AES128-SHA\ndtls_fingerprint=SHA-1\n";
        let pjsip = [
            entry("Asterisk (PJSIP)", 4, "TLS 1.1", ""),
            entry("Asterisk media (DTLS-SRTP)", 8, "TLS settings:", ""),
        ];
        assert_eq!(entries("pjsip.conf", text), pjsip);
        let found = scan("pjsip.conf", text);
        assert!(at(&found, 5, Family::TripleDes) && at(&found, 9, Family::Sha1));
        let hashes = found.assets.iter();
        let hashes = hashes.filter(|a| a.name == "Asterisk media (DTLS-SRTP)");
        assert_eq!(hashes.count(), 1);
        // The client has its own version, and the ciphers of the server.
        let text = "[general]\ntlsenable=yes\ntlscipher=DES-CBC3-SHA\ntlsclientmethod=tlsv1\n[c]\ndtlscipher=AES128-SHA\ndtlsfingerprint=sha-256\n";
        let sip = [
            entry("Asterisk", 3, "TLS settings:", ""),
            entry("Asterisk (client)", 3, "TLS 1.0", ""),
            entry("Asterisk media (DTLS-SRTP)", 6, "TLS settings:", ""),
        ];
        assert_eq!(entries("sip.conf", text), sip);
        let found = scan("sip.conf", text);
        let source = property(&found, "tls.cipherSuites.source");
        assert_eq!(source, ["named in this file"]);
        assert!(property(&scan("sip.conf", text), "tls.versions.note")[0].contains("1.1.0"));
        // A word that Asterisk does not know changes nothing.
        for (lines, version) in [
            (
                "tlsclientmethod=tlsv1\ntlsclientmethod=tlsv1_2\n",
                Some((3, "TLS 1.0")),
            ),
            (
                "tlsclientmethod=tlsv1_2\nsslclientmethod=SSLv3\n",
                Some((4, "SSL 3.0")),
            ),
            ("tlsclientmethod=tlsv1_2\n", None),
        ] {
            let text = format!("[general]\ntlsenable=yes\n{lines}");
            let client: Vec<_> = version
                .map(|(line, name)| entry("Asterisk (client)", line, name, ""))
                .into_iter()
                .collect();
            assert_eq!(entries("sip.conf", &text), client, "{lines}");
        }
    }

    #[test]
    fn a_server_of_asterisk_never_has_ssl_3() {
        let versions = |name: &str, lines: &str| {
            let found = scan(name, &format!("[general]\ntlsenable=yes\n{lines}"));
            let of = |name| property(&found, name).join("|");
            (of("tls.versions"), of("protocol.weakVersion"))
        };
        let http = "etc/asterisk/http.conf";
        let all = "TLS 1.0, TLS 1.1, TLS 1.2, TLS 1.3";
        let from_11 = (
            "TLS 1.1, TLS 1.2, TLS 1.3".into(),
            "TLS 1.1 is enabled".into(),
        );
        assert_eq!(versions(http, "tlsdisablev1=yes\n"), from_11);
        assert_eq!(versions("sip.conf", "tlsdisablev1=On\n"), from_11);
        // The web server is without TLS 1.0 until its line says no.
        let weak = "TLS 1.0 is enabled|TLS 1.1 is enabled";
        assert_eq!(
            versions(http, "tlsdisablev1=no\n"),
            (all.into(), weak.into())
        );
        let none = ("TLS 1.2, TLS 1.3".into(), String::new());
        assert_eq!(versions(http, "tlsdisablev11=yes\n"), none);
        let sip = (
            "TLS 1.0, TLS 1.2, TLS 1.3".into(),
            "TLS 1.0 is enabled".into(),
        );
        assert_eq!(versions("sip.conf", "tlsdisablev11=yes\n"), sip);
        // The last line counts, and a comment is none.
        let twice = "tlsdisablev1=yes\ntlsdisablev1=no\n";
        assert_eq!(versions("sip.conf", twice), (all.into(), weak.into()));
        for comment in [";tlsdisablev1=yes\n", ";--\ntlsdisablev1=yes\n--;\n"] {
            assert_eq!(versions("sip.conf", comment), Default::default());
        }
        let missing = "no setting for the versions was found in this file";
        let cipher = versions(http, "tlscipher=AES128-SHA\n");
        assert_eq!(cipher, (missing.into(), String::new()));
    }

    #[test]
    fn asterisk_has_tls_only_with_its_switch() {
        let http = "asterisk/http.conf";
        let cipher = "tlscipher=DES-CBC3-SHA\n";
        // Off by its word, by the last of two, by a word that is not one for
        // yes, and without the line.
        for (lines, line, off) in [
            ("tlsenable=no\n", 2, "tlsenable = no, line 2"),
            ("tlsenable=yes\ntlsenable=0\n", 3, "tlsenable = 0, line 3"),
            (";tlsenable=yes\n", 3, "tlsenable is not set"),
            (";-- a\ntlsenable=yes\n--;\n", 5, "tlsenable is not set"),
            ("", 2, "tlsenable is not set"),
        ] {
            for name in [http, "sip.conf", "docker-asterisk-18/conf/manager.conf"] {
                let text = format!("[general]\n{lines}{cipher}");
                let expected = [entry("Asterisk", line, "TLS switched", off)];
                assert_eq!(entries(name, &text), expected, "{name} {text}");
                assert!(!scan(name, &text).assets.iter().any(|a| a.spec().is_some()));
            }
        }
        for word in ["yes", "YES", "True", "1", "on", "y", "yes;FILLER"] {
            let text = format!("[general]\ntlsenable={word}\n{cipher}");
            let on = [entry("Asterisk", 3, "TLS settings:", "")];
            assert_eq!(entries(http, &text), on, "{word}");
            let old = text.replace("tls", "ssl");
            assert_eq!(entries("sip.conf", &old), on, "{word}");
        }
        // Another file can set it.
        let text = format!("[general]\n#include http_custom.conf\n{cipher}");
        assert!(property(&scan(http, &text), "tls.switch.notSet")[0].contains("tlsenable"));
        let part = scan("asterisk/http_custom.conf", cipher);
        assert!(property(&part, "tls.switch.notSet")[0].contains("tlsenable"));
        // The server that is not there at all speaks no clear text.
        let clear = |text: &str| {
            let found = scan(http, text);
            property(&found, "protocol.noEncryption").len()
        };
        assert_eq!(clear(&format!("[general]\ntlsenable=no\n{cipher}")), 0);
        let on = "[general]\nenabled=yes\nbindaddr=0.0.0.0\ntlsenable=no\n";
        assert_eq!(clear(on), 1);
        assert_eq!(clear(&on.replace("0.0.0.0", "127.0.0.1")), 0);
    }

    #[test]
    fn a_transport_of_pjsip_has_tls_only_when_it_says_so() {
        let of = |line: &str| {
            let text = format!("[a]\ntype=transport\n{line}cipher=DES-CBC3-SHA\n");
            entries("pjsip.conf", &text)
        };
        let off = entry(
            "Asterisk (PJSIP)",
            3,
            "TLS switched",
            "protocol = udp, line 3",
        );
        assert_eq!(of("protocol=udp\n"), [off]);
        let on = |line| [entry("Asterisk (PJSIP)", line, "TLS settings:", "")];
        assert_eq!(of("protocol=tls\n"), on(4));
        // A template can say it.
        assert_eq!(of(""), on(3));
    }

    #[test]
    fn a_section_of_asterisk_with_a_plus_goes_on_with_the_first_of_its_name() {
        let of = |second: &str| {
            let text = format!(
                "[general]\ntlsenable=yes\ntlsdisablev11=yes\n[a]\nsecret=b\n{second}\ntlscipher=RC4-SHA\n"
            );
            let found = scan("asterisk/http.conf", &text);
            let off = property(&found, "tls.switchedOff").len();
            (at(&found, 7, Family::Rc4), off)
        };
        // TLS 1.2 and 1.3 of one server, whose cipher is in use.
        assert_eq!(of("[general](+)"), (true, 0));
        assert_eq!(of("[general] (a,+)"), (true, 0));
        // Without the plus it is another section, in which nothing is on.
        assert_eq!(of("[general]"), (false, 1));
        assert_eq!(of("[general](a)"), (false, 1));
        assert_eq!(of("[other](+)"), (false, 1));
    }

    #[test]
    fn a_comment_of_asterisk_over_several_lines_is_no_setting() {
        let of = |text: &str| {
            let (text, whole) = super::without_comments_of_asterisk(text);
            let lines: Vec<String> = text.lines().map(|line| line.trim_end().into()).collect();
            (lines.join("|"), whole)
        };
        assert_eq!(
            of("a;b\nc\\;d ;-- e --; f"),
            ("a|c\\;d           f".into(), true)
        );
        assert_eq!(of("a;-- b\nc ;-- d --; e\n--;f"), ("a||   f".into(), true));
        assert_eq!(of(";--- a\nb"), ("|b".into(), true));
        assert_eq!(of("a\n;-- b\nc\n"), ("a||".into(), false));
        assert_eq!(of("a ;--;\nb"), ("a|".into(), false));
        let open = scan(
            "sip.conf",
            "[general]\n;--\ntlsenable=yes\ntlscipher=RC4-SHA\n",
        );
        assert!(open.assets.is_empty() && open.partly_read);
    }

    #[test]
    fn beats_and_kibana_have_settings_below_each_name() {
        let text = "output.elasticsearch:\n  hosts: [\"https://filler\"]\n  ssl.supported_protocols: [TLSv1.1, TLSv1.2]\n  ssl.cipher_suites: [ECDHE-RSA-3DES-CBC3-SHA, RSA-RC4-128-SHA]\n  ssl.curve_types: [P-256]\noutput.logstash:\n  ssl:\n    supported_protocols:\n      - TLSv1.2\n      - TLSv1.3\nsetup.kibana:\n  ssl.enabled: false\n  ssl.supported_protocols: [TLSv1.0]\n";
        let found = scan("filebeat.yml", text);
        assert_eq!(
            versions(&found, "Elastic Beats"),
            ["TLS 1.1, TLS 1.2", "TLS 1.2, TLS 1.3"]
        );
        assert!(at(&found, 4, Family::TripleDes) && at(&found, 4, Family::Rc4));
        assert!(at(&found, 5, Family::Ecdh));
        assert_eq!(property(&found, "tls.switchedOff").len(), 1);
        assert_eq!(
            property(&found, "protocol.weakVersion"),
            ["TLS 1.1 is enabled"]
        );
        let found = scan(
            "kibana.yml",
            "server.ssl.enabled: true\nserver.ssl.supportedProtocols: [\"TLSv1\"]\nserver.ssl.cipherSuites:\n  - DES-CBC3-SHA\n",
        );
        assert_eq!(versions(&found, "Kibana"), ["TLS 1.0"]);
        assert!(at(&found, 4, Family::TripleDes));
    }

    /// Lists over several lines, maps in braces, and the file as a text in a
    /// ConfigMap of Kubernetes. A text beside the settings is none.
    #[test]
    fn the_settings_of_beats_are_read_in_every_form_of_yaml() {
        let text = "output.logstash:\n  ssl.supported_protocols: [TLSv1.1, TLSv1.2, # TLSv1.0\n    TLSv1.3]\n  ssl: {cipher_suites: [ECDHE-RSA-3DES-CBC3-SHA,\n    RSA-RC4-128-SHA]}\nnote: |\n  ssl.supported_protocols: [SSLv3]\n";
        let map = "apiVersion: v1\nkind: ConfigMap\ndata:\n  filebeat.yml: |\n    ";
        let map = format!("{map}{}", text.replace('\n', "\n    "));
        for (name, text, before) in [
            ("filebeat.yml", text.to_string(), 0),
            ("filebeat-map.yml", map.clone(), 4),
            // The template of a chart is no YAML.
            (
                "filebeat-map.yml",
                format!("{map}\n{{{{- if .Values.filler }}}}\n  a: b\n{{{{- end }}}}\n"),
                4,
            ),
        ] {
            let found = scan(name, &text);
            assert_eq!(
                versions(&found, "Elastic Beats"),
                ["TLS 1.1, TLS 1.2, TLS 1.3"],
                "{text}"
            );
            assert!(at(&found, before + 4, Family::TripleDes), "{text}");
            assert!(at(&found, before + 5, Family::Rc4), "{text}");
        }
    }

    #[test]
    fn the_version_of_git_is_the_lowest_one_and_has_its_ciphers_beside_it() {
        let text = "[user]\n\tname = FILLER\n[http]\n\tsslVersion = tlsv1.1\n\tsslCipherList = DES-CBC3-SHA\n[http \"https://filler\"]\n\tsslVersion = sslv3\n";
        let found = scan(".gitconfig", text);
        assert_eq!(
            versions(&found, "Git"),
            ["TLS 1.1, TLS 1.2, TLS 1.3", "SSL 3.0"]
        );
        assert!(at(&found, 5, Family::TripleDes));
        assert!(property(&found, "tls.versions.note")[0].contains("curl 7.53"));
    }

    #[test]
    fn rsyslog_hands_a_text_to_the_library() {
        let text = "module(load=\"imtcp\" StreamDriver.Name=\"gtls\"\n  gnutlsPriorityString=\"NONE:+VERS-TLS1.2:+AES-128-CBC:+SHA1:+RSA\")\n# gnutlsPriorityString=\"NONE:+VERS-SSL3.0\"\naction(type=\"omrelp\" tls.tlscfgcmd=\"Protocol=ALL,-TLSv1.3\nCipherString=DES-CBC3-SHA\")\n";
        let found = scan("rsyslog.conf", text);
        assert_eq!(
            versions(&found, "rsyslog"),
            ["TLS 1.2", "TLS 1.0, TLS 1.1, TLS 1.2"]
        );
        assert!(at(&found, 2, Family::Aes) && at(&found, 5, Family::TripleDes));
        let open = scan("rsyslog.conf", "gnutlsPriorityString=\"NONE:+VERS-TLS1.2");
        assert!(open.partly_read);
    }

    /// `omfwd`, `imtcp`, `omrelp` and `imrelp` in the manual: the mode 1 or
    /// `tls="on"` is TLS, and without a text the library decides the rest.
    #[test]
    fn tls_of_rsyslog_without_a_text_is_listed_as_not_read() {
        let line_of = |text: &str| {
            let found = scan("etc/rsyslog.d/a.conf", text);
            assert!(found.assets.is_empty(), "{text}");
            match found.not_understood {
                Some(Unread::Names { line, .. }) => Some(line),
                _ => None,
            }
        };
        for (text, line) in [
            ("action(type=\"omfwd\" StreamDriver=\"gtls\" StreamDriverMode=\"1\")", Some(1)),
            ("action(type=\"omfwd\"\n streamdrivermode = \"1\"\n)", Some(2)),
            ("module(load=\"imtcp\" StreamDriver.Mode=\"1\" StreamDriver.Name=\"ossl\")", Some(1)),
            ("$DefaultNetstreamDriver gtls\n$ActionSendStreamDriverMode 1", Some(2)),
            ("$InputTCPServerStreamDriverMode 1", Some(1)),
            ("action(type=\"omrelp\" tls=\"on\")", Some(1)),
            ("input(type=\"imrelp\" tls=\"on\" config.enabled=\"on\")", Some(1)),
            ("$ActionSendStreamDriverMode 1\n*.* @@192.0.2.1\n$ActionSendStreamDriverMode 0", Some(1)),
            ("global(compatibility.defaults.secure=\"strict\")\naction(type=\"omfwd\" StreamDriver=\"gtls\")", Some(2)),
            // Off, replaced, without effect, or no setting at all.
            ("action(type=\"omfwd\" StreamDriver=\"gtls\" StreamDriverMode=\"0\")", None),
            ("action(type=\"omfwd\" StreamDriver=\"gtls\")", None),
            ("action(type=\"omfwd\" StreamDriver=\"ptcp\" StreamDriverMode=\"1\")", None),
            ("action(type=\"omfwd\" StreamDriverMode=\"1\" StreamDriverMode=\"0\")", None),
            ("$ActionSendStreamDriverMode 1\n$ActionSendStreamDriverMode 0", None),
            ("$ActionSendStreamDriverMode 0", None),
            ("action(type=\"omrelp\" tls=\"off\")", None),
            ("action(type=\"omrelp\" tls=\"on\" config.enabled=\"off\")", None),
            ("action(type=\"omrelp\"\n tls=\"on\"\n config.enabled=\"off\")", None),
            ("# action(type=\"omrelp\" tls=\"on\")", None),
            ("/* action(type=\"omrelp\"\n tls=\"on\") */", None),
        ] {
            assert_eq!(line_of(&format!("{text}\n")), line, "{text}");
        }
        let cut = scan("etc/rsyslog.d/a.conf", "action(type=\"omrelp\" tls=\"on\n");
        assert!(cut.partly_read);
    }

    /// The lines inside the quotes are settings of rsyslog. No other reader
    /// takes them for a file of OpenSSL.
    #[test]
    fn what_rsyslog_hands_on_is_told_once() {
        let text = "module(load=\"imtcp\"\n       StreamDriver.Name=\"ossl\"\n       gnutlsPriorityString=\"Protocol=ALL,-SSLv3\nMinProtocol=TLSv1.1\nCipherString=DES-CBC3-SHA\nGroups=P-256\")\n";
        for name in [
            "etc/rsyslog.conf",
            "etc/rsyslog.d/10-tls.conf",
            "etc/rsyslog.conf.dpkg-old",
        ] {
            let found = scan(name, text);
            assert_eq!(property(&found, "tls.product"), ["rsyslog"], "{name}");
            let first = "TLS 1.1, TLS 1.2, TLS 1.3";
            assert_eq!(versions(&found, "rsyslog"), [first], "{name}");
            let weak = |asset: &&Asset| asset.properties.contains_key("protocol.weakVersion");
            assert_eq!(found.assets.iter().filter(weak).count(), 1, "{name}");
            assert!(at(&found, 5, Family::TripleDes), "{name}");
            assert!(!found.partly_read, "{name}");
        }
        // What this reader cannot take apart is said, and not passed over.
        let name = "etc/rsyslog.d/10-tls.conf";
        let open = scan(
            name,
            "input(type=\"imtcp\" gnutlsPriorityString=`echo $LIST`)\n",
        );
        assert!(open.assets.is_empty() && open.partly_read);
        let unknown = scan(name, "tls.tlscfgcmd MinProtocol=TLSv1.0\n");
        assert!(unknown.assets.is_empty() && unknown.not_understood.is_some());
    }

    #[test]
    fn comments_of_rsyslog_are_no_settings_and_its_old_lines_open_none() {
        let text = "$IncludeConfig /etc/rsyslog.d/*.conf\n/* action(type=\"omfwd\"\n  gnutlsPriorityString=\"NONE:+VERS-SSL3.0\") */\nmodule(load=\"imtcp\" /* gnutlsPriorityString=\"NONE:+VERS-TLS1.0\" */\n  gnutlsPriorityString=\"NONE:+VERS-TLS1.2\") # gnutlsPriorityString=\"NONE:+VERS-SSL3.0\"\naction(type=\"omrelp\" name=\"a#b\" File=\"/var/*\" tls.prioritystring=\"NONE:+VERS-TLS1.3\")\n";
        let found = scan("rsyslog.conf", text);
        assert_eq!(versions(&found, "rsyslog"), ["TLS 1.2", "TLS 1.3"]);
        let mut places = found.assets.iter().flat_map(|a| &a.occurrences);
        assert!(places.all(|place| matches!(place.line, Some(5 | 6))));
        assert!(!found.partly_read);
        let text = "gnutlsPriorityString=\"NONE:+VERS-TLS1.2\"\n/* gnutlsPriorityString=\"NONE:+VERS-SSL3.0\"\n";
        let found = scan("rsyslog.conf", text);
        assert_eq!(versions(&found, "rsyslog"), ["TLS 1.2"]);
        assert!(found.partly_read);
    }

    /// The products with the line and the versions of each entry.
    fn rsyslog_entries(text: &str) -> (Vec<(u32, String)>, bool) {
        let found = scan("rsyslog.conf", text);
        let entries = found.assets.iter().filter_map(|a| {
            assert_eq!(a.properties.get("tls.product")?, "rsyslog");
            let versions = a.properties.get("tls.versions")?.clone();
            Some((a.occurrences.first()?.line?, versions))
        });
        // Each version of one entry is listed by itself.
        let mut entries: Vec<_> = entries.collect();
        entries.dedup();
        (entries, found.partly_read)
    }

    #[test]
    fn a_number_sign_in_the_quotes_of_rsyslog_is_text() {
        let set = |text: &str| rsyslog_entries(text).0;
        let one = |line, versions: &str| vec![(line, versions.to_string())];
        // From the audit, with one more action
        let text = "action(type=\"omfwd\" target=\"a#b\" gnutlsPriorityString=\"NONE:+VERS-TLS1.2:+AES-128-GCM:+AEAD\")\n";
        assert_eq!(rsyslog_entries(text), (one(1, "TLS 1.2"), false));
        assert!(at(&scan("rsyslog.conf", text), 1, Family::Aes));
        // A text over two lines, and a comment behind its end
        let text = "action(type=\"omrelp\" tls=\"on\" tls.tlscfgcmd=\"MinProtocol=TLSv1.2\nMaxProtocol=TLSv1.2\") # action(tls.tlscfgcmd=\"MinProtocol=TLSv1\")\n";
        assert_eq!(rsyslog_entries(text).0.len(), 1);
        assert_eq!(rsyslog_entries(text).0[0].1, "TLS 1.2");
        // A quote with a backslash before it, a path with a star, an
        // apostrophe outside of brackets
        let text = "*.* /var/log/*/x\nmail.* it's\naction(name=\"a\\\" # /*\"\n\tGNUTLSPRIORITYSTRING\t=\n\t\"NONE:+VERS-TLS1.2\")\n";
        assert_eq!(rsyslog_entries(text), (one(5, "TLS 1.2"), false));
        // The name in a text of another setting
        assert!(set("action(name=\"gnutlsPriorityString='NONE:+VERS-TLS1.0'\")\n").is_empty());
        // A line that goes on behind a backslash, in a text and in a comment
        let text = "# off \\\n gnutlsPriorityString=\"NONE:+VERS-TLS1.0\"\ninput(type=\"imtcp\" gnutlsPriorityString=\"NONE:\\\n   +VERS-TLS1.2\")\n";
        assert_eq!(rsyslog_entries(text), (one(3, "TLS 1.2"), false));
    }

    #[test]
    fn comments_of_rsyslog_hide_whole_actions() {
        let action = "action(type=\"omfwd\"\n gnutlsPriorityString=\"NONE:+VERS-TLS1.0\")\n";
        let last = "action(gnutlsPriorityString=\"NONE:+VERS-TLS1.2\")\n";
        let hash = action.replace('\n', "\n#");
        for (text, line) in [
            (format!("/* {action}*/\n{last}"), 4),
            (format!("/*/ {action}*/\n{last}"), 4),
            (format!("#{hash}\n{last}"), 4),
        ] {
            let one = vec![(line, "TLS 1.2".to_string())];
            assert_eq!(rsyslog_entries(&text), (one, false), "{text}");
        }
        // Cut off: in a comment, in brackets, in quotes
        assert_eq!(
            rsyslog_entries(&format!("/* {action}{last}")),
            (vec![], true)
        );
        let one = vec![(1, "TLS 1.2".to_string())];
        let open = "action(gnutlsPriorityString=\"NONE:+VERS-TLS1.2\" StreamDri";
        assert_eq!(rsyslog_entries(open), (one.clone(), true));
        assert_eq!(
            rsyslog_entries(&format!("{last}action(name=\"tls")),
            (one, true)
        );
    }

    #[test]
    fn rsyslog_without_encryption_uses_no_text_for_the_library() {
        let weak = "gnutlsPriorityString=\"MinProtocol=TLSv1.1\"";
        for (words, setting) in [
            (
                "StreamDriver=\"ossl\" StreamDriverMode=\"0\"",
                "StreamDriverMode = 0",
            ),
            ("streamdriver.mode=\"0\"", "StreamDriver.Mode = 0"),
            (
                "StreamDriver.Mode=\"1\" StreamDriver.Mode=\"0\"",
                "StreamDriver.Mode = 0",
            ),
            (
                "StreamDriverMode=\"1\" config.enabled=\"off\"",
                "config.enabled = off",
            ),
        ] {
            let text = format!("action(type=\"omfwd\" {words}\n {weak})\n");
            let found = scan("rsyslog.conf", &text);
            let setting = format!("{setting}, line 1");
            assert_eq!(switched_off(&found), [(setting.as_str(), false)], "{text}");
            assert_eq!(rsyslog_entries(&text), (vec![], false), "{text}");
            assert_eq!(found.assets.len(), 1, "{text}");
            assert_eq!(found.assets[0].occurrences[0].line, Some(1));
            let weak = |a: &Asset| a.properties.contains_key("protocol.weakVersion");
            assert!(!found.assets.iter().any(weak), "{text}");
        }
        for words in [
            "",
            "StreamDriverMode=\"1\"",
            "StreamDriver.Mode=\"0\" StreamDriver.Mode=\"1\"",
            "/* StreamDriverMode=\"0\" */",
            "name=\"StreamDriverMode='0'\"",
            "config.enabled=\"on\" StreamDriverMode=\"1\"",
        ] {
            let text = format!("action(type=\"omfwd\" {words}\n {weak})\n");
            let found = scan("rsyslog.conf", &text);
            assert!(switched_off(&found).is_empty(), "{text}");
            let all = "TLS 1.1, TLS 1.2, TLS 1.3".to_string();
            assert_eq!(rsyslog_entries(&text), (vec![(2, all)], false), "{text}");
        }
        // Of RELP
        let text = "input(type=\"imrelp\" tls=\"off\" tls.prioritystring=\"NONE:+VERS-TLS1.0\")\n";
        assert_eq!(
            switched_off(&scan("rsyslog.conf", text)),
            [("tls = off, line 1", false)]
        );
        // A switch from the system: the answer stays, and is not the whole one.
        let text = format!("action(config.enabled=`echo $TLS_ON` {weak})\n");
        let (entries, partly) = rsyslog_entries(&text);
        assert!(entries.len() == 1 && partly);
    }

    #[test]
    fn tls_of_rsyslog_that_is_only_switched_on_is_no_silence() {
        let said = |text: &str| {
            let found = scan("rsyslog.conf", text);
            assert!(found.assets.is_empty(), "{text}");
            found.not_understood
        };
        let on = |line| {
            let what = unread::USE;
            Some(Unread::Names { line, what })
        };
        let driver = "StreamDriver=\"gtls\"";
        for (text, wanted) in [
            (
                format!("action(type=\"omfwd\" {driver}\n StreamDriverMode=\"1\")\n"),
                on(2),
            ),
            (
                format!("input(type=\"imtcp\" {driver} StreamDriver.Mode=\"1\")\n"),
                on(1),
            ),
            ("\naction(type=\"omrelp\" tls=\"on\")\n".into(), on(2)),
            (
                "$DefaultNetstreamDriver gtls\n$ActionSendStreamDriverMode 1\n".into(),
                on(2),
            ),
            ("$InputTCPServerStreamDriverMode 1\n".into(), on(1)),
            // Without encryption, and what is not in use
            (format!("action(type=\"omfwd\" {driver})\n"), None),
            (format!("action({driver} StreamDriverMode=\"0\")\n"), None),
            (format!("#action({driver} StreamDriverMode=\"1\")\n"), None),
            (
                format!("action({driver} StreamDriverMode=\"1\" config.enabled=\"off\")\n"),
                None,
            ),
            ("action(type=\"omrelp\" tls=\"off\")\n".into(), None),
            (
                "$ActionSendStreamDriverMode 0\n#$ActionSendStreamDriverMode 1\n".into(),
                None,
            ),
        ] {
            assert_eq!(said(&text), wanted, "{text}");
        }
        // A text for the library says more.
        let text = format!(
            "action({driver} StreamDriverMode=\"1\" gnutlsPriorityString=\"NONE:+VERS-TLS1.2\")\n"
        );
        let found = scan("rsyslog.conf", &text);
        assert!(found.not_understood.is_none() && !found.assets.is_empty());
    }

    #[test]
    fn rsyslog_takes_no_value_in_apostrophes() {
        let text = "action(StreamDriverMode=\"1\" gnutlsPriorityString='MinProtocol=TLSv1.1')\naction(StreamDriverMode=\"1\" gnutlsPriorityString=\"NONE:+VERS-TLS1.2\")\n";
        let wanted = vec![(2, "TLS 1.2".to_string())];
        assert_eq!(rsyslog_entries(text), (wanted, true));
    }

    #[test]
    fn each_action_of_rsyslog_has_its_own_mode() {
        let text = "action(StreamDriverMode=\"0\" gnutlsPriorityString=\"NONE:+VERS-TLS1.0\")\naction(StreamDriverMode=\"1\" gnutlsPriorityString=\"NONE:+VERS-TLS1.2\")\n";
        let one = |line, versions: &str| vec![(line, versions.to_string())];
        assert_eq!(rsyslog_entries(text), (one(2, "TLS 1.2"), false));
        let found = scan("rsyslog.conf", text);
        assert_eq!(
            switched_off(&found),
            [("StreamDriverMode = 0, line 1", false)]
        );
        // An input with TLS takes the text of its module, if it has none.
        let module = "module(load=\"imtcp\" StreamDriver.Mode=\"0\" gnutlsPriorityString=\"NONE:+VERS-TLS1.0\")\n";
        let input = "input(type=\"imtcp\" port=\"6514\" StreamDriver.Mode=\"1\")\n";
        assert_eq!(rsyslog_entries(module), (vec![], false));
        let text = format!("{module}{input}");
        assert_eq!(rsyslog_entries(&text), (one(1, "TLS 1.0"), false));
    }

    #[test]
    fn the_last_of_two_texts_of_rsyslog_counts() {
        let text = "action(gnutlsPriorityString=\"NONE:+VERS-TLS1.0\"\n gnutlsPriorityString=\"NONE:+VERS-TLS1.2\")\n";
        assert_eq!(
            rsyslog_entries(text),
            (vec![(2, "TLS 1.2".to_string())], false)
        );
        let found = scan("rsyslog.conf", text);
        assert_eq!(
            property(&found, "tls.setting.notInEffect"),
            ["line 1 (gnutlsPriorityString): line 2 sets it again, and the last one counts"]
        );
    }

    #[test]
    fn kestrel_names_the_versions_in_the_words_of_net() {
        let text = "{\"Kestrel\":{\"Endpoints\":{\"FILLER\":{\"SslProtocols\":[\"Tls\",\"Tls12\"]}},\n\"EndpointDefaults\":{\"SslProtocols\":\"Tls11\"}}}";
        let found = scan("appsettings.json", text);
        assert_eq!(versions(&found, KESTREL), ["TLS 1.0, TLS 1.2", "TLS 1.1"]);
        assert!(scan("appsettings.json", "{\"SslProtocols\":[\"None\"]}")
            .assets
            .is_empty());
    }

    #[test]
    fn comments_in_the_settings_of_net_are_no_settings() {
        let text = "{\n  // \"SslProtocols\": [ \"Ssl3\" ],\n  \"Kestrel\": { /* \"SslProtocols\": \"Ssl2\",\n    \"SslProtocols\": \"Tls\" */\n    \"Endpoints\": { \"FILLER\": { \"Url\": \"https://*:5001\", \"Path\": \"/*\",\n      \"SslProtocols\": [ /* \"Tls\", */ \"Tls12\", // \"Tls11\",\n        \"Tls13\" ] } } } }\n";
        let found = scan("appsettings.json", text);
        assert_eq!(versions(&found, KESTREL), ["TLS 1.2, TLS 1.3"]);
        let mut places = found.assets.iter().flat_map(|a| &a.occurrences);
        assert!(places.all(|place| place.line == Some(6)));
        assert!(!found.partly_read);
        // One without an end takes what follows with it, and that is said.
        let text = "{ \"SslProtocols\": \"Tls12\",\n/* \"SslProtocols\": \"Tls\"\n}\n";
        let found = scan("appsettings.Development.json", text);
        assert_eq!(versions(&found, KESTREL), ["TLS 1.2"]);
        assert!(found.partly_read);
    }

    /// What a file says of the switches that turn TLS off, each with whether
    /// that is a finding.
    fn switched_off(found: &Found) -> Vec<(&str, bool)> {
        let off = found.assets.iter().filter_map(|a| {
            let setting = a.properties.get("tls.switchedOff")?;
            let told = a.properties.contains_key("protocol.noEncryption");
            Some((setting.as_str(), told))
        });
        off.collect()
    }

    #[test]
    fn grafana_has_tls_only_with_a_protocol_that_uses_it() {
        let server = |lines: &str| format!("[server]\n{lines}\nmin_tls_version = TLS1.2\n");
        for on in [
            "protocol = https",
            "protocol=h2",
            "protocol: socket_h2",
            "protocol = \"https\" ; FILLER",
            "protocol = http\nprotocol = https",
            "protocol = https\n;protocol = http",
        ] {
            let found = scan("etc/grafana/grafana.ini", &server(on));
            assert_eq!(versions(&found, "Grafana"), ["TLS 1.2, TLS 1.3"], "{on}");
            assert!(switched_off(&found).is_empty(), "{on}");
        }
        for (lines, setting, told) in [
            ("protocol = http", "protocol = http, line 2", true),
            (
                "protocol = https\nprotocol = http",
                "protocol = http, line 3",
                true,
            ),
            (
                "protocol = http\nhttp_addr = 10.0.0.1",
                "protocol = http, line 2",
                true,
            ),
            // On this computer only: at its own address, or a file.
            (
                "protocol = http\nhttp_addr = 127.0.0.1",
                "protocol = http, line 2",
                false,
            ),
            ("protocol = socket", "protocol = socket, line 2", false),
            // The words are compared as they stand.
            (
                "protocol = HTTPS",
                "protocol has another value than https, h2, socket_h2, line 2",
                true,
            ),
            ("protocol = HTTP", "protocol = http, line 2", true),
            ("protocol =", "protocol is not set", false),
            (";protocol = https", "protocol is not set", false),
            (
                "[paths]\nprotocol = https\n[server]",
                "protocol is not set",
                false,
            ),
        ] {
            let found = scan("grafana.ini", &server(lines));
            assert_eq!(switched_off(&found), [(setting, told)], "{lines}");
            assert_eq!(found.assets.len(), 1, "{lines}");
        }
        // Sections with one name are one, and those of others count nothing.
        let text = "[server]\nprotocol = https\n[paths]\nprotocol = http\n[server]\nmin_tls_version = TLS1.3\n[a]\nmin_tls_version = TLS1.2\n";
        let found = scan("grafana.ini", text);
        assert_eq!(versions(&found, "Grafana"), ["TLS 1.3"]);
        assert_eq!(found.assets.len(), 1);
        // The switch alone, at the end of a file that is cut off.
        let found = scan("grafana.ini", "[server]\nprotocol = http");
        assert_eq!(switched_off(&found), [("protocol = http, line 2", true)]);
        let found = scan("grafana.ini", "[server]\n;protocol = http\n");
        assert!(found.assets.is_empty());
        // What `defaults.ini` says holds only where `grafana.ini` is silent.
        let text = "[server]\nprotocol = http\nmin_tls_version = \"\"\n";
        let found = scan("usr/share/grafana/conf/defaults.ini", text);
        assert!(found.assets.is_empty());
        // Grafana does not start with this one, so no old version is in use.
        let text = "[server]\nprotocol = https\nmin_tls_version = TLS1.0\n";
        let found = scan("grafana.ini", text);
        assert_eq!(property(&found, "tls.versions.notRecognised").len(), 1);
        assert!(property(&found, "protocol.weakVersion").is_empty());
        assert!(property(&found, "tls.versions.note")[0].contains("does not start"));
    }

    #[test]
    fn grafana_and_the_redis_for_its_alerts_have_a_switch_each() {
        let text = |switch: &str| {
            format!("[unified_alerting]\n{switch}\nha_redis_tls_cipher_suites = TLS_RSA_WITH_RC4_128_SHA\nha_redis_tls_min_version = VersionTLS12\n")
        };
        let found = scan("grafana.ini", &text("ha_redis_tls_enabled = true"));
        assert_eq!(versions(&found, GRAFANA_REDIS), ["TLS 1.2, TLS 1.3"]);
        assert!(at(&found, 3, Family::Rc4));
        for (switch, setting) in [
            (
                "ha_redis_tls_enabled = false",
                "ha_redis_tls_enabled = false, line 2",
            ),
            (
                ";ha_redis_tls_enabled = true",
                "ha_redis_tls_enabled is not set",
            ),
        ] {
            let found = scan("grafana.ini", &text(switch));
            assert_eq!(switched_off(&found), [(setting, false)]);
            assert_eq!(found.assets.len(), 1);
        }
    }

    #[test]
    fn an_agent_of_zabbix_uses_tls_only_when_one_of_two_settings_says_so() {
        let agent = |lines: &str| format!("{lines}\nTLSCipherCert=DES-CBC3-SHA\n");
        for on in [
            "TLSConnect=cert",
            "TLSAccept=cert",
            "TLSAccept=unencrypted,cert",
            "TLSConnect=unencrypted\nTLSAccept=psk, cert",
            "TLSConnect=unencrypted\nTLSConnect=cert",
        ] {
            let found = scan("etc/zabbix/zabbix_agentd.conf", &agent(on));
            assert!(switched_off(&found).is_empty(), "{on}");
            let line = u32::try_from(on.lines().count()).unwrap() + 1;
            assert!(at(&found, line, Family::TripleDes), "{on}");
            assert!(property(&found, "tls.switch.notSet").is_empty(), "{on}");
        }
        for (lines, setting, told) in [
            (
                "TLSConnect=unencrypted\nTLSAccept=unencrypted",
                "TLSConnect = unencrypted, line 1, and TLSAccept = unencrypted, line 2",
                true,
            ),
            (
                "TLSAccept=cert\nTLSAccept=unencrypted\nTLSConnect=unencrypted",
                "TLSAccept = unencrypted, line 2, and TLSConnect = unencrypted, line 3",
                true,
            ),
            (
                "TLSConnect=unencrypted",
                "TLSAccept is not set, and TLSConnect = unencrypted, line 1",
                true,
            ),
            (
                "# TLSConnect=cert\n#TLSAccept=cert",
                "TLSConnect and TLSAccept are not set",
                false,
            ),
        ] {
            let found = scan("zabbix_agent2.conf", &agent(lines));
            assert_eq!(switched_off(&found), [(setting, told)], "{lines}");
            assert_eq!(found.assets.len(), 1, "{lines}");
        }
        // Another file can say so: this one takes others in, or is taken in.
        for (name, lines) in [
            (
                "zabbix_agentd.conf",
                "Include=/etc/zabbix/zabbix_agentd.d/*.conf",
            ),
            ("etc/zabbix/zabbix_agentd.d/tls.conf", "Timeout=3"),
            ("etc/zabbix/zabbix_agentd.d/zabbix_agentd.conf", "Timeout=3"),
        ] {
            let found = scan(name, &agent(lines));
            assert!(at(&found, 2, Family::TripleDes), "{name}");
            let text = property(&found, "tls.switch.notSet");
            assert_eq!(text.len(), 1, "{name}");
            assert!(text[0].starts_with("TLSConnect and TLSAccept are not set here"));
            assert!(switched_off(&found).is_empty(), "{name}");
        }
        // The server and the proxy are told for each host, and not in a file.
        for name in ["zabbix_server.conf", "zabbix_proxy.conf"] {
            let found = scan(name, &agent("TLSConnect=unencrypted"));
            assert!(at(&found, 2, Family::TripleDes), "{name}");
            assert!(switched_off(&found).is_empty(), "{name}");
        }
    }

    #[test]
    fn the_modes_of_pgbouncer_are_judged_by_their_last_line_and_the_address() {
        for (lines, told) in [
            ("client_tls_sslmode = disable\nlisten_addr = *", true),
            (
                "client_tls_sslmode = require\nlisten_addr = *\nclient_tls_sslmode = disable",
                true,
            ),
            (
                "client_tls_sslmode = disable\nlisten_addr = 127.0.0.1",
                false,
            ),
        ] {
            let found = scan("pgbouncer.ini", &format!("[pgbouncer]\n{lines}\n"));
            let off = switched_off(&found);
            assert_eq!(off.len(), 1, "{lines}");
            assert!(off[0].0.starts_with("client_tls_sslmode = disable, line "));
            assert_eq!(off[0].1, told, "{lines}");
        }
        let found = scan("pgbouncer.ini", "client_tls_sslmode = disable\n");
        assert!(property(&found, "protocol.noEncryption")[0].ends_with(
            "Without listen_addr, which is not set here, the server listens on this computer only"
        ));
        let text = "client_tls_sslmode = disable\nclient_tls_sslmode = require\nclient_tls_protocols = tlsv1.0\nclient_tls_protocols = tlsv1.2\nserver_tls_sslmode = require\nserver_tls_ciphers = DES-CBC3-SHA\nserver_tls_sslmode = disable\n";
        let found = scan("pgbouncer.ini", text);
        assert_eq!(versions(&found, PGB_CLIENTS), ["TLS 1.2"]);
        assert_eq!(
            property(&found, "tls.setting.notInEffect"),
            [
                "line 6: line 7 switches TLS off",
                "line 3 (client_tls_protocols): line 4 sets it again, and the last one counts"
            ]
        );
        assert_eq!(
            switched_off(&found),
            [("server_tls_sslmode = disable, line 7", false)]
        );
        let text = "%include /etc/pgbouncer/tls.ini\nclient_tls_protocols = all\n";
        let found = scan("pgbouncer.ini", text);
        assert_eq!(property(&found, "protocol.weakVersion").len(), 2);
        assert!(property(&found, "tls.switch.notSet")[0].starts_with("client_tls_sslmode is not"));
    }

    #[test]
    fn the_last_ssl_enabled_of_each_name_and_of_each_item_of_a_list_counts() {
        let beats = "Elastic Beats";
        for text in [
            "output.elasticsearch:\n  ssl.enabled: false\n  ssl.supported_protocols: [TLSv1.0]\n  ssl.enabled: true\n",
            "output.elasticsearch:\n  ssl:\n    enabled: false\n    supported_protocols: [\"TLSv1.0\"]\n    enabled: true\n",
            "output.elasticsearch:\n  # ssl.enabled: false\n  ssl.supported_protocols:\n  - TLSv1.0\n",
            "output.elasticsearch: {ssl: {enabled: true, supported_protocols: [TLSv1.0]}}\n",
        ] {
            let found = scan("filebeat.yml", text);
            assert_eq!(versions(&found, beats), ["TLS 1.0"], "{text}");
            assert!(switched_off(&found).is_empty(), "{text}");
        }
        for (text, line) in [
            ("output.elasticsearch:\n  ssl.enabled: true\n  ssl.supported_protocols: [TLSv1.0]\n  ssl.enabled: false\n", 4),
            ("output.elasticsearch: {ssl: {supported_protocols: [TLSv1.0], enabled: false}}\n", 1),
            ("output.elasticsearch:\n  ssl:\n    supported_protocols: [TLSv1.0]\n    enabled: \"off\"", 4),
        ] {
            let found = scan("filebeat.yml", text);
            let setting = format!("ssl.enabled: false, line {line}");
            assert_eq!(switched_off(&found), [(setting.as_str(), false)], "{text}");
            assert_eq!(found.assets.len(), 1, "{text}");
        }
        // Each input is told for itself, and a list that comes again counts.
        let text = "filebeat.inputs:\n- type: tcp\n  ssl.enabled: false\n  ssl.supported_protocols: [TLSv1.0]\n- type: tcp\n  hosts:\n  - https://filler:1\n  ssl.supported_protocols: [TLSv1.1]\n  ssl.supported_protocols:\n  - TLSv1.2\n  - TLSv1.3\n";
        let found = scan("filebeat.yml", text);
        assert_eq!(versions(&found, beats), ["TLS 1.2, TLS 1.3"]);
        assert_eq!(
            property(&found, "tls.setting.notInEffect"),
            [
                "line 4: line 3 switches TLS off",
                "line 8 (ssl.supported_protocols): line 10 sets it again, and the last one counts"
            ]
        );
    }

    #[test]
    fn the_server_kibana_has_tls_only_when_it_is_told_to() {
        let list = "server.ssl.supportedProtocols: [\"TLSv1.1\"]\n";
        let found = scan("kibana.yml", &format!("server.ssl.enabled: true\n{list}"));
        assert_eq!(versions(&found, "Kibana"), ["TLS 1.1"]);
        for (lines, setting, told) in [
            (
                "server.host: \"0.0.0.0\"\n",
                "server.ssl.enabled is not set",
                false,
            ),
            (
                "#server.ssl.enabled: true\n",
                "server.ssl.enabled is not set",
                false,
            ),
            (
                "server.ssl.enabled: false\nserver.host: \"0.0.0.0\"\n",
                "server.ssl.enabled: false, line 1",
                true,
            ),
            (
                "server:\n  host: localhost\n  ssl:\n    enabled: false\n",
                "server.ssl.enabled: false, line 4",
                false,
            ),
        ] {
            let found = scan("kibana.yml", &format!("{lines}{list}"));
            assert_eq!(switched_off(&found), [(setting, told)], "{lines}");
            assert_eq!(found.assets.len(), 1, "{lines}");
        }
        let text = "server.host: 0.0.0.0\nserver.ssl.enabled: false\n";
        let found = scan("kibana.yml", text);
        assert_eq!(
            switched_off(&found),
            [("server.ssl.enabled: false, line 2", true)]
        );
        // Without an address it is `localhost`, and the finding says so.
        let found = scan("kibana.yml", "server.ssl.enabled: false\n");
        assert!(property(&found, "protocol.noEncryption")[0].ends_with(
            "Without server.host, which is not set here, the server listens on this computer only"
        ));
    }

    #[test]
    fn the_last_line_of_a_setting_counts_in_every_program() {
        for (name, text, product, versions_left, void) in [
            (
                "fluent.conf",
                "<transport tls>\n  min_version TLS1_1\n  min_version TLS1_2\n</transport>\n",
                "Fluentd",
                "TLS 1.2, TLS 1.3",
                "line 2 (min_version): line 3 sets it again, and the last one counts",
            ),
            (
                "gitconfig",
                "[http]\n  sslVersion = sslv3\n[core]\n  editor = vi\n[http]\n  sslVersion = tlsv1.2\n",
                "Git",
                "TLS 1.2, TLS 1.3",
                "line 2 (sslversion): line 6 sets it again, and the last one counts",
            ),
            (
                "mosquitto.conf",
                "listener 8883\ntls_version tlsv1.1\ntls_version tlsv1.2\n",
                "Mosquitto",
                "TLS 1.2, TLS 1.3",
                "line 2 (tls_version): line 3 sets it again, and the program takes only one",
            ),
        ] {
            let found = scan(name, text);
            assert_eq!(versions(&found, product), [versions_left], "{name}");
            assert_eq!(property(&found, "tls.setting.notInEffect"), [void]);
        }
        for (name, text) in [
            (
                "ocserv.conf",
                "tls-priorities = \"NORMAL:+3DES-CBC\"\ntls-priorities = \"NONE:+AES-128-CBC\"\n",
            ),
            (
                "turnserver.conf",
                "cipher-list=\"DES-CBC3-SHA\"\ncipher-list=\"AES128-SHA\"\n",
            ),
            (
                "sssd.conf",
                "ldap_tls_cipher_suite = DES-CBC3-SHA\nldap_tls_cipher_suite = AES128-SHA\n",
            ),
            (
                "zabbix_server.conf",
                "TLSCipherAll=DES-CBC3-SHA\nTLSCipherAll=AES128-SHA\n",
            ),
        ] {
            let found = scan(name, text);
            assert!(at(&found, 2, Family::Aes), "{name}");
            assert!(!at(&found, 1, Family::TripleDes), "{name}");
            assert!(property(&found, "tls.setting.notInEffect")[0].starts_with("line 1 ("));
        }
        // The lines for the ciphers of PJSIP add up, those of its method not.
        let text = "[a]\nmethod=sslv3\ncipher=DES-CBC3-SHA\ncipher=AES128-SHA\nmethod=tlsv1_2\n";
        let found = scan("pjsip.conf", text);
        assert!(at(&found, 3, Family::TripleDes) && at(&found, 4, Family::Aes));
        assert_eq!(versions(&found, "Asterisk (PJSIP)"), ["TLS 1.2"]);
        // The web server of Asterisk has one list, and the last one counts.
        for (first, last, weak) in [
            ("DES-CBC3-SHA", "ECDHE-RSA-AES256-GCM-SHA384", false),
            ("ECDHE-RSA-AES256-GCM-SHA384", "DES-CBC3-SHA", true),
        ] {
            let text = format!("[general]\ntlsenable=yes\ntlscipher={first}\ntlscipher={last}\n");
            let found = scan("etc/asterisk/http.conf", &text);
            assert!(!at(&found, 3, Family::TripleDes) && !at(&found, 3, Family::Aes));
            assert_eq!(at(&found, 4, Family::TripleDes), weak);
            assert_eq!(
                property(&found, "tls.setting.notInEffect"),
                ["line 3 (tlscipher): line 4 sets it again, and the last one counts"]
            );
        }
        // A last line without a value sets nothing.
        let found = scan(".gitconfig", "[http]\nsslVersion = sslv3\nsslVersion =\n");
        assert!(found.assets.is_empty());
    }

    #[test]
    fn only_the_section_http_of_git_has_settings_for_tls() {
        let text = "[core]\n\tsslVersion = sslv3\n\tsslCipherList = DES-CBC3-SHA\n[http]\n\tsslVersion = tlsv1.2\n";
        let found = scan(".gitconfig", text);
        assert_eq!(versions(&found, "Git"), ["TLS 1.2, TLS 1.3"]);
        assert!(!at(&found, 3, Family::TripleDes));
        assert_eq!(property(&found, "tls.context"), ["section, line 4"]);
        // Another section, a line above all of them, and a name in quotes that
        // is no address of a server.
        for text in [
            "[httpx]\nsslVersion = sslv3\n",
            "[http2]\nsslVersion = sslv3\n",
            "[http.example.org]\nsslVersion = sslv3\n",
            "[http \"example.org\"]\nsslVersion = sslv3\n",
            "[http \"\"]\nsslVersion = sslv3\n",
            "[remote \"https://a.example\"]\nsslVersion = sslv3\n",
            "sslVersion = sslv3\n[http]\n",
            "[http]\n[core]\nsslVersion = sslv3\n",
            "[http]\n# sslVersion = sslv3\n; sslVersion = sslv3\n",
            "[http]\nsslVersion = # sslv3\n",
        ] {
            assert!(scan(".gitconfig", text).assets.is_empty(), "{text}");
        }
        // Legal ways to write it, each of which Git reads as `sslv3`.
        for text in [
            "[http] sslVersion = sslv3",
            "[core] [http] sslVersion=sslv3 # for old servers",
            "[HTTP]\n\tSSLVERSION\t=\t\"sslv3\"\n",
            "[http \"https://a.example/x\"] sslVersion = sslv3;x\n",
            "[http\t\"https://a\\\"]b.example\"]\nsslVersion = ssl\\\nv3\n",
        ] {
            let found = scan("repo/.git/config", text);
            assert_eq!(versions(&found, "Git"), ["SSL 3.0"], "{text}");
            assert!(!found.partly_read, "{text}");
        }
    }

    /// `http_options` and `get_curl_handle` in `http.c` of Git, and `get_value`
    /// in its `config.c`.
    #[test]
    fn a_file_of_git_with_nothing_in_use_is_not_listed_as_not_read() {
        for text in [
            "[http]\n\tsslVersion = tlsv1.0\n\tsslVersion = \"\"\n\tsslCipherList = \"\"\n",
            "[http]\n\tsslCipherList = \"\"\n\tsslVersion = tlsv1.0\n\tsslVersion =\n",
            "[HTTP]\r\n\tSSLVERSION\t=\tsslv3\r\n\tsslversion = \"\" # sslv3\r\n",
            "[http \"https://a.example\"]\nsslCipherList = RC4-MD5\nsslCipherList = ;RC4-MD5\n",
            "[http] # sslVersion = tlsv1.0\n; sslCipherList = RC4-MD5\n\tproxy = x;tlsv1.0\n",
            "[http]\n#sslVersion = tlsv1.0\n",
            "[core]\n\tsslVersion = sslv3\n\tsslCipherList = RC4-MD5\n",
            "[http \"example.org\"]\nsslVersion = sslv3\n",
        ] {
            let found = scan(".gitconfig", text);
            assert!(found.assets.is_empty(), "{text}");
            assert_eq!(found.not_understood, None, "{text}");
            assert!(!found.partly_read, "{text}");
        }
        // The other order: the last line counts, and it is in use.
        let found = scan(
            ".gitconfig",
            "[http]\nsslVersion = \"\"\nsslVersion = tlsv1.0\n",
        );
        assert_eq!(
            versions(&found, "Git"),
            ["TLS 1.0, TLS 1.1, TLS 1.2, TLS 1.3"]
        );
    }

    #[test]
    fn what_a_file_of_git_names_beside_its_settings_for_tls_is_still_listed() {
        const VERSION: &str = "a version of SSL or TLS";
        let reset = "[http]\n\tsslVersion = tlsv1.0 # old\n\tsslVersion = \"\"\n";
        for (text, line, what) in [
            ("[alias]\n\tx = \"!openssl s_client -tls1_1\"\n", 5, VERSION),
            ("[alias] x = y \\\n tlsv1.1\n", 5, VERSION),
            ("[tool] sslVersion = sslv3\n", 4, VERSION),
            ("[core]\n\tsslMinVersion = tlsv1.0 ; x\n", 5, VERSION),
            // Lines that Git does not take, cut off or not.
            ("[http]\n\tsslVersion = \"tlsv1.0", 5, VERSION),
            ("[http\nsslVersion = tlsv1.0\n", 5, VERSION),
        ] {
            let found = scan(".gitconfig", &format!("{reset}{text}"));
            assert!(found.assets.is_empty(), "{text}");
            assert_eq!(
                found.not_understood,
                Some(crate::model::Unread::Names { line, what }),
                "{text}"
            );
        }
    }

    /// Git stops at a setting that is a text and has no equal sign. That line
    /// takes nothing back.
    #[test]
    fn a_setting_of_git_without_an_equal_sign_is_not_passed_over_in_silence() {
        for name in ["sslVersion", "sslCipherList", "SSLVERSION\t"] {
            let found = scan(
                ".gitconfig",
                &format!("[http]\nsslVersion = sslv3\n{name}\n"),
            );
            assert_eq!(versions(&found, "Git"), ["SSL 3.0"], "{name}");
            assert!(found.partly_read, "{name}");
        }
        // A switch is on with it.
        let found = scan(".gitconfig", "[http]\nsslVersion = tlsv1.2\nsslTry\n");
        assert_eq!(versions(&found, "Git"), ["TLS 1.2, TLS 1.3"]);
        assert!(!found.partly_read);
    }

    #[test]
    fn a_value_of_git_is_read_to_its_end() {
        let text = "[http]\n\tsslCipherList = AES128-SHA:\\\n\t\tDES-CBC3-SHA#:RC4-MD5\n\tsslVersion = tlsv1.2\n";
        let found = scan(".gitconfig", text);
        assert!(at(&found, 2, Family::Aes) && at(&found, 2, Family::TripleDes));
        assert!(!found.assets.iter().any(|a| a.name.starts_with("RC4")));
        assert_eq!(versions(&found, "Git"), ["TLS 1.2, TLS 1.3"]);
        // Two addresses that differ in a capital letter are two servers, and
        // one address is one, whatever stands between its sections.
        let text = "[http \"https://a.example/A\"]\nsslVersion = sslv3\n[http \"https://a.example/a\"]\nsslVersion = tlsv1.3\n[http \"https://a.example/A\"]\nsslVersion = tlsv1.2\n";
        let found = scan(".gitconfig", text);
        assert_eq!(
            versions(&found, "Git"),
            ["TLS 1.2, TLS 1.3", "TLS 1.3"],
            "{:?}",
            property(&found, "tls.context")
        );
        assert_eq!(
            property(&found, "tls.setting.notInEffect"),
            ["line 2 (sslversion): line 6 sets it again, and the last one counts"]
        );
        // The words of Git have small letters. With any other one it says
        // "unsupported ssl version" and goes on without it.
        for word in ["SSLv3", "TLSv1.0", "tls1.0", "1.0"] {
            let found = scan(".gitconfig", &format!("[http]\nsslVersion = {word}\n"));
            assert!(
                !property(&found, "tls.versions")[0].contains("1.0"),
                "{word}"
            );
            assert_eq!(property(&found, "protocol.weakVersion"), [""; 0], "{word}");
            assert_eq!(property(&found, "tls.versions.notRecognised").len(), 1);
        }
        // Git takes no file with such a line, and the rest is still read.
        for text in [
            "[http]\nsslVersion = \"sslv3\n",
            "[http]\nsslVersion sslv3\n",
            "[http]\nsslVersion = ssl\\v3\n",
            "[http\nsslVersion = sslv3\n",
            "[ http]\nsslVersion = sslv3\n",
            "[http \"https://a.example\nsslVersion = sslv3\n",
        ] {
            let found = scan(
                ".gitconfig",
                &format!("{text}[http]\nsslVersion = tlsv1.2\n"),
            );
            assert_eq!(versions(&found, "Git"), ["TLS 1.2, TLS 1.3"], "{text}");
            assert!(found.partly_read, "{text}");
        }
    }

    #[test]
    fn the_ciphers_of_ldap_in_sssd_are_read() {
        let found = scan(
            "sssd.conf",
            "[domain/FILLER]\nldap_tls_cipher_suite = DES-CBC3-SHA\n",
        );
        assert!(at(&found, 2, Family::TripleDes));
        assert_eq!(property(&found, "tls.context"), ["section, line 1"]);
    }
}
