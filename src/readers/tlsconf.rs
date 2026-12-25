//! TLS settings in configuration files.
//!
//! A server's configuration decides which protocol versions, cipher suites
//! and key-exchange groups it offers. This reader finds the settings it
//! knows by name, statement by statement in nginx and JSON files, field by
//! field in the `tls.Config` of a Go program and line by line in the others,
//! and records what the file sets: nothing more. Where a file leaves a choice
//! to the TLS library (the suites behind a keyword such as `HIGH`, the groups
//! when none are listed) the reader says so instead of guessing the library's
//! answer.
//!
//! Settings are grouped by the block they stand in (an nginx `server`
//! block, an Apache virtual host, an HAProxy section), and each group gives
//! one protocol asset per enabled protocol version.

mod lighttpd;

use super::code::go_config;
use super::conftext::{self, Line, Sep};
use super::tlsoff::{Off, Switches};
use super::{certfiles, keys, Ctx};
use crate::error::Result;
use crate::fsio::FileView;
use crate::knowledge::iana;
use crate::knowledge::tls_names::{self, SuiteParts};
use crate::link::files::{CERTIFICATE_FILE, KEY_FILE};
use crate::model::{
    AlgorithmSpec, Asset, AssetKind, Basis, CipherSuite, Class, Family, Found, HashAlg, Holds,
    Mode, Occurrence, ProtocolAsset, ProtocolType, Related, RsaScheme,
};
use crate::parse::looks_like_text;
use crate::parse::pem::find;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ops::Range;
use std::sync::LazyLock;
use words::{Entry, Marks, Suites};

pub(crate) use openvpn::NOT_SET as CIPHERS_OF_OPENVPN_NOT_SET;

pub(super) mod openvpn;
mod stunnel;
mod words;

/// What this reader looks for.
pub const ABOUT: &str = "TLS settings in configuration files: nginx, Apache httpd, HAProxy, \
     Caddy, Envoy, Traefik, OpenSSL, Postfix, Dovecot, PostgreSQL, MySQL and MariaDB, Redis, \
     lighttpd, stunnel, Vault, Go servers and programs, Java security properties";

/// The longest value kept as a fact.
const MAX_FACT: usize = 600;
/// The most cipher suites, selectors or groups kept from one block. A longer
/// list is said to be read in part.
const MAX_ITEMS: usize = 512;
/// The most blocks of settings read from one file.
const MAX_BLOCKS: usize = 20_000;
/// How many files for certificates and keys are read from one file: one of
/// each for every block.
const MAX_FILES: usize = 2 * MAX_BLOCKS;
/// The most that the settings of one file add to the report, in entries,
/// suites and references: a file can name the longest lists again in every
/// block, and each counts for every version. Fewer in tests, where each
/// algorithm is also read back from a document.
const MAX_ADDED: usize = if cfg!(test) { 20_000 } else { 400_000 };

/// The basis of a list of versions that a file only adds to the default.
pub(crate) const TURNED_ON: &str = "turned on in this file";
/// The basis where a file sets nothing but the highest version.
const UP_TO: &str =
    "the highest version this file allows; which lower ones are on is left to the TLS library";

/// What is said of TLS 1.3 beside a list that has no suite for it. The list of
/// OpenSSL is for "TLSv1.2 and below" (SSL_CTX_set_cipher_list(3)), and in Java
/// one list is for all versions.
const FOR_OLDER: &str =
    "the list of cipher suites in this file is for TLS 1.2 and earlier: the TLS \
                         library decides which ones TLS 1.3 uses, unless they are set elsewhere";

/// What `all` means in a list of versions.
const ALL_VERSIONS: &str =
    "\"all\" is read as TLS 1.0 and later: what it stands for depends on the TLS \
     library";

/// A version of SSL or TLS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Version {
    Ssl2,
    Ssl3,
    Tls10,
    Tls11,
    Tls12,
    Tls13,
}

/// The name of a block, by the line that opens it. In a program other
/// statements can stand in front of it on the same line
/// (`key := "..."; c := &tls.Config{`), and a text in quotes can be a
/// password: neither of them reaches an output.
pub(super) fn block_name(raw: &str, in_program: bool) -> String {
    if raw.starts_with('<') {
        return raw.trim_matches(['<', '>']).to_string();
    }
    let text = raw.trim_end_matches('{').trim();
    let text = text.rsplit([';', '{', '}']).next().unwrap_or(text).trim();
    if !in_program && !text.contains('=') {
        return text.to_string();
    }
    let mut name = String::with_capacity(text.len());
    let mut open = None;
    for c in text.chars() {
        match open {
            Some(sign) if c == sign => {
                name.push_str("...");
                name.push(c);
                open = None;
            }
            Some(_) => {}
            None => {
                name.push(c);
                if matches!(c, '"' | '\'' | '`') {
                    open = Some(c);
                }
            }
        }
    }
    if open.is_some() {
        name.push_str("...");
    }
    name
}

/// What is said of the versions in a list that must not be used any more:
/// all of them, the oldest first.
pub(crate) fn weak_versions(versions: &[Version]) -> Option<String> {
    let mut old: Vec<Version> = versions
        .iter()
        .copied()
        .filter(|v| v.weak().is_some())
        .collect();
    old.sort_unstable();
    old.dedup();
    match old.as_slice() {
        [] => None,
        [one] => one.weak().map(Into::into),
        [first @ .., last] => {
            let first: Vec<&str> = first.iter().map(|v| v.label()).collect();
            Some(format!(
                "{} and {} are enabled",
                first.join(", "),
                last.label()
            ))
        }
    }
}

/// Whether a cipher suite can be used from TLS 1.2 on only: those that
/// encrypt and sign in one step (RFC 5288, 5289, 6655, 7905), and those whose
/// HMAC is made with SHA-256 or SHA-384 (RFC 5246, appendix A.5). The latter
/// with a key that both sides have already work with older versions (RFC 5487,
/// RFC 5489).
fn needs_tls12(name: &str) -> bool {
    let name = name.to_ascii_uppercase().replace('-', "_");
    ["GCM", "CCM", "CHACHA20"]
        .iter()
        .any(|way| name.contains(way))
        || (!name.contains("PSK") && (name.ends_with("_SHA256") || name.ends_with("_SHA384")))
}

/// Whether a name of a suite has the form of TLS 1.3 (RFC 8446, appendix B.4).
fn is_name_of_13(name: &str) -> bool {
    name.starts_with("TLS_") && !name.contains("_WITH_")
}

/// Whether a version can use a suite: one of TLS 1.3 is for that version
/// alone, and some of the others need TLS 1.2.
fn can_use(version: Version, of_13: bool, needs_12: bool) -> bool {
    (version == Version::Tls13) == of_13 && (version >= Version::Tls12 || !needs_12)
}

impl Version {
    /// The versions a TLS library may still implement. SSL 2.0 is left out:
    /// it is reported only when a file enables it by name.
    const SUPPORTED: [Self; 5] = [
        Self::Ssl3,
        Self::Tls10,
        Self::Tls11,
        Self::Tls12,
        Self::Tls13,
    ];

    pub(crate) fn number(self) -> &'static str {
        match self {
            Self::Ssl2 => "2.0",
            Self::Ssl3 => "3.0",
            Self::Tls10 => "1.0",
            Self::Tls11 => "1.1",
            Self::Tls12 => "1.2",
            Self::Tls13 => "1.3",
        }
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Ssl2 => "SSL 2.0",
            Self::Ssl3 => "SSL 3.0",
            Self::Tls10 => "TLS 1.0",
            Self::Tls11 => "TLS 1.1",
            Self::Tls12 => "TLS 1.2",
            Self::Tls13 => "TLS 1.3",
        }
    }

    /// Why a version must not be offered, for the versions that RFC 9325
    /// section 3.1.1 rules out.
    pub(crate) fn weak(self) -> Option<&'static str> {
        match self {
            Self::Ssl2 => Some("SSL 2.0 is enabled"),
            Self::Ssl3 => Some("SSL 3.0 is enabled"),
            Self::Tls10 => Some("TLS 1.0 is enabled"),
            Self::Tls11 => Some("TLS 1.1 is enabled"),
            Self::Tls12 | Self::Tls13 => None,
        }
    }

    /// A version written any of the usual ways: `TLSv1.2`, `tls1.2`,
    /// `TLSv1_2`, `VersionTLS12`, `tls.VersionTLS12`, `SSLv3`, `1.2`.
    pub(crate) fn parse(word: &str) -> Option<Self> {
        let lower = word.trim().to_ascii_lowercase();
        let lower = match lower.split_once(".version") {
            Some((package, version)) if is_package(package) => version,
            _ => lower.strip_prefix("version").unwrap_or(&lower),
        };
        let ssl = lower.starts_with("ssl");
        let tls = lower.starts_with("tls");
        let body = lower
            .strip_prefix("tls")
            .or_else(|| lower.strip_prefix("ssl"))
            .unwrap_or(lower);
        let body = body.strip_prefix('v').unwrap_or(body);
        if body.is_empty()
            || !body
                .chars()
                .all(|c| c.is_ascii_digit() || matches!(c, '.' | '_'))
        {
            return None;
        }
        let digits: String = body.chars().filter(char::is_ascii_digit).collect();
        match (ssl, tls, digits.as_str()) {
            (true, _, "2" | "20") => Some(Self::Ssl2),
            (true, _, "3" | "30") => Some(Self::Ssl3),
            (false, true, "1" | "10") => Some(Self::Tls10),
            (false, true, "11") => Some(Self::Tls11),
            (false, true, "12") => Some(Self::Tls12),
            (false, true, "13") => Some(Self::Tls13),
            (false, false, "10") if body == "1.0" => Some(Self::Tls10),
            (false, false, "11") if body == "1.1" => Some(Self::Tls11),
            (false, false, "12") if body == "1.2" => Some(Self::Tls12),
            (false, false, "13") if body == "1.3" => Some(Self::Tls13),
            _ => None,
        }
    }
}

/// What a setting holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// A list of versions, with `all`, `+`, `-` and `!` forms
    Protocols,
    MinVersion,
    MaxVersion,
    /// An OpenSSL cipher list (TLS 1.2 and earlier)
    CipherString,
    /// Apache's `SSLCipherSuite`, which may start with a protocol word
    ApacheCiphers,
    /// TLS 1.3 cipher suites, separated by colons
    Suites13,
    /// A list of cipher suite names
    SuiteList,
    /// Groups in one value, separated by colons
    Groups,
    /// Groups as a list
    GroupList,
    /// Signature schemes in one value
    SigAlgs,
    /// Signature schemes as a list
    SigAlgList,
    /// An OpenSSL configuration command: a name, then its value
    ConfCommand,
    /// lighttpd's list of OpenSSL configuration commands
    Lighttpd,
    /// A switch that turns one version on
    Enable(Version),
    /// HAProxy's option words
    HaOptions,
    /// An HAProxy `bind` line
    HaBind,
    /// Caddy's `protocols <min> [<max>]`
    CaddyProtocols,
    /// The JDK's list of disabled TLS algorithms
    JavaDisabled,
    /// Postfix's cipher grade (`high`, `medium`, `low`, `export`, `null`)
    Grade,
    /// OpenVPN's data channel ciphers (`cipher`, `data-ciphers`)
    DataCiphers,
    /// OpenVPN's data channel HMAC digest (`auth`)
    DataAuth,
    /// Kept as a fact, with no further reading
    Note,
    /// The start of a group of settings in a file without blocks
    Context,
}

struct Directive {
    /// The name in lower case
    key: &'static str,
    /// The separator the product uses, when it tells two products apart
    sep: Option<Sep>,
    /// The product. Empty for a name that several products share.
    product: &'static str,
    kind: Kind,
    /// Whether the name alone shows that the file configures TLS
    anchor: bool,
    /// Other products give a setting the same name: it is this one's only
    /// where the file says so ([`SIGNS`])
    shared: bool,
}

const fn d(key: &'static str, sep: Option<Sep>, product: &'static str, kind: Kind) -> Directive {
    Directive {
        key,
        sep,
        product,
        kind,
        anchor: true,
        shared: false,
    }
}

/// A name that shows that the file configures TLS, and not for which product.
const fn s(key: &'static str, sep: Option<Sep>, product: &'static str, kind: Kind) -> Directive {
    Directive {
        key,
        sep,
        product,
        kind,
        anchor: true,
        shared: true,
    }
}

/// A name that is too common to show on its own that a file configures TLS.
const fn g(key: &'static str, sep: Option<Sep>, product: &'static str, kind: Kind) -> Directive {
    Directive {
        key,
        sep,
        product,
        kind,
        anchor: false,
        shared: false,
    }
}

/// The same for a name that other products have too.
const fn gs(key: &'static str, sep: Option<Sep>, product: &'static str, kind: Kind) -> Directive {
    Directive {
        key,
        sep,
        product,
        kind,
        anchor: false,
        shared: true,
    }
}

const SP: Option<Sep> = Some(Sep::Space);
const EQ: Option<Sep> = Some(Sep::Assign);
const CO: Option<Sep> = Some(Sep::Colon);
const ANY: Option<Sep> = None;

pub(super) const NGINX: &str = "nginx";
pub(super) const NGINX_UP: &str = "nginx (connection to the upstream)";
pub(super) const APACHE: &str = "Apache httpd";
pub(super) const APACHE_PROXY: &str = "Apache httpd (proxy connection)";
const HAPROXY: &str = "HAProxy";
/// Two servers that `tools.rs` reads.
pub(super) const RADIUS: &str = "FreeRADIUS";
pub(super) const IBM_HTTP_SERVER: &str = "IBM HTTP Server";
pub(super) const IBM_HTTP_PROXY: &str = "IBM HTTP Server (proxy connection)";
/// The server of Asterisk, which `services/programs.rs` reads.
pub(super) const ASTERISK: &str = "Asterisk";
const HAPROXY_SRV: &str = "HAProxy (connection to servers)";
const OPENSSL: &str = "OpenSSL configuration";
pub(super) const DOVECOT: &str = "Dovecot";
pub(super) const VSFTPD: &str = "vsftpd";
const NRPE: &str = "NRPE";
pub(super) const PGPOOL: &str = "Pgpool-II";
pub(super) const POSTFIX_SRV: &str = "Postfix (server)";
pub(super) const POSTFIX_CLI: &str = "Postfix (client)";
/// Postfix has a list for mail that may also go without TLS, and one for mail
/// that must not.
pub(super) const POSTFIX_SRV_MUST: &str = "Postfix (server, mandatory TLS)";
pub(super) const POSTFIX_CLI_MUST: &str = "Postfix (client, mandatory TLS)";
pub(super) const POSTFIX: &str = "Postfix";
pub(super) const POSTGRES: &str = "PostgreSQL";
pub(super) const MYSQL: &str = "MySQL or MariaDB";
pub(super) const REDIS: &str = "Redis";
const OPENVPN: &str = "OpenVPN";
pub(super) const LIGHTTPD: &str = "lighttpd";
const STUNNEL: &str = "stunnel";
const ENVOY: &str = "Envoy";
const CADDY: &str = "Caddy";
const TRAEFIK: &str = "Traefik";
pub(super) const ISTIO: &str = "Istio";
const GO: &str = "Go server";
/// The three programs have the same block for a listener, with the same names.
pub(super) const VAULT: &str = "Vault, OpenBao or Boundary";
/// `tls.Config` in a Go program, whose fields have the names that Traefik
/// uses
const GO_CODE: &str = "Go program";
const JAVA: &str = "Java security properties";
/// The property for the groups is one of the system, not of the file
/// `java.security` (`NamedGroup.java` of the JDK: `System.getProperty`)
const JAVA_SYSTEM: &str = "Java system properties";
const JAVA_GROUPS: &str = "jdk.tls.namedgroups";
pub(super) const GENERIC: &str = "TLS settings";

static DIRECTIVES: &[Directive] = &[
    // nginx
    d("ssl_protocols", SP, NGINX, Kind::Protocols),
    d("ssl_ciphers", SP, NGINX, Kind::CipherString),
    d("ssl_ecdh_curve", SP, NGINX, Kind::Groups),
    d("ssl_conf_command", SP, NGINX, Kind::ConfCommand),
    g("ssl_prefer_server_ciphers", SP, NGINX, Kind::Note),
    g("ssl_dhparam", SP, NGINX, Kind::Note),
    g("ssl_session_tickets", SP, NGINX, Kind::Note),
    d("proxy_ssl_protocols", SP, NGINX_UP, Kind::Protocols),
    d("proxy_ssl_ciphers", SP, NGINX_UP, Kind::CipherString),
    d("proxy_ssl_conf_command", SP, NGINX_UP, Kind::ConfCommand),
    d("grpc_ssl_protocols", SP, NGINX_UP, Kind::Protocols),
    d("grpc_ssl_ciphers", SP, NGINX_UP, Kind::CipherString),
    d("uwsgi_ssl_protocols", SP, NGINX_UP, Kind::Protocols),
    d("uwsgi_ssl_ciphers", SP, NGINX_UP, Kind::CipherString),
    // Apache httpd
    d("sslprotocol", SP, APACHE, Kind::Protocols),
    d("sslciphersuite", SP, APACHE, Kind::ApacheCiphers),
    d("sslopensslconfcmd", SP, APACHE, Kind::ConfCommand),
    g("sslhonorcipherorder", SP, APACHE, Kind::Note),
    g("sslcompression", SP, APACHE, Kind::Note),
    g("sslsessiontickets", SP, APACHE, Kind::Note),
    g("sslinsecurerenegotiation", SP, APACHE, Kind::Note),
    d("sslproxyprotocol", SP, APACHE_PROXY, Kind::Protocols),
    d("sslproxyciphersuite", SP, APACHE_PROXY, Kind::ApacheCiphers),
    // HAProxy
    d("ssl-default-bind-ciphers", SP, HAPROXY, Kind::CipherString),
    d("ssl-default-bind-ciphersuites", SP, HAPROXY, Kind::Suites13),
    d("ssl-default-bind-curves", SP, HAPROXY, Kind::Groups),
    d("ssl-default-bind-sigalgs", SP, HAPROXY, Kind::SigAlgs),
    d("ssl-default-bind-options", SP, HAPROXY, Kind::HaOptions),
    d(
        "ssl-default-server-ciphers",
        SP,
        HAPROXY_SRV,
        Kind::CipherString,
    ),
    d(
        "ssl-default-server-ciphersuites",
        SP,
        HAPROXY_SRV,
        Kind::Suites13,
    ),
    d("ssl-default-server-curves", SP, HAPROXY_SRV, Kind::Groups),
    d("ssl-default-server-sigalgs", SP, HAPROXY_SRV, Kind::SigAlgs),
    d(
        "ssl-default-server-options",
        SP,
        HAPROXY_SRV,
        Kind::HaOptions,
    ),
    g("bind", SP, HAPROXY, Kind::HaBind),
    g("tune.ssl.default-dh-param", SP, HAPROXY, Kind::Note),
    // OpenSSL configuration
    d("minprotocol", EQ, OPENSSL, Kind::MinVersion),
    d("maxprotocol", EQ, OPENSSL, Kind::MaxVersion),
    d("cipherstring", EQ, OPENSSL, Kind::CipherString),
    d("signaturealgorithms", EQ, OPENSSL, Kind::SigAlgs),
    g("groups", EQ, OPENSSL, Kind::Groups),
    g("curves", EQ, OPENSSL, Kind::Groups),
    // Dovecot
    d("ssl_min_protocol", EQ, DOVECOT, Kind::MinVersion),
    s("ssl_cipher_list", EQ, DOVECOT, Kind::CipherString),
    s("ssl_cipher_suites", EQ, DOVECOT, Kind::Suites13),
    d("ssl_curve_list", EQ, DOVECOT, Kind::Groups),
    s("ssl_protocols", EQ, DOVECOT, Kind::Protocols),
    // Postfix
    d("smtpd_tls_protocols", EQ, POSTFIX_SRV, Kind::Protocols),
    d(
        "smtpd_tls_mandatory_protocols",
        EQ,
        POSTFIX_SRV_MUST,
        Kind::Protocols,
    ),
    d("smtpd_tls_ciphers", EQ, POSTFIX_SRV, Kind::Grade),
    d(
        "smtpd_tls_mandatory_ciphers",
        EQ,
        POSTFIX_SRV_MUST,
        Kind::Grade,
    ),
    g("smtpd_tls_exclude_ciphers", EQ, POSTFIX_SRV, Kind::Note),
    g("smtpd_tls_eecdh_grade", EQ, POSTFIX_SRV, Kind::Note),
    d("smtp_tls_protocols", EQ, POSTFIX_CLI, Kind::Protocols),
    d(
        "smtp_tls_mandatory_protocols",
        EQ,
        POSTFIX_CLI_MUST,
        Kind::Protocols,
    ),
    d("smtp_tls_ciphers", EQ, POSTFIX_CLI, Kind::Grade),
    d(
        "smtp_tls_mandatory_ciphers",
        EQ,
        POSTFIX_CLI_MUST,
        Kind::Grade,
    ),
    d("tls_high_cipherlist", EQ, POSTFIX, Kind::CipherString),
    d("tls_medium_cipherlist", EQ, POSTFIX, Kind::CipherString),
    d("tls_eecdh_auto_curves", EQ, POSTFIX, Kind::Groups),
    d("tls_ffdhe_auto_groups", EQ, POSTFIX, Kind::Groups),
    // PostgreSQL
    d("ssl_min_protocol_version", EQ, POSTGRES, Kind::MinVersion),
    d("ssl_max_protocol_version", EQ, POSTGRES, Kind::MaxVersion),
    s("ssl_ciphers", EQ, POSTGRES, Kind::CipherString),
    d("ssl_tls13_ciphers", EQ, POSTGRES, Kind::Suites13),
    s("ssl_ecdh_curve", EQ, POSTGRES, Kind::Groups),
    d("ssl_groups", EQ, POSTGRES, Kind::Groups),
    // MySQL and MariaDB
    s("tls_version", EQ, MYSQL, Kind::Protocols),
    s("tls-version", EQ, MYSQL, Kind::Protocols),
    s("ssl_cipher", EQ, MYSQL, Kind::CipherString),
    s("ssl-cipher", EQ, MYSQL, Kind::CipherString),
    s("tls_ciphersuites", EQ, MYSQL, Kind::Suites13),
    s("tls-ciphersuites", EQ, MYSQL, Kind::Suites13),
    // Redis
    d("tls-protocols", SP, REDIS, Kind::Protocols),
    d("tls-ciphers", SP, REDIS, Kind::CipherString),
    d("tls-ciphersuites", SP, REDIS, Kind::Suites13),
    g("tls-prefer-server-ciphers", SP, REDIS, Kind::Note),
    // OpenVPN
    d("tls-version-min", SP, OPENVPN, Kind::MinVersion),
    d("tls-version-max", SP, OPENVPN, Kind::MaxVersion),
    d("tls-cipher", SP, OPENVPN, Kind::CipherString),
    d("tls-groups", SP, OPENVPN, Kind::Groups),
    g("ecdh-curve", SP, OPENVPN, Kind::Groups),
    g("data-ciphers", SP, OPENVPN, Kind::DataCiphers),
    g("data-ciphers-fallback", SP, OPENVPN, Kind::DataCiphers),
    g("ncp-ciphers", SP, OPENVPN, Kind::DataCiphers),
    g("cipher", SP, OPENVPN, Kind::DataCiphers),
    g("auth", SP, OPENVPN, Kind::DataAuth),
    // lighttpd
    d("ssl.cipher-list", EQ, LIGHTTPD, Kind::CipherString),
    d("ssl.openssl.ssl-conf-cmd", EQ, LIGHTTPD, Kind::Lighttpd),
    d("ssl.use-sslv2", EQ, LIGHTTPD, Kind::Enable(Version::Ssl2)),
    d("ssl.use-sslv3", EQ, LIGHTTPD, Kind::Enable(Version::Ssl3)),
    // stunnel
    s("sslversion", EQ, STUNNEL, Kind::Protocols),
    s("sslversionmin", EQ, STUNNEL, Kind::MinVersion),
    s("sslversionmax", EQ, STUNNEL, Kind::MaxVersion),
    // Envoy
    d("tls_minimum_protocol_version", CO, ENVOY, Kind::MinVersion),
    d("tls_maximum_protocol_version", CO, ENVOY, Kind::MaxVersion),
    g("ecdh_curves", CO, ENVOY, Kind::GroupList),
    g("signature_algorithms", CO, ENVOY, Kind::SigAlgList),
    g("tls_params", CO, ENVOY, Kind::Context),
    // Caddy (JSON)
    g("protocol_min", CO, CADDY, Kind::MinVersion),
    g("protocol_max", CO, CADDY, Kind::MaxVersion),
    // Traefik
    gs("minversion", ANY, TRAEFIK, Kind::MinVersion),
    gs("maxversion", ANY, TRAEFIK, Kind::MaxVersion),
    gs("curvepreferences", ANY, TRAEFIK, Kind::GroupList),
    // Go servers: flags and component configuration
    d("tls-min-version", EQ, GO, Kind::MinVersion),
    d("tls-cipher-suites", EQ, GO, Kind::SuiteList),
    d("tlsminversion", CO, GO, Kind::MinVersion),
    d("tlsciphersuites", CO, GO, Kind::SuiteList),
    // Istio: a gateway, a destination rule and the settings of the mesh
    s("minprotocolversion", CO, ISTIO, Kind::MinVersion),
    s("maxprotocolversion", CO, ISTIO, Kind::MaxVersion),
    // Names that many programs use and that say what they are: Vault, Consul
    // and Nomad, Telegraf, Grafana, and the resources of Azure and Google
    // Cloud in Terraform, ARM templates and Bicep
    d("tls_min_version", ANY, GENERIC, Kind::MinVersion),
    d("tls_max_version", ANY, GENERIC, Kind::MaxVersion),
    d("tls_cipher_suites", ANY, GENERIC, Kind::SuiteList),
    // xrdp.ini(5): "The format of this parameter is equivalent to which
    // openssl(1) ciphers subcommand accepts."
    d("tls_ciphers", EQ, GENERIC, Kind::CipherString),
    d("min_tls_version", ANY, GENERIC, Kind::MinVersion),
    d("minimum_tls_version", ANY, GENERIC, Kind::MinVersion),
    d("mintlsversion", ANY, GENERIC, Kind::MinVersion),
    d("minimumtlsversion", ANY, GENERIC, Kind::MinVersion),
    g("custom_features", EQ, GENERIC, Kind::SuiteList),
    g("post_quantum_key_exchange", EQ, GENERIC, Kind::Note),
    // Names that several products share: the file decides the product.
    g("cipher_suites", CO, "", Kind::SuiteList),
    g("ciphersuites", CO, "", Kind::SuiteList),
    g("ciphersuites", EQ, "", Kind::SuiteList),
    g("curves", CO, "", Kind::GroupList),
    // Java security properties
    d("jdk.tls.disabledalgorithms", EQ, JAVA, Kind::JavaDisabled),
    d(JAVA_GROUPS, EQ, JAVA_SYSTEM, Kind::Groups),
    g("jdk.certpath.disabledalgorithms", EQ, JAVA, Kind::Note),
    g("jdk.jar.disabledalgorithms", EQ, JAVA, Kind::Note),
    g("jdk.tls.legacyalgorithms", EQ, JAVA, Kind::Note),
    g("crypto.policy", EQ, JAVA, Kind::Note),
];

static CADDY_PROTOCOLS: Directive = d("protocols", SP, CADDY, Kind::CaddyProtocols);
static CADDY_CIPHERS: Directive = d("ciphers", SP, CADDY, Kind::SuiteList);
static CADDY_CURVES: Directive = d("curves", SP, CADDY, Kind::GroupList);

static STUNNEL_CIPHERS: Directive = gs("ciphers", EQ, STUNNEL, Kind::CipherString);
/// The TLS 1.3 suites in a configuration of OpenSSL (`SSL_CONF_cmd`(3)). The
/// same word is used elsewhere, so it counts for OpenSSL only beside a
/// setting that is OpenSSL's own.
static OPENSSL_SUITES: Directive = d("ciphersuites", EQ, OPENSSL, Kind::Suites13);
static STUNNEL_SUITES: Directive = gs("ciphersuites", EQ, STUNNEL, Kind::Suites13);
static STUNNEL_CURVES: Directive = gs("curves", EQ, STUNNEL, Kind::Groups);

/// What says that a file belongs to one of the products that give a setting
/// the same name.
struct Signs {
    product: &'static str,
    /// How the name of its file starts, or the name of the folder it is in
    names: &'static [&'static str],
    /// Settings that of these products only this one has
    settings: &'static [&'static str],
}

/// `ssl_ciphers =` stands in the files of PostgreSQL, Pgpool-II and vsftpd,
/// `ssl_cipher_list =` in those of Dovecot and NRPE. So a name that several
/// products use names none of them by itself. From the manuals of each
/// product; sqlnet.ora and listener.ora of Oracle, which share names with
/// Dovecot, have a reader of their own.
static SIGNS: &[Signs] = &[
    Signs {
        product: ISTIO,
        names: &["istio"],
        settings: &[],
    },
    Signs {
        product: VSFTPD,
        names: &["vsftpd"],
        settings: &[
            "ssl_enable",
            "ssl_sslv2",
            "ssl_sslv3",
            "ssl_tlsv1",
            "ssl_tlsv1_1",
            "ssl_tlsv1_2",
            "ssl_tlsv1_3",
            "force_local_data_ssl",
            "force_local_logins_ssl",
            "require_ssl_reuse",
            "rsa_cert_file",
        ],
    },
    Signs {
        product: NRPE,
        names: &["nrpe"],
        settings: &[
            "nrpe_user",
            "dont_blame_nrpe",
            "ssl_use_adh",
            "ssl_client_certs",
            "ssl_logging",
            "ssl_cacert_file",
            "ssl_privatekey_file",
        ],
    },
    Signs {
        product: PGPOOL,
        names: &["pgpool"],
        settings: &["backend_hostname0", "backend_clustering_mode", "pcp_port"],
    },
    Signs {
        product: POSTGRES,
        names: &["postgresql", "postgres"],
        settings: &[
            "ssl_min_protocol_version",
            "ssl_max_protocol_version",
            "ssl_tls13_ciphers",
            "ssl_groups",
            "ssl_passphrase_command",
            "ssl_crl_dir",
            "shared_buffers",
            "wal_level",
            "hba_file",
        ],
    },
    Signs {
        product: DOVECOT,
        names: &["dovecot", "10-ssl.conf"],
        settings: &[
            "ssl_min_protocol",
            "ssl_curve_list",
            "ssl_dh_parameters_length",
            "ssl_client_ca_dir",
            "ssl_client_ca_file",
            "ssl_verify_client_cert",
            "ssl_server_cert_file",
            "ssl_server_key_file",
            "ssl_server_dh_file",
            "mail_location",
            "auth_mechanisms",
        ],
    },
    Signs {
        product: MYSQL,
        names: &["my.cnf", "my.ini", "mysql", "mariadb"],
        settings: &[
            "ssl-ca",
            "ssl-cert",
            "ssl-key",
            "require_secure_transport",
            "require-secure-transport",
            "innodb_buffer_pool_size",
        ],
    },
    Signs {
        product: STUNNEL,
        names: &["stunnel"],
        settings: &["accept", "connect", "verifychain", "verifypeer"],
    },
    Signs {
        product: TRAEFIK,
        names: &["traefik"],
        settings: &["snistrict", "certresolver", "certificatesresolvers"],
    },
];

/// The products of [`SIGNS`] that a file belongs to by its name, its folder
/// or its own settings, the one that the name says first.
fn products_shown(lines: &[Line], rel: &str) -> Vec<&'static str> {
    let lower = rel.to_ascii_lowercase().replace('\\', "/");
    let mut parts: Vec<&str> = lower.split(['/', '!']).collect();
    let file = parts.pop().unwrap_or("");
    let named = |signs: &Signs| {
        signs
            .names
            .iter()
            .any(|name| file.starts_with(name) || parts.iter().any(|part| part.starts_with(name)))
    };
    let set = |signs: &Signs, line: &Line, key: &str| {
        signs.settings.contains(&key)
            || match signs.product {
                // `ssl_cert = </etc/ssl/cert.pem`: the sign stands for the
                // content of the file.
                DOVECOT => {
                    line.sep == Sep::Assign
                        && matches!(key, "ssl_cert" | "ssl_key" | "ssl_dh" | "ssl_ca")
                        && line.value.starts_with('<')
                }
                MYSQL => ["[mysql", "[mariadb", "[client-server]"]
                    .iter()
                    .any(|section| line.raw.starts_with(section)),
                // `apiVersion: networking.istio.io/v1`, also behind a quote
                // mark.
                ISTIO => line.raw.contains("istio.io/") && line.raw.contains("apiVersion"),
                // The names of Go for the versions, as Traefik writes them:
                // without the package that a program of Go puts in front.
                TRAEFIK => {
                    key == "minversion" && conftext::unquote(&line.value).starts_with("VersionTLS")
                }
                _ => false,
            }
    };
    let mut shown: Vec<&'static str> = Vec::new();
    for signs in SIGNS.iter().filter(|signs| named(signs)) {
        shown.push(signs.product);
    }
    for line in lines {
        let key = line.key_lower();
        let raw = line.raw.as_str();
        // What `set` asks for besides the names of settings
        let other = matches!(
            key.as_str(),
            "ssl_cert" | "ssl_key" | "ssl_dh" | "ssl_ca" | "minversion"
        ) || raw.starts_with('[')
            || raw.contains("istio.io/");
        if !other && !SIGNS_BY_SETTING.contains(key.as_str()) {
            continue;
        }
        for signs in SIGNS {
            if !shown.contains(&signs.product) && set(signs, line, &key) {
                shown.push(signs.product);
            }
        }
    }
    shown
}

/// The names of all settings in [`SIGNS`].
static SIGNS_BY_SETTING: LazyLock<HashSet<&str>> = LazyLock::new(|| {
    SIGNS
        .iter()
        .flat_map(|signs| signs.settings.iter().copied())
        .collect()
});

/// The words that start a section of an HAProxy configuration.
const HAPROXY_SECTIONS: &[&str] = &["global", "defaults", "frontend", "backend", "listen"];

/// File extensions of documents and source code. A setting found there is a
/// mention, not a configuration.
const NOT_CONFIGURATION: &[&str] = &[
    "md", "markdown", "rst", "adoc", "txt", "html", "htm", "c", "h", "cc", "cpp", "hpp", "py",
    "rs", "go", "js", "ts", "java", "kt", "rb", "php", "pl", "pm", "lua", "sh", "bash", "zsh",
    "ps1", "bat", "diff", "patch", "log", "tex", "org", "cs", "swift", "scala",
];

/// The extensions of documents in which text stands around the settings.
const PROSE: &[&str] = &[
    "md", "markdown", "mdx", "rst", "adoc", "asciidoc", "txt", "html", "htm", "org", "tex",
];

/// Whether an entry for TLS settings is a part of the program in whose code it
/// stands (the `tls.Config` of a Go program, a `minVersion` of Node.js), and
/// not the text of a settings file in a string or in a document.
pub(crate) fn is_of_the_code(asset: &crate::model::Asset) -> bool {
    let product = asset.properties.get("tls.product").map(String::as_str);
    let Some(place) = asset.occurrences.first() else {
        return false;
    };
    let ending = extension(&place.location);
    let ending = ending.as_str();
    let code = NOT_CONFIGURATION.contains(&ending)
        && !PROSE.contains(&ending)
        && !matches!(ending, "log" | "diff" | "patch");
    let of_go = is_program_of_go(&place.location);
    asset.basis == Basis::Mentioned
        && match product {
            Some(GO_CODE) => of_go,
            // In a Go program they stand in a text: what its code sets is
            // named after the program.
            Some(TRAEFIK | GENERIC) => code && !of_go,
            _ => false,
        }
}

/// The extensions of a text from which another file is made.
const TEMPLATES: &[&str] = &[
    "tmpl", "tpl", "template", "j2", "jinja", "jinja2", "mustache", "erb",
];

/// Whether a file is a program of Go by its name, or a text from which one is
/// made (`server.go.tmpl`). A site can have a name like `www.example.go.jp`.
fn is_program_of_go(name: &str) -> bool {
    let ending = extension(name);
    let of_a_template = || {
        TEMPLATES.contains(&ending.as_str())
            && name
                .rsplit_once('.')
                .is_some_and(|(before, _)| extension(before) == "go")
    };
    ending == "go" || of_a_template()
}

/// What starts and ends an example in a document.
const FENCES: [&str; 2] = ["```", "~~~"];

/// The extension of a file name, in lower case.
fn extension(name: &str) -> String {
    name.rsplit_once('.')
        .map_or_else(String::new, |(_, ext)| ext.to_ascii_lowercase())
}

fn clip(text: &str) -> String {
    conftext::shown(text, MAX_FACT)
}

/// The TLS settings of one block of one product.
#[derive(Debug, Default)]
struct Settings {
    product: &'static str,
    /// The block the settings stand in. Empty for the top of the file.
    context: String,
    /// The line of the first setting
    line: u32,
    explicit: Option<BTreeSet<Version>>,
    also: BTreeSet<Version>,
    disabled: BTreeSet<Version>,
    min: Option<Version>,
    max: Option<Version>,
    all_word: bool,
    // The protocol belongs to the block. Each value carries its own line.
    cipher_strings: Vec<(u32, String)>,
    suites13: Vec<(u32, String)>,
    suite_names: Vec<(u32, String)>,
    groups: Vec<(u32, String)>,
    sigalgs: Vec<(u32, String)>,
    data_ciphers: Vec<(u32, String)>,
    data_auth: Vec<(u32, String)>,
    notes: BTreeMap<String, String>,
    java_disabled: Option<Vec<String>>,
    /// Algorithms that a setting names for a use of their own, each with its
    /// line: the size of the parameters for Diffie-Hellman, for example
    more: Vec<(u32, &'static str, AlgorithmSpec)>,
    /// The files that hold for the block, for certificates and keys
    files: Vec<crate::model::NamedFile>,
    /// A setting was seen whose name alone shows the file configures TLS
    anchored: bool,
    /// A list was longer than this reader takes
    cut: bool,
    /// The settings that were read, by the variable that each sets
    set: BTreeMap<&'static str, Set>,
    /// The settings that do not count, each with its line and the reason
    void: Vec<String>,
    /// Where another block of the same product sets what this one leaves out
    elsewhere: Elsewhere,
    /// The line of the first setting for ciphers whose name this reader does
    /// not know. The name itself is not repeated: in a file that is broken a
    /// key can be glued to it.
    not_known: Option<u32>,
    /// The settings stand in the code of a program
    in_code: bool,
    /// The line that gives a tunnel of OpenVPN one static key and no TLS
    static_key: Option<u32>,
}

/// The first line of a file that sets the versions, the cipher suites and the
/// groups of a product.
#[derive(Debug, Clone, Copy, Default)]
struct Elsewhere {
    versions: Option<u32>,
    suites: Option<u32>,
    groups: Option<u32>,
}

impl Elsewhere {
    /// Say that a block does not have a setting: the file has none, or a line
    /// of another block does.
    fn missing(line: Option<u32>, what: &str) -> String {
        match line {
            Some(line) => {
                format!("this block has no setting for the {what}, line {line} of the file has one")
            }
            None => format!("no setting for the {what} was found in this file"),
        }
    }
}

/// The line that sets a variable.
#[derive(Debug, Clone, Copy)]
struct Set {
    line: u32,
    kind: Kind,
}

/// TLS settings that another reader takes from a file of a form of its own.
/// They are reported as those of this reader are.
pub(super) struct Block(Settings);

impl Block {
    pub(super) fn new(product: &'static str) -> Self {
        Self(Settings {
            product,
            anchored: true,
            ..Settings::default()
        })
    }

    /// The settings, whose place is the first line that states one.
    fn at(&mut self, line: u32) -> &mut Settings {
        if self.0.line == 0 {
            self.0.line = line;
        }
        &mut self.0
    }

    /// Versions as a list, with `all`, `+` and `-`.
    pub(super) fn versions(&mut self, line: u32, value: &str) {
        protocol_words(value, self.at(line));
    }

    pub(super) fn min(&mut self, line: u32, value: &str) {
        self.at(line).min = Version::parse(value);
    }

    pub(super) fn max(&mut self, line: u32, value: &str) {
        self.at(line).max = Version::parse(value);
    }

    pub(super) fn disable(&mut self, line: u32, value: &str) {
        if let Some(version) = Version::parse(value) {
            let settings = self.at(line);
            settings.also.remove(&version);
            settings.disabled.insert(version);
        }
    }

    /// A version that is on beside those that the product has by itself.
    pub(super) fn enable(&mut self, line: u32, value: &str) {
        if let Some(version) = Version::parse(value) {
            let settings = self.at(line);
            settings.disabled.remove(&version);
            settings.also.insert(version);
        }
    }

    /// An OpenSSL cipher list.
    pub(super) fn ciphers(&mut self, line: u32, value: &str) {
        self.at(line).cipher_strings.push((line, value.to_string()));
    }

    /// The name of one cipher suite.
    pub(super) fn suite(&mut self, line: u32, name: &str) {
        self.at(line).suite_names.push((line, name.to_string()));
    }

    pub(super) fn suites13(&mut self, line: u32, value: &str) {
        self.at(line).suites13.push((line, value.to_string()));
    }

    pub(super) fn groups(&mut self, line: u32, value: &str) {
        self.at(line).groups.push((line, value.to_string()));
    }

    pub(super) fn note(&mut self, line: u32, name: &str, value: &str) {
        self.at(line)
            .notes
            .insert(name.to_string(), value.to_string());
    }

    /// A line of the file that does not count, and why.
    pub(super) fn not_counted(&mut self, why: String) {
        self.0.void.push(why);
    }

    /// A word in the place of a version that is none.
    pub(super) fn unknown_versions(&mut self, line: u32, word: &str) {
        self.at(line).unknown_versions(word);
    }

    /// Report the settings, when there is one.
    pub(super) fn emit(self, rel: &str, out: &mut Found) {
        if self.0.line > 0 && (self.0.has_content() || !self.0.notes.is_empty()) {
            let name = rel.rsplit('/').next().unwrap_or(rel);
            emit(&self.0, &mut Report::new(rel, name, Basis::Read), out);
        }
    }
}

/// Whether the last line counts when a file sets one variable of a product
/// twice.
///
/// - OpenSSL: "If a name is repeated in the same section, then all but the
///   last value are ignored" (config(5)).
/// - Postfix: "When the same parameter is defined multiple times, only the
///   last instance is remembered" (postconf(5)).
/// - PostgreSQL: "If the file contains multiple entries for the same
///   parameter, all but the last one are ignored" (manual, 20.1).
/// - MySQL: "the last occurrence takes precedence" (manual, 6.2.2).
/// - Redis: "Redis always uses the last processed line as value of a
///   configuration directive" (redis.conf).
/// - Dovecot: a setting "can be updated later on in the configuration"
///   (manual, configuration file syntax).
/// - Apache httpd, HAProxy, OpenVPN and stunnel overwrite the value with each
///   line (`ssl_engine_config.c`, `cfgparse-ssl.c`, `options.c` of each).
/// - Java: `java.util.Properties` keeps the last value of a key.
/// - Vault, OpenBao and Boundary: HCL 1 decodes each line for one name into
///   the same field (`decodeStruct` in its `decoder.go`).
///
/// nginx takes `ssl_protocols` of two lines together and refuses the other
/// settings when they stand twice; lighttpd refuses them too. Of a product
/// that is not known, and of a document or a program, every line is kept.
fn last_counts(product: &str) -> bool {
    matches!(
        product,
        OPENSSL
            | POSTFIX
            | POSTFIX_SRV
            | POSTFIX_CLI
            | POSTFIX_SRV_MUST
            | POSTFIX_CLI_MUST
            | POSTGRES
            | MYSQL
            | REDIS
            | DOVECOT
            | APACHE
            | APACHE_PROXY
            | HAPROXY
            | HAPROXY_SRV
            | OPENVPN
            | STUNNEL
            | VAULT
            | JAVA
            | JAVA_SYSTEM
    )
}

/// The variable that a line sets: several names can set the same one. None
/// for settings that add up, and for facts that are only kept.
fn variable(dir: &Directive, value: &str) -> Option<&'static str> {
    let of_a_command = |name: &str| match name.to_ascii_lowercase().as_str() {
        "ciphersuites" => Some("suites13"),
        "cipherstring" => Some("ciphers"),
        "groups" | "curves" => Some("groups"),
        "signaturealgorithms" => Some("signature schemes"),
        "minprotocol" => Some("lowest version"),
        "maxprotocol" => Some("highest version"),
        _ => None,
    };
    let first = value.split_whitespace().next().unwrap_or("");
    Some(match (dir.kind, dir.key) {
        (Kind::ConfCommand, _) => return of_a_command(first),
        // Postfix has a variable for each of its names.
        (_, key) if dir.product.starts_with(POSTFIX) => key,
        // An old name of the same option, and two names that set the cipher
        // (`options.c` of OpenVPN).
        (Kind::DataCiphers, "ncp-ciphers") => "data-ciphers",
        (Kind::DataCiphers, "data-ciphers-fallback") => "cipher",
        (Kind::DataCiphers | Kind::DataAuth, key) => key,
        (Kind::Groups, key @ "ecdh-curve") => key,
        (Kind::ApacheCiphers, _) if Version::parse(first) == Some(Version::Tls13) => "suites13",
        (Kind::ApacheCiphers | Kind::CipherString, _) => "ciphers",
        (Kind::Suites13, _) => "suites13",
        // One text with all suites; other lists go on over several lines.
        (Kind::SuiteList, "tls_cipher_suites") => "suites",
        (Kind::Groups, _) => "groups",
        (Kind::SigAlgs, _) => "signature schemes",
        (Kind::Protocols, _) => "versions",
        (Kind::MinVersion, _) => "lowest version",
        (Kind::MaxVersion, _) => "highest version",
        (Kind::JavaDisabled, key) => key,
        _ => return None,
    })
}

/// The property for words that stand in the place of a version and are none.
const UNKNOWN_VERSIONS: &str = "tls.versions.notRecognised";

impl Settings {
    /// Make room for a line that sets a variable again. Returns whether the
    /// new line counts. `replaces` is for a line that says itself that it
    /// takes the place of the one before it.
    fn set_again(&mut self, name: &'static str, new: Set, replaces: bool) -> bool {
        let Some(old) = self.set.get(name).copied() else {
            self.set.insert(name, new);
            return true;
        };
        // The commands for OpenSSL are carried out when all other settings
        // are (`ngx_ssl_conf_commands`, `ssl_init_server_ctx` of httpd), so
        // they count wherever they stand.
        if old.kind == Kind::ConfCommand && new.kind != Kind::ConfCommand {
            self.void.push(format!(
                "line {} ({name}): the command in line {} counts",
                new.line, old.line
            ));
            return false;
        }
        if new.kind != Kind::ConfCommand && !last_counts(self.product) && !replaces {
            return true;
        }
        self.void.push(format!(
            "line {} ({name}): line {} sets it again, and the last one counts",
            old.line, new.line
        ));
        self.forget(old);
        self.set.insert(name, new);
        true
    }

    /// Keep words that stand in the place of a version and are none.
    fn unknown_versions(&mut self, words: &str) {
        self.notes.insert(UNKNOWN_VERSIONS.to_string(), clip(words));
    }

    /// Take out what a line has set.
    fn forget(&mut self, old: Set) {
        for list in [
            &mut self.cipher_strings,
            &mut self.suites13,
            &mut self.suite_names,
            &mut self.groups,
            &mut self.sigalgs,
            &mut self.data_ciphers,
            &mut self.data_auth,
        ] {
            list.retain(|(line, _)| *line != old.line);
        }
        match old.kind {
            Kind::Protocols => {
                self.explicit = None;
                self.disabled.clear();
                self.all_word = false;
                // `>=TLSv1.2` in the list is a bound as well.
                if !self.set.contains_key("lowest version") {
                    self.min = None;
                }
                if !self.set.contains_key("highest version") {
                    self.max = None;
                }
            }
            Kind::MinVersion => self.min = None,
            Kind::MaxVersion => self.max = None,
            Kind::JavaDisabled => {
                self.java_disabled = None;
                self.disabled.clear();
            }
            _ => {}
        }
    }

    /// Take in what a line of lighttpd changes besides its own commands.
    fn change(&mut self, change: lighttpd::Change) {
        for (line, name, value) in &change.gone {
            let stays = |entry: &(u32, String)| entry.0 != *line || entry.1 != *value;
            match name.to_ascii_lowercase().as_str() {
                "ciphersuites" => self.suites13.retain(stays),
                "cipherstring" => self.cipher_strings.retain(stays),
                "groups" | "curves" => self.groups.retain(stays),
                "signaturealgorithms" => self.sigalgs.retain(stays),
                "minprotocol" => self.min = None,
                "maxprotocol" => self.max = None,
                "protocol" => {
                    self.explicit = None;
                    self.disabled.clear();
                    self.all_word = false;
                }
                "options" => {
                    self.notes.remove("tls.setting.Options");
                }
                _ => {}
            }
        }
        for (line, name, value) in &change.taken_over {
            conf_command(name, value, *line, self);
        }
        self.void.extend(change.said);
        self.cut |= change.cut;
    }

    /// The lines of the settings that were read.
    fn lines(&self) -> BTreeSet<u32> {
        let mut lines = BTreeSet::from([self.line]);
        lines.extend(self.set.values().map(|set| set.line));
        for list in [
            &self.cipher_strings,
            &self.suites13,
            &self.suite_names,
            &self.groups,
            &self.sigalgs,
        ] {
            lines.extend(list.iter().map(|(line, _)| *line));
        }
        lines
    }

    fn has_content(&self) -> bool {
        self.explicit.is_some()
            || !self.also.is_empty()
            || !self.disabled.is_empty()
            || self.min.is_some()
            || self.max.is_some()
            || !self.cipher_strings.is_empty()
            || !self.suites13.is_empty()
            || !self.suite_names.is_empty()
            || !self.groups.is_empty()
            || !self.sigalgs.is_empty()
            || !self.data_ciphers.is_empty()
            || !self.data_auth.is_empty()
            || self.java_disabled.is_some()
            || self.static_key.is_some()
            || !self.more.is_empty()
            || !self.void.is_empty()
            || (self.product == STUNNEL && self.notes.contains_key("tls.versions"))
            || self.notes.contains_key(UNKNOWN_VERSIONS)
    }
}

/// Whether this product is nginx, which does not take the word for a version:
/// it knows the names of versions, and neither signs nor `all`
/// (`ngx_http_ssl_protocols` in `ngx_http_ssl_module.c`).
fn nginx_refuses(product: &str, word: &str) -> bool {
    matches!(product, NGINX | NGINX_UP)
        && (word.starts_with(['+', '-', '!']) || Version::parse(word).is_none())
}

/// Read a list of versions. Returns whether a version was recognised.
fn protocol_words(value: &str, s: &mut Settings) -> bool {
    let mut any = false;
    for (at, word) in conftext::words(value).into_iter().enumerate() {
        let first = at == 0;
        // It refuses the file, so such a word switches nothing on or off.
        if nginx_refuses(s.product, word) {
            continue;
        }
        let (minus, name) = match word.chars().next() {
            Some('+') => (false, word.get(1..).unwrap_or("")),
            Some('-' | '!') => (true, word.get(1..).unwrap_or("")),
            _ => (false, word),
        };
        // In Apache httpd a word with no sign replaces what stands before it
        // (`ssl_cmd_protocol_parse`: "overrides already set parameter(s)").
        let starts_again =
            is_apache(s.product) && name.len() == word.len() && Version::parse(name).is_some();
        if starts_again && !first {
            if let Some(before) = s.explicit.take().filter(|set| !set.is_empty()) {
                let before: Vec<&str> = before.iter().map(|v| v.label()).collect();
                s.void.push(format!(
                    "{}: {name} after it has no sign and replaces it",
                    before.join(", ")
                ));
            }
            s.disabled.clear();
            s.all_word = false;
        }
        if let Some(rest) = name.strip_prefix(">=") {
            if let Some(v) = Version::parse(rest) {
                s.min = Some(v);
                any = true;
            }
            continue;
        }
        if let Some(rest) = name.strip_prefix("<=") {
            if let Some(v) = Version::parse(rest) {
                s.max = Some(v);
                any = true;
            }
            continue;
        }
        if name.eq_ignore_ascii_case("all") {
            if minus {
                s.explicit = Some(BTreeSet::new());
            } else {
                // "all" stands for every version from TLS 1.0 on that the
                // TLS library still has.
                s.explicit.get_or_insert_with(BTreeSet::new).extend([
                    Version::Tls10,
                    Version::Tls11,
                    Version::Tls12,
                    Version::Tls13,
                ]);
                s.all_word = true;
            }
            any = true;
            continue;
        }
        let Some(v) = Version::parse(name) else {
            continue;
        };
        any = true;
        if minus {
            s.disabled.insert(v);
            if let Some(set) = &mut s.explicit {
                set.remove(&v);
            }
        } else {
            s.disabled.remove(&v);
            s.explicit.get_or_insert_with(BTreeSet::new).insert(v);
        }
    }
    any
}

/// Read one version. With `named`, the word must say TLS or SSL: used for
/// setting names that other software uses too, where `1.2` alone could be
/// the version of anything.
fn set_version(value: &str, slot: &mut Option<Version>, named: bool) -> bool {
    let word = conftext::words(value).into_iter().next().unwrap_or("");
    let lower = word.to_ascii_lowercase();
    if named && !lower.contains("tls") && !lower.contains("ssl") {
        return false;
    }
    match Version::parse(word) {
        Some(v) => {
            *slot = Some(v);
            true
        }
        None => false,
    }
}

/// An OpenSSL configuration command (`SSL_CONF_cmd`): its name and value.
fn conf_command(name: &str, value: &str, n: u32, s: &mut Settings) -> bool {
    let value = conftext::unquote(value);
    match name.trim().to_ascii_lowercase().as_str() {
        "ciphersuites" => {
            s.suites13.push((n, value.to_string()));
            true
        }
        "cipherstring" => {
            s.cipher_strings.push((n, value.to_string()));
            true
        }
        "groups" | "curves" => {
            s.groups.push((n, value.to_string()));
            true
        }
        "signaturealgorithms" => {
            s.sigalgs.push((n, value.to_string()));
            true
        }
        "minprotocol" => set_version(value, &mut s.min, false),
        "maxprotocol" => set_version(value, &mut s.max, false),
        "protocol" => protocol_words(value, s),
        "options" => {
            s.notes
                .insert("tls.setting.Options".to_string(), clip(value));
            false
        }
        _ => false,
    }
}

/// HAProxy's option words, as they stand after `ssl-default-bind-options`
/// or on a `bind` line.
fn haproxy_words(words: &[&str], bind: bool, n: u32, s: &mut Settings) -> bool {
    let mut any = false;
    let mut iter = words.iter().copied();
    while let Some(word) = iter.next() {
        match word {
            "ssl-min-ver" => {
                if let Some(v) = iter.next().and_then(Version::parse) {
                    s.min = Some(v);
                    any = true;
                }
            }
            "ssl-max-ver" => {
                if let Some(v) = iter.next().and_then(Version::parse) {
                    s.max = Some(v);
                    any = true;
                }
            }
            "no-sslv3" | "no-tlsv10" | "no-tlsv11" | "no-tlsv12" | "no-tlsv13" => {
                let v = match word {
                    "no-sslv3" => Version::Ssl3,
                    "no-tlsv10" => Version::Tls10,
                    "no-tlsv11" => Version::Tls11,
                    "no-tlsv12" => Version::Tls12,
                    _ => Version::Tls13,
                };
                s.disabled.insert(v);
                any = true;
            }
            "force-sslv3" | "force-tlsv10" | "force-tlsv11" | "force-tlsv12" | "force-tlsv13" => {
                let v = match word {
                    "force-sslv3" => Version::Ssl3,
                    "force-tlsv10" => Version::Tls10,
                    "force-tlsv11" => Version::Tls11,
                    "force-tlsv12" => Version::Tls12,
                    _ => Version::Tls13,
                };
                // `parse_tls_method_options`: "min = max = v".
                (s.min, s.max) = (Some(v), Some(v));
                any = true;
            }
            "ciphers" if bind => {
                if let Some(v) = iter.next() {
                    s.cipher_strings.push((n, v.to_string()));
                    any = true;
                }
            }
            "ciphersuites" if bind => {
                if let Some(v) = iter.next() {
                    s.suites13.push((n, v.to_string()));
                    any = true;
                }
            }
            "curves" if bind => {
                if let Some(v) = iter.next() {
                    s.groups.push((n, v.to_string()));
                    any = true;
                }
            }
            "sigalgs" if bind => {
                if let Some(v) = iter.next() {
                    s.sigalgs.push((n, v.to_string()));
                    any = true;
                }
            }
            "no-tls-tickets" | "prefer-client-ciphers" => {
                s.notes
                    .insert(format!("tls.setting.{word}"), "set".to_string());
            }
            _ => {}
        }
    }
    any
}

/// A cipher of OpenVPN's data channel, by its OpenSSL name (`AES-256-GCM`,
/// `BF-CBC`).
fn data_cipher(name: &str) -> Option<AlgorithmSpec> {
    // A `?` marks one that the library may lack (since 2.6).
    let upper = name.trim().trim_start_matches('?').to_ascii_uppercase();
    if upper == "CHACHA20-POLY1305" {
        return Some(AlgorithmSpec::new(Family::ChaCha20).set("ChaCha20-Poly1305"));
    }
    let mode = |word: &str| match word {
        "CBC" => Some(Mode::Cbc),
        "GCM" => Some(Mode::Gcm),
        "CFB" => Some(Mode::Cfb),
        "CFB1" => Some(Mode::Cfb1),
        "CFB8" => Some(Mode::Cfb8),
        "OFB" => Some(Mode::Ofb),
        "CTR" => Some(Mode::Ctr),
        _ => None,
    };
    let parts: Vec<&str> = upper.split('-').collect();
    let sized = |family: Family, bits: &str, m: &str| -> Option<AlgorithmSpec> {
        let bits: u32 = bits.parse().ok().filter(|b| matches!(b, 128 | 192 | 256))?;
        Some(AlgorithmSpec::new(family).bits(bits).mode(mode(m)?))
    };
    match parts.as_slice() {
        ["AES", bits, m] => sized(Family::Aes, bits, m),
        ["CAMELLIA", bits, m] => sized(Family::Camellia, bits, m),
        ["ARIA", bits, m] => sized(Family::Aria, bits, m),
        ["BF", m] => Some(AlgorithmSpec::new(Family::Blowfish).mode(mode(m)?)),
        ["DES", "EDE3", m] => Some(
            AlgorithmSpec::new(Family::TripleDes)
                .bits(168)
                .mode(mode(m)?),
        ),
        ["DES", m] => Some(AlgorithmSpec::new(Family::Des).mode(mode(m)?)),
        ["CAST5", m] => Some(AlgorithmSpec::new(Family::Cast5).bits(128).mode(mode(m)?)),
        ["SEED", m] => Some(AlgorithmSpec::new(Family::Seed).bits(128).mode(mode(m)?)),
        _ => None,
    }
}

/// The digest of OpenVPN's data channel HMAC (`auth SHA256`).
fn data_digest(name: &str) -> Option<AlgorithmSpec> {
    let digest = match name.trim().to_ascii_uppercase().as_str() {
        "MD5" => HashAlg::Md5,
        "SHA1" | "SHA" => HashAlg::Sha1,
        "SHA224" => HashAlg::Sha224,
        "SHA256" => HashAlg::Sha256,
        "SHA384" => HashAlg::Sha384,
        "SHA512" => HashAlg::Sha512,
        _ => return None,
    };
    Some(AlgorithmSpec::new(Family::Hmac).with_digest(digest))
}

/// Whether a word is the name of a package before a name in Go code (`tls`).
fn is_package(word: &str) -> bool {
    !word.is_empty()
        && word
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// A name in program code without what stands around it: the type and the
/// bracket of a list (`[]tls.CurveID{`, `vec![`), and the path of the name
/// (`tls.`, `CipherSuite::`).
fn bare_name(item: &str) -> &str {
    let item = item.trim_end_matches(['}', ']', ')']);
    let item = item.rsplit(['{', '[']).next().unwrap_or(item);
    let item = item.rsplit("::").next().unwrap_or(item);
    match item.split_once('.') {
        Some((package, name)) if is_package(package) => name,
        _ => item,
    }
}

/// The items of a list of names, each possibly holding several names
/// between `|` or `:` (Envoy's `[a|b]`). The second value is true when the
/// list is longer than what is read of it.
fn name_items(lines: &[Line], index: usize) -> (Vec<(u32, String)>, bool) {
    let (items, cut) = conftext::list_items_with_lines(lines, index);
    let mut names: Vec<(u32, String)> = items
        .iter()
        .flat_map(|(line, item)| {
            bare_name(item)
                .split(['|', ':'])
                .map(move |name| (*line, name))
        })
        .map(|(line, name)| (line, name.trim().trim_matches(['[', ']']).to_string()))
        .filter(|(_, name)| !name.is_empty())
        .take(MAX_ITEMS + 1)
        .collect();
    let cut = cut || names.len() > MAX_ITEMS;
    names.truncate(MAX_ITEMS);
    (names, cut)
}

/// The names that stand for a built-in list of OpenSSL (3.5 and later,
/// `default_group_strings` in `t1_lib.c`), and what the second one holds.
const DEFAULT_GROUPS: &str = "DEFAULT";
const SUITE_B_GROUPS: &str = "DEFAULT_SUITE_B";
const SUITE_B: [&str; 2] = ["secp256r1", "secp384r1"];

/// The names of a list of groups, each with the marks before it.
///
/// From OpenSSL 3.5 on a colon separates groups and a slash the tuples of
/// them. Before a name, in any order, `*` asks for a key share, `?` passes
/// over a group that the library does not have, and `-` takes a group out of
/// the list so far (`SSL_CTX_set1_groups_list`(3), `gid_cb` in `t1_lib.c`).
fn group_words(value: &str) -> impl Iterator<Item = (&str, &str)> {
    value
        .split(|c: char| matches!(c, ':' | ',' | '/') || c.is_whitespace())
        .filter_map(|word| {
            let name = word.trim_start_matches(['?', '*', '+', '-']);
            let marks = word.get(..word.len() - name.len())?;
            (!name.is_empty()).then_some((marks, name))
        })
}

/// Whether a value that can be anything names a group of TLS.
fn names_a_group(value: &str) -> bool {
    group_words(value).any(|(_, name)| {
        name.contains(|c: char| c.is_ascii_alphabetic()) && group_of(name).is_some()
    })
}

fn group_of(word: &str) -> Option<AlgorithmSpec> {
    // Go writes `CurveP256`.
    let name = word.strip_prefix("Curve").unwrap_or(word);
    tls_names::group(name)
}

/// Take one setting into the settings of its block. Returns whether the
/// value held something this reader recognises.
fn apply(dir: &Directive, line: &Line, lines: &[Line], index: usize, s: &mut Settings) -> bool {
    let n = line.number;
    let value = conftext::unquote(&line.value);
    match dir.kind {
        Kind::Protocols => protocol_words(value, s),
        Kind::MinVersion => set_version(value, &mut s.min, !dir.anchor),
        Kind::MaxVersion => set_version(value, &mut s.max, !dir.anchor),
        Kind::CipherString => {
            // A list in brackets, as TOML and many programs write it
            let (items, cut) = if value.starts_with('[') {
                name_items(lines, index)
            } else {
                (Vec::new(), false)
            };
            let named = |(_, name): &(u32, String)| tls_names::suite(name).is_some();
            if items.iter().any(named) {
                s.suite_names.extend(items);
                s.cut |= cut;
            } else if !items.is_empty() {
                // The keywords of OpenSSL, each a text of its own
                let words: Vec<String> = items.into_iter().map(|(_, word)| word).collect();
                s.cipher_strings.push((n, words.join(":")));
                s.cut |= cut;
            } else {
                s.cipher_strings.push((n, value.to_string()));
            }
            true
        }
        Kind::ApacheCiphers => {
            // `SSLCipherSuite [protocol] cipher-spec`
            let mut parts = value.splitn(2, char::is_whitespace);
            let first = parts.next().unwrap_or("");
            match parts.next().map(str::trim) {
                Some(rest) if Version::parse(first) == Some(Version::Tls13) => {
                    s.suites13.push((n, rest.to_string()));
                }
                Some(rest) if first.eq_ignore_ascii_case("SSL") => {
                    s.cipher_strings.push((n, rest.to_string()));
                }
                _ => s.cipher_strings.push((n, value.to_string())),
            }
            true
        }
        Kind::Suites13 => {
            s.suites13.push((n, value.to_string()));
            true
        }
        Kind::SuiteList => {
            let (items, cut) = name_items(lines, index);
            let any = items
                .iter()
                .any(|(_, name)| tls_names::suite(name).is_some());
            if any {
                s.suite_names.extend(items);
                s.cut |= cut;
            }
            any
        }
        Kind::Groups => {
            // `groups` and `curves` are words of much other software: they
            // count when the value names a group of TLS.
            let counts = dir.anchor
                || names_a_group(value)
                || (s.product == OPENSSL && value.to_ascii_uppercase().contains(DEFAULT_GROUPS));
            if counts {
                s.groups.push((n, value.to_string()));
            }
            counts
        }
        Kind::GroupList => {
            let (items, cut) = name_items(lines, index);
            let any = items.iter().any(|(_, name)| group_of(name).is_some());
            if any {
                s.groups.extend(items);
                s.cut |= cut;
            }
            any
        }
        Kind::SigAlgs => {
            s.sigalgs.push((n, value.to_string()));
            true
        }
        Kind::SigAlgList => {
            let (items, cut) = name_items(lines, index);
            let any = items
                .iter()
                .any(|(_, name)| tls_names::signature_scheme(name).is_some());
            if any {
                s.sigalgs.extend(items);
                s.cut |= cut;
            }
            any
        }
        Kind::ConfCommand => {
            let mut parts = value.splitn(2, char::is_whitespace);
            let name = parts.next().unwrap_or("");
            let rest = parts.next().unwrap_or("").trim();
            conf_command(name, rest, n, s)
        }
        Kind::Lighttpd => {
            let mut any = false;
            for (name, value) in lighttpd::pairs(value) {
                any |= conf_command(name, value, n, s);
            }
            any
        }
        Kind::Enable(v) => {
            if value.eq_ignore_ascii_case("enable") {
                s.also.insert(v);
                true
            } else {
                if lighttpd::replaces(line) {
                    s.also.remove(&v);
                }
                false
            }
        }
        Kind::HaOptions => haproxy_words(&conftext::words(value), false, n, s),
        Kind::HaBind => {
            let words = conftext::words(value);
            if words.contains(&"ssl") {
                haproxy_words(&words, true, n, s)
            } else {
                false
            }
        }
        Kind::CaddyProtocols => {
            let words = conftext::words(value);
            let min = words.first().and_then(|w| Version::parse(w));
            if min.is_some() {
                s.min = min;
                s.max = words.get(1).and_then(|w| Version::parse(w));
            }
            min.is_some()
        }
        Kind::JavaDisabled => {
            let mut items: Vec<String> = value
                .split(',')
                .map(|item| item.trim().to_string())
                .filter(|item| !item.is_empty())
                .take(MAX_ITEMS + 1)
                .collect();
            s.cut |= items.len() > MAX_ITEMS;
            items.truncate(MAX_ITEMS);
            for item in &items {
                if let Some(v) = item.split_whitespace().next().and_then(Version::parse) {
                    s.disabled.insert(v);
                }
            }
            s.java_disabled = Some(items);
            true
        }
        Kind::Grade => {
            // Postfix names a grade; each grade stands for an OpenSSL cipher
            // list that includes the classes below.
            let selector = match value.to_ascii_lowercase().as_str() {
                "export" => Some("EXPORT"),
                "low" => Some("LOW"),
                "null" => Some("eNULL"),
                _ => None,
            };
            s.notes
                .insert(format!("tls.setting.{}", line.key), clip(value));
            if let Some(sel) = selector {
                s.cipher_strings.push((n, sel.to_string()));
            }
            selector.is_some()
        }
        Kind::DataCiphers => {
            // The option has one parameter, a list with colons. Several
            // words are a sentence of a manual page.
            let mut words = value.split_whitespace();
            let list = words.next().unwrap_or("");
            if words.next().is_some_and(|w| !w.starts_with(['#', ';'])) {
                return false;
            }
            let names: Vec<&str> = list
                .trim_matches(['"', '\''])
                .split(':')
                .filter(|n| !n.is_empty())
                .collect();
            let any = names.iter().any(|n| {
                data_cipher(n).is_some()
                    || n.eq_ignore_ascii_case("none")
                    || (dir.key == "data-ciphers" && *n == openvpn::DEFAULT_LIST)
            });
            if any {
                s.cut |= names.len() > MAX_ITEMS;
                s.data_ciphers.extend(
                    names
                        .iter()
                        .take(MAX_ITEMS)
                        .map(|word| (n, (*word).to_string())),
                );
            }
            any
        }
        Kind::DataAuth => {
            let word = conftext::words(value).into_iter().next().unwrap_or("");
            if !word.is_empty() {
                if data_digest(word).is_none() && !word.eq_ignore_ascii_case("none") {
                    s.notes
                        .insert("openvpn.auth.notRecognised".into(), clip(word));
                }
                s.data_auth.push((n, clip(word)));
            }
            false
        }
        Kind::Note => {
            s.notes
                .insert(format!("tls.setting.{}", line.key), clip(value));
            false
        }
        Kind::Context => false,
    }
}

/// `apiVersion: networking.istio.io/v1`, the line of a gateway of Istio and of
/// its other resources for the network. In a program it can stand right behind
/// the quote mark that begins a text.
fn is_of_istio(line: &Line) -> bool {
    line.raw.contains("networking.istio.io/") && line.raw.contains("apiVersion")
}

/// Whether the settings stand in a block with the name `tls`, as those of a
/// server do in a gateway of Istio. `context` is its name and its line.
fn is_a_tls_block(context: &str) -> bool {
    let name = context.split(", line").next().unwrap_or("");
    name.trim_matches(|c: char| matches!(c, '"' | '\'' | ':' | ' ')) == "tls"
}

/// The product that the names shared by several products belong to in this
/// file.
fn shared_name_product(lines: &[Line]) -> &'static str {
    let keys: HashSet<String> = lines.iter().map(Line::key_lower).collect();
    let has = |names: &[&str]| names.iter().any(|name| keys.contains(*name));
    if has(&[
        "tls-version-min",
        "tls-cipher",
        "data-ciphers",
        "ncp-ciphers",
        "tls-crypt",
        "tls-auth",
    ]) {
        OPENVPN
    } else if has(&["tls-protocols", "tls-ciphers", "tls-port", "tls-cert-file"]) {
        REDIS
    } else if has(&[
        "tls_minimum_protocol_version",
        "tls_maximum_protocol_version",
        "ecdh_curves",
        "tls_params",
        "common_tls_context",
    ]) {
        ENVOY
    } else if has(&[
        "client_encryption_options",
        "server_encryption_options",
        "internode_encryption",
    ]) {
        // In YAML `services::stores` reads them, and they do not come here.
        "Cassandra"
    } else if lines
        .iter()
        .any(|l| l.sep == Sep::Colon && l.key_lower().starts_with("xpack."))
    {
        "Elasticsearch"
    } else if has(&["protocol_min", "protocol_max", "tls_connection_policies"]) {
        CADDY
    } else if has(&["minprotocolversion", "maxprotocolversion"]) {
        ISTIO
    } else if has(&["curvepreferences", "minversion", "snistrict"]) {
        TRAEFIK
    } else if has(&["tlsminversion", "tls-min-version"]) {
        GO
    } else if has(&["sslversion", "sslversionmin", "sslversionmax"])
        || lines.iter().any(stunnel::is_a_version_option)
    {
        STUNNEL
    } else if lines.iter().any(|l| {
        l.sep == Sep::Assign
            && matches!(
                l.key_lower().as_str(),
                "minprotocol" | "maxprotocol" | "cipherstring" | "openssl_conf" | "ssl_conf"
            )
    }) {
        OPENSSL
    } else if lines.iter().any(is_of_istio) {
        // A gateway can name suites alone.
        ISTIO
    } else {
        GENERIC
    }
}

fn find_directive(
    line: &Line,
    block: Option<&(u32, String)>,
    shared: &str,
) -> Option<&'static Directive> {
    let key = line.key_lower();
    if key.is_empty() {
        return None;
    }
    // In a configuration of stunnel these short names are its own options
    // (its manual page, stunnel(8)): the cipher list for TLS 1.2 and
    // earlier, the suites of TLS 1.3, and the curves.
    if shared == OPENSSL && line.sep == Sep::Assign && key == "ciphersuites" {
        return Some(&OPENSSL_SUITES);
    }
    if shared == STUNNEL && line.sep == Sep::Assign {
        match key.as_str() {
            "ciphers" => return Some(&STUNNEL_CIPHERS),
            "ciphersuites" => return Some(&STUNNEL_SUITES),
            "curves" => return Some(&STUNNEL_CURVES),
            _ => {}
        }
    }
    // Inside a Caddyfile `tls { }` block the names are short words. The `tls`
    // statement of BIND holds the same words, each with a semicolon.
    if let Some((_, name)) = block.filter(|_| !line.raw.ends_with(';')) {
        if name.split_whitespace().next() == Some("tls") && line.sep == Sep::Space {
            match key.as_str() {
                "protocols" => return Some(&CADDY_PROTOCOLS),
                "ciphers" => return Some(&CADDY_CIPHERS),
                "curves" => return Some(&CADDY_CURVES),
                _ => {}
            }
        }
    }
    BY_KEY
        .get(key.as_str())?
        .iter()
        .find(|dir| dir.sep.is_none_or(|sep| sep == line.sep))
        .copied()
}

/// The entries of [`DIRECTIVES`] by their names, in the order of the table.
static BY_KEY: LazyLock<HashMap<&str, Vec<&Directive>>> = LazyLock::new(|| {
    let mut by_key: HashMap<&str, Vec<&Directive>> = HashMap::new();
    for dir in DIRECTIVES {
        by_key.entry(dir.key).or_default().push(dir);
    }
    by_key
});

/// Give the settings of PostgreSQL and Pgpool-II their equal sign: "The equal
/// sign between name and value is optional" (PostgreSQL, "Parameter
/// Interaction via the Configuration File"; Pgpool-II has the same words).
/// `ssl_ciphers` is a setting of nginx too, whose statements end with a
/// semicolon.
fn with_equal_signs(lines: &mut [Line], rel: &str) {
    if !matches!(
        products_shown(lines, rel).first(),
        Some(&(POSTGRES | PGPOOL))
    ) {
        return;
    }
    for line in lines {
        let key = line.key_lower();
        if line.sep == Sep::Space
            && !line.value.is_empty()
            && !line.raw.ends_with([';', '{'])
            && (key == "ssl" || key.starts_with("ssl_") || key == "listen_addresses")
        {
            line.sep = Sep::Assign;
        }
    }
}

/// The TLS settings of a file.
struct Read {
    /// Every group of settings that is in use
    settings: Vec<Settings>,
    /// The places at which the file switches TLS off
    off: Vec<Off>,
    /// The file has more blocks than are read
    cut: bool,
}

/// The blocks around the current line: the line each one opened at, and its
/// name.
#[derive(Default)]
struct Blocks {
    open: Vec<(u32, String)>,
    /// How many blocks stand around the outermost `tls.Config` of a Go program.
    /// Kept, since a file can have many thousand blocks inside one another.
    around_go: Option<usize>,
}

impl Blocks {
    fn push(&mut self, block: (u32, String)) {
        if self.around_go.is_none() && block.1.contains("tls.Config") {
            self.around_go = Some(self.open.len());
        }
        self.open.push(block);
    }

    fn pop(&mut self) {
        self.open.pop();
        let left = self.open.len();
        self.around_go = self.around_go.filter(|around| *around < left);
    }

    fn clear(&mut self) {
        *self = Self::default();
    }

    fn last(&self) -> Option<&(u32, String)> {
        self.open.last()
    }

    fn is_empty(&self) -> bool {
        self.open.is_empty()
    }

    /// Whether one of them is a `tls.Config` of a Go program.
    fn of_go(&self) -> bool {
        self.around_go.is_some()
    }
}

/// Whether the name of a setting says that it is for ciphers, and this reader
/// does not know the name. A switch and the order of a list name none. In YAML
/// the list can stand in the lines `behind` it.
fn can_name_suites(line: &Line, behind: Option<&Line>) -> bool {
    let name = line.key_lower();
    let has_a_list = || {
        behind.is_some_and(|item| {
            item.list_item && item.indent >= line.indent && !item.raw.is_empty()
        })
    };
    let value = line
        .value
        .trim_matches(|c: char| c.is_whitespace() || "\"';,".contains(c));
    name.contains("cipher")
        && !["prefer", "order"].iter().any(|word| name.contains(word))
        && !matches!(
            value.to_ascii_lowercase().as_str(),
            "on" | "off" | "yes" | "no" | "true" | "false" | "0" | "1"
        )
        && (!value.is_empty() || (line.sep == Sep::Colon && has_a_list()))
        && !DIRECTIVES.iter().any(|known| known.key == name)
}

/// Every group of TLS settings in a file, or in one of its parts.
fn settings(lines: &[Line], place: &Place, rel: &str, name: &str) -> Read {
    let lines = &*openvpn::without_setenv_opt(lines);
    let shared = if name.eq_ignore_ascii_case("openssl.cnf") {
        OPENSSL
    } else {
        shared_name_product(lines)
    };
    let shown = products_shown(lines, rel);
    let extension = extension(name);
    let of_openvpn = openvpn::is_one_of_it(lines, &extension);
    let document = PROSE.contains(&extension.as_str());
    let configuration = !NOT_CONFIGURATION.contains(&extension.as_str()) && !is_program_of_go(name);
    let security_file = name.to_ascii_lowercase().starts_with("java.security");
    // A document can hold several examples: there every line stands for itself.
    let of_stunnel = shared == STUNNEL && shown.contains(&STUNNEL) && configuration && !document;
    let mut blocks = Blocks::default();
    let mut all: Vec<Settings> = Vec::new();
    let mut block_ids = Vec::new();
    // The blocks around each group of settings, and the files that are named
    // for certificates and keys.
    let mut around: Vec<Vec<usize>> = Vec::new();
    let mut files: Vec<certfiles::Named> = Vec::new();
    let mut crt_base: Option<String> = None;
    // Where the settings of a product in a block stand in the list, and how
    // many blocks of it start on one line.
    let mut places: HashMap<(usize, &'static str), usize> = HashMap::new();
    // The first section of each name, for the files in which two sections
    // with one name are one section.
    let mut sections: HashMap<&str, usize> = HashMap::new();
    let mut section = (0usize, 0usize);
    let mut on_line: HashMap<(u32, &'static str), usize> = HashMap::new();
    let mut cut = false;
    let mut commands = lighttpd::Commands::default();
    // The first block of lighttpd with each condition in one block.
    let mut conditions: HashMap<(usize, String), usize> = HashMap::new();
    let mut switches = Switches::new(document || !configuration);
    // The names of a YAML file that the current line stands under, each with
    // the column that it begins in and its place.
    let mut names: Vec<(usize, usize)> = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        let raw = line.raw.as_str();
        while names
            .last()
            .is_some_and(|(column, _)| *column >= line.column)
        {
            names.pop();
        }
        let under = names.last().map(|(_, place)| *place);
        if line.sep == Sep::Colon && line.value.is_empty() {
            names.push((line.column, index));
        }
        if raw.starts_with('}') {
            blocks.pop();
            block_ids.pop();
            if !raw.ends_with('{') {
                continue;
            }
        }
        if raw.starts_with("</") {
            blocks.pop();
            block_ids.pop();
            continue;
        }
        let ini_section = (of_stunnel && stunnel::is_a_section(line))
            || (raw.starts_with('[')
                && raw.ends_with(']')
                && line.indent == 0
                && !raw.contains(',')
                && !raw.contains('"'));
        let haproxy_section = line.indent == 0
            && line.sep == Sep::Space
            && HAPROXY_SECTIONS.contains(&line.key.as_str())
            && !raw.ends_with(';')
            && !raw.ends_with('{');
        if ini_section || haproxy_section {
            blocks.clear();
            block_ids.clear();
            block_ids.push(index + 1);
            blocks.push((line.number, clip(raw)));
            section = (index + 1, *sections.entry(raw).or_insert(index + 1));
            switches.open(section.1, 0, line.number, raw);
            continue;
        }
        let inside = match block_ids.last().copied().unwrap_or(0) {
            block if block == section.0 => section.1,
            block => block,
        };
        if line.sep == Sep::Colon && line.key == "mode" {
            // Each server of a gateway has a `tls` block with its `mode`. In
            // YAML the names make the blocks.
            let above = under.filter(|_| inside == 0);
            let above = above.and_then(|at| Some((at + 1, lines.get(at)?)));
            if let Some((block, above)) = above.filter(|(_, above)| above.key == "tls") {
                switches.open(block, 0, above.number, &above.key);
                switches.read(line, block);
            } else if blocks.last().is_some_and(|(_, name)| is_a_tls_block(name)) {
                switches.read(line, inside);
            }
        } else {
            switches.read(line, inside);
        }
        if line.sep == Sep::Space && line.key == "crt-base" {
            crt_base = Some(clip(conftext::unquote(&line.value)));
        }
        for mut file in certfiles::named(line, &block_ids, crt_base.as_deref()) {
            if files.len() >= MAX_FILES {
                cut = true;
                break;
            }
            if line.key == "bind" {
                file.in_line(lines.len() + index + 1);
            } else if block_ids.last() == Some(&section.0) {
                file.in_section(section.1);
            }
            files.push(file);
        }
        let directive = find_directive(line, blocks.last(), shared)
            .filter(|_| !place.is_read_with_the_calls(blocks.last()));
        if let Some(dir) = directive {
            if dir.kind == Kind::Context && !raw.ends_with('{') {
                blocks.clear();
                block_ids.clear();
                block_ids.push(index + 1);
                blocks.push((line.number, line.key.clone()));
                continue;
            }
            // The code of a Go program, or a part of one in another file: its
            // fields have the names that Traefik uses.
            let of_go = matches!(place, Place::Code(_)) || blocks.of_go();
            let named = match dir.product {
                "" | TRAEFIK | GENERIC if of_go => GO_CODE,
                "" => shared,
                REDIS if of_openvpn && dir.kind == Kind::Suites13 => OPENVPN,
                product => product,
            };
            let in_question = (dir.shared || dir.product.is_empty())
                && SIGNS.iter().any(|signs| signs.product == named);
            let product = if in_question && !shown.contains(&named) {
                shown.first().copied().unwrap_or(GENERIC)
            } else {
                named
            };
            let product = if matches!(dir.key, "groups" | "curves")
                && named == OPENSSL
                && shared != OPENSSL
            {
                // Nothing else in the file says that it is one of OpenSSL.
                if of_go {
                    GO_CODE
                } else {
                    GENERIC
                }
            } else if product == GENERIC && switches.is_listener(inside) {
                VAULT
            } else {
                product
            };
            let block = match block_ids.last().copied().unwrap_or(0) {
                // Each `bind` line is a listener with settings of its own.
                _ if dir.kind == Kind::HaBind => lines.len() + index + 1,
                block if block == section.0 && matches!(product, OPENSSL | MYSQL) => section.1,
                // Traefik has a set of options under each name, and a gateway
                // of Istio one for each server.
                0 if matches!(named, TRAEFIK | ISTIO) && line.sep == Sep::Colon => {
                    under.map_or(0, |at| at + 1)
                }
                block => block,
            };
            let name = under
                .filter(|at| blocks.is_empty() && block == at + 1)
                .and_then(|at| lines.get(at))
                .map(|line| (line.number, clip(&line.key)))
                .or_else(|| place.text());
            // In a document each example stands for itself.
            let change = (dir.kind == Kind::Lighttpd && configuration && !document).then(|| {
                // `global { }` is the top of the file.
                let top = blocks.last().is_some_and(|(_, name)| name == "global");
                commands.take(if top { &[] } else { &block_ids }, line)
            });
            let entry = match places.get(&(block, product)) {
                // One without TLS has none.
                _ if dir.kind == Kind::HaBind && !conftext::words(&line.value).contains(&"ssl") => {
                    None
                }
                Some(place) => all.get_mut(*place),
                // The end of a file counts as much as its start: past the
                // last block that is read, the file is said to be read in
                // part.
                None if all.len() >= MAX_BLOCKS => {
                    cut = true;
                    None
                }
                None => {
                    let same_line = on_line.entry((line.number, product)).or_insert(0);
                    *same_line += 1;
                    places.insert((block, product), all.len());
                    all.push(Settings {
                        product,
                        context: blocks
                            .last()
                            .or(name.as_ref())
                            .map(|(at, name)| {
                                if *same_line == 1 {
                                    format!("{name}, line {at}")
                                } else {
                                    format!("{name}, line {at}, block {same_line}")
                                }
                            })
                            .unwrap_or_default(),
                        line: line.number,
                        ..Settings::default()
                    });
                    let from = block_ids.len().saturating_sub(certfiles::DEEPEST);
                    let mut blocks_of_it = block_ids.get(from..).unwrap_or(&[]).to_vec();
                    if blocks_of_it.last().copied().unwrap_or(0) != block {
                        // A listener stands in its section, and a second
                        // section of one name counts as the first.
                        if dir.kind != Kind::HaBind {
                            blocks_of_it.clear();
                        }
                        blocks_of_it.push(block);
                    }
                    around.push(blocks_of_it);
                    all.last_mut()
                }
            };
            if let Some(s) = entry {
                let new = Set {
                    line: line.number,
                    kind: dir.kind,
                };
                if let Some(change) = change {
                    s.change(change);
                }
                let not_read = dir.key == JAVA_GROUPS && security_file;
                if not_read {
                    s.void.push(format!(
                        "line {} (groups): Java takes them from a system property \
                         (-Djdk.tls.namedGroups), not from this file",
                        line.number
                    ));
                }
                // All lines of a service on its versions are read together, at
                // the end.
                let with_the_others = of_stunnel
                    && product == STUNNEL
                    && matches!(
                        dir.kind,
                        Kind::Protocols | Kind::MinVersion | Kind::MaxVersion
                    );
                let counts = !not_read
                    && !with_the_others
                    && (document
                        || !configuration
                        || variable(dir, conftext::unquote(&line.value)).is_none_or(|name| {
                            let replaces = product == LIGHTTPD && lighttpd::replaces(line);
                            s.set_again(name, new, replaces)
                        }));
                let mut recognised = !counts || apply(dir, line, lines, index, s);
                // In a text on nginx any word can stand there. What another
                // program fills in is not known here.
                if configuration && counts && dir.kind == Kind::Protocols {
                    let words = conftext::words(&line.value).into_iter();
                    let refused: Vec<&str> = words
                        .filter(|word| nginx_refuses(product, word))
                        .filter(|word| !word.contains(['$', '{', '}', '%', '@']))
                        .collect();
                    if !refused.is_empty() {
                        s.unknown_versions(&refused.join(" "));
                        recognised = true;
                    }
                }
                // A common name counts only when its value was recognised
                // as TLS content, not for being there.
                let by_content = matches!(
                    dir.kind,
                    Kind::SuiteList
                        | Kind::GroupList
                        | Kind::SigAlgList
                        | Kind::Groups
                        | Kind::MinVersion
                        | Kind::MaxVersion
                        | Kind::HaBind
                        | Kind::CaddyProtocols
                        | Kind::DataCiphers
                );
                if recognised && (dir.anchor || by_content) {
                    s.anchored = true;
                }
            }
        }
        let opens = raw.ends_with('{') || (raw.starts_with('<') && raw.ends_with('>'));
        let own = match lighttpd::condition(raw) {
            Some(condition) => *conditions.entry((inside, condition)).or_insert(index + 1),
            None => index + 1,
        };
        if opens {
            switches.open(own, inside, line.number, raw);
        }
        if raw.starts_with('<') && raw.ends_with('>') {
            block_ids.push(index + 1);
            blocks.push((line.number, clip(&block_name(raw, false))));
        } else if raw.ends_with('{') {
            block_ids.push(own);
            blocks.push((line.number, clip(&block_name(raw, !configuration))));
        }
    }
    if let Some(tunnel) = openvpn::Tunnel::of(lines, &extension) {
        let at = places.get(&(0, OPENVPN)).copied();
        cut |= tunnel.put_into(&mut all, &mut around, at, configuration);
    }
    if of_stunnel {
        cut |= stunnel::put_into(lines, &mut all, &mut around, &places);
    }
    let mut kept: Vec<(Settings, Vec<usize>)> = all
        .into_iter()
        .zip(around)
        .filter(|(s, _)| s.anchored && s.has_content())
        .collect();
    let entries: Vec<(&str, &[usize], bool)> = kept
        .iter()
        .map(|(s, around)| {
            // In HAProxy the section for all the others.
            let for_all = s.context.starts_with("global,");
            (s.product, around.as_slice(), for_all)
        })
        .collect();
    let (belong, too_many) = certfiles::belong(&entries, &files);
    cut |= too_many;
    for ((s, _), numbers) in kept.iter_mut().zip(belong) {
        s.files = numbers
            .into_iter()
            .filter_map(|number| files.get(number))
            .map(|named| named.file.clone())
            .collect();
        s.files.sort();
        s.files.dedup();
    }
    // What stands where TLS is switched off is not in use.
    switches.end();
    let mut off: BTreeMap<(u32, &'static str, String), Off> = BTreeMap::new();
    let key = |off: &Off| (off.line, off.product, off.context.clone());
    let mut all: Vec<Settings> = Vec::new();
    let of_istio = lines.iter().any(is_of_istio);
    for (s, around) in kept {
        let block = around.last().copied().unwrap_or(0);
        let passed_on = || {
            let is_a_server = of_istio && s.product == ISTIO && is_a_tls_block(&s.context);
            (is_a_server && !switches.says(ISTIO, block))
                .then(|| Off::without_a_mode(s.line, &s.context))
        };
        match switches.off(s.product, block).or_else(passed_on) {
            Some(found) => {
                let entry = off.entry(key(&found)).or_insert(found);
                entry.lines.extend(s.lines());
            }
            None => all.push(s),
        }
    }
    for found in switches.whole(|product| shown.first() == Some(&product)) {
        off.entry(key(&found)).or_insert(found);
    }
    haproxy_defaults(&mut all);
    let mut first: HashMap<&'static str, Elsewhere> = HashMap::new();
    for s in &all {
        // The lists and the curves of Postfix are for its server and its
        // client.
        let products: &[&'static str] = if s.product == POSTFIX {
            &[
                POSTFIX,
                POSTFIX_SRV,
                POSTFIX_CLI,
                POSTFIX_SRV_MUST,
                POSTFIX_CLI_MUST,
            ]
        } else {
            &[s.product]
        };
        let line = |name: &str| s.set.get(name).map(|set| set.line);
        let versions = enabled_versions(s).map(|_| s.line);
        let suites = [&s.cipher_strings, &s.suites13, &s.suite_names]
            .into_iter()
            .find_map(|list| list.first().map(|(line, _)| *line));
        let groups = s.groups.first().map(|(line, _)| *line);
        for product in products {
            let place = first.entry(*product).or_default();
            place.versions = place.versions.or_else(|| {
                line("versions")
                    .or_else(|| line("lowest version"))
                    .or_else(|| line("highest version"))
                    .or(versions)
            });
            place.suites = place.suites.or(suites);
            place.groups = place.groups.or(groups);
        }
    }
    let not_known = (1..)
        .zip(lines)
        .find(|(next, line)| configuration && !document && can_name_suites(line, lines.get(*next)))
        .map(|(_, line)| line.number);
    for s in &mut all {
        s.elsewhere = first.get(s.product).copied().unwrap_or_default();
        s.not_known = not_known;
    }
    Read {
        settings: all,
        off: off.into_values().collect(),
        cut,
    }
}

/// A cipher suite named in a file.
#[derive(Debug, Clone)]
struct Named {
    line: u32,
    written: String,
    standard: Option<&'static str>,
    parts: SuiteParts,
    /// The words of a cipher list that stand for it
    marks: Marks,
}

impl Named {
    fn name(&self) -> &str {
        self.standard.unwrap_or(&self.written)
    }

    /// Whether the suite is one of TLS 1.2 only.
    fn needs_tls12(&self) -> bool {
        needs_tls12(self.name())
    }

    /// Whether its key exchange makes a key for each connection, in a group.
    fn is_ephemeral(&self) -> bool {
        let exchange = self.parts.key_exchange.as_ref();
        exchange.is_some_and(|exchange| exchange.ephemeral)
    }
}

/// A keyword that selects suites by class (`HIGH`, `ECDHE+AESGCM`).
#[derive(Debug)]
struct Selector {
    line: u32,
    words: String,
    /// The suites that it stands for and that no entry behind it took out.
    /// `None` for a word that this tool does not know and for a command
    /// (`@STRENGTH`).
    left: Option<Suites>,
    /// What its words ask for, where all of them are known
    asks: Option<Entry>,
}

impl Selector {
    /// Whether what an entry takes out is all that this one has, in every
    /// version of OpenSSL (`HIGH+ECDHE` and `!HIGH`).
    fn is_within(&self, other: &Entry) -> bool {
        let asks = self.asks.as_ref();
        asks.is_some_and(|entry| entry.is_within(other))
    }
}

/// What the cipher settings of a block name.
#[derive(Debug, Default)]
struct Ciphers {
    suites: Vec<Named>,
    selectors: Vec<Selector>,
    /// What a `!` or `-` takes out, as it is written
    excluded: Vec<String>,
    /// What a `!` takes out for good, and the suites that it stands for
    killed: Vec<Entry>,
    gone: Suites,
    /// Names in a list of suites that are not suites this tool knows
    unknown: Vec<String>,
    /// Names where a suite stands that the suite reader does not read in
    /// full, with what their words say in their place (NULL, anon, EXPORT):
    /// each is said, with what its runs give, as in a protocol entry of a
    /// document (`ingest::unread_suite`).
    not_read: Vec<(u32, String, SuiteParts, Marks)>,
    /// The security level that the list sets for OpenSSL (`@SECLEVEL=1`)
    level: Option<u8>,
    /// The program that reads the list has words of its own, `DEFAULT` among
    /// them: what a plus in front finds to move is not known.
    own_words: bool,
    /// A list was longer than what is kept of it
    cut: bool,
}

/// What a cipher list permits beyond the suites it names.
#[derive(Debug, PartialEq, Eq)]
enum Permits {
    /// The file itself says so
    Stated(String),
    /// Only old software reads the list so, and the file does not say which
    /// one reads it
    OldSoftware(String),
}

impl Permits {
    /// Keep it with the asset, under the name of its own that old software
    /// has.
    fn note(self, asset: Asset, property: &str) -> Asset {
        match self {
            Self::Stated(why) => asset.with(property, why),
            Self::OldSoftware(why) => asset.with(&format!("{property}.oldSoftware"), why),
        }
    }
}

/// "Beginning with version 2.4.7, null and export-grade ciphers are always
/// disabled, as mod_ssl unconditionally adds !aNULL:!eNULL:!EXP to any cipher
/// string at initialization" (manual of mod_ssl, `SSLCipherSuite`).
const APACHE_ADDS: &str = "Apache httpd before 2.4.7 (later ones add !aNULL:!eNULL:!EXP to every \
                           cipher list themselves)";
/// "Level 0: Everything is permitted. This retains compatibility with
/// previous versions of OpenSSL"; from level 1 on the library takes "No
/// unauthenticated ciphersuites" (`SSL_CTX_set_security_level`(3) and
/// `ssl_cert.c` of OpenSSL). The levels came with 1.1.0, with 1 as the
/// default.
const NO_LEVELS: &str = "OpenSSL before 1.1.0 (later ones offer none of them, unless their \
                         security level is set to 0)";

impl Ciphers {
    /// A name where a cipher suite stands, asked of the one suite reader
    /// (`tls_names::suite_name`), as a protocol entry and an algorithm entry
    /// of a document ask it: a suite read in full is kept with its parts, a
    /// name that is not read is kept to be said. `false` for a name that is
    /// no suite at all.
    fn add_suite(&mut self, line: u32, written: &str) -> bool {
        // OpenVPN writes the standard names with dashes.
        let dashed = written
            .starts_with("TLS-")
            .then(|| written.replace('-', "_"));
        let (standard, parts) = match tls_names::suite_name(dashed.as_deref().unwrap_or(written)) {
            Some(tls_names::SuiteName::Read(standard, parts)) => (standard, parts),
            Some(tls_names::SuiteName::NotRead(_, words)) => {
                self.keep_not_read(line, written, words);
                return true;
            }
            None => return false,
        };
        let name = standard.unwrap_or(written);
        let held = self
            .suites
            .iter()
            .any(|s| s.line == line && s.name() == name);
        if !held && self.suites.len() >= MAX_ITEMS {
            self.cut = true;
        } else if !held {
            let marks = Marks::of(name, &parts);
            self.suites.push(Named {
                line,
                written: written.to_string(),
                standard,
                parts,
                marks,
            });
        }
        true
    }

    fn keep_not_read(&mut self, line: u32, written: &str, words: SuiteParts) {
        let held = self
            .not_read
            .iter()
            .any(|(n, held, ..)| *n == line && held == written);
        if !held && self.not_read.len() >= MAX_ITEMS {
            self.cut = true;
        } else if !held {
            let marks = Marks::of(written, &words);
            self.not_read
                .push((line, written.to_string(), words, marks));
        }
    }

    /// The end of the lists. The suites that they name and also kill are taken
    /// out: "The ciphers deleted can never reappear in the list even if they
    /// are explicitly stated" (openssl-ciphers, on `!`).
    fn settle(&mut self) {
        let killed = &self.killed;
        let stays =
            |name: &str, marks: &Marks| !killed.iter().any(|entry| entry.always(name, marks));
        self.suites.retain(|s| stays(s.name(), &s.marks));
        self.not_read
            .retain(|(_, written, _, marks)| stays(written, marks));
        for selector in &mut self.selectors {
            selector.left = selector.left.map(|left| left.without(self.gone));
            if killed.iter().any(|entry| selector.is_within(entry)) {
                selector.left = Some(Suites::default());
            }
        }
    }

    /// Take out what a `-` deletes of the list before it, from where the list
    /// `begins`: "the ciphers are deleted from the list, but some or all of
    /// the ciphers can be added again by later options" (openssl-ciphers).
    fn take_out_so_far(&mut self, entry: &Entry, begins: [usize; 3]) {
        let [suites, not_read, selectors] = begins;
        let out = entry.takes_out();
        for selector in self.selectors.iter_mut().skip(selectors) {
            selector.left = if selector.is_within(entry) {
                Some(Suites::default())
            } else {
                selector.left.map(|left| left.without(out))
            };
        }
        let mut at = 0..;
        self.suites
            .retain(|s| at.next().is_some_and(|n| n < suites) || !entry.always(s.name(), &s.marks));
        let mut at = 0..;
        self.not_read.retain(|(_, written, _, marks)| {
            at.next().is_some_and(|n| n < not_read) || !entry.always(written, marks)
        });
    }

    fn take_out_for_good(&mut self, entry: Entry) {
        self.gone = self.gone.with(entry.takes_out());
        if self.killed.contains(&entry) {
            return;
        }
        if self.killed.len() < MAX_ITEMS {
            self.killed.push(entry);
        } else {
            self.cut = true;
        }
    }

    /// The first suite of the list, read in full or not, whose words say
    /// what `says` asks.
    fn names_suite(&self, says: impl Fn(&SuiteParts) -> bool) -> Option<String> {
        self.suites
            .iter()
            .find(|s| says(&s.parts))
            .map(|s| s.name().to_string())
            .or_else(|| {
                self.not_read
                    .iter()
                    .find(|(_, _, words, _)| says(words))
                    .map(|(_, name, ..)| name.clone())
            })
            .map(|name| format!("{}{name}", tls_names::NAMES_THE_SUITE))
    }

    /// Read an OpenSSL cipher list, from left to right as the library does.
    fn read_string(&mut self, line: u32, value: &str) {
        let begins = [self.suites.len(), self.not_read.len(), self.selectors.len()];
        // The suites that the list has so far
        let mut now = Suites::default();
        for (at, element) in list_entries(value).enumerate() {
            // It is known at the start of a list only, and stands for
            // "ALL:!COMPLEMENTOFDEFAULT:!eNULL", in versions before 1.1.0 for
            // "ALL:!aNULL:!eNULL:!SSLv2", in some with "!EXPORT:!LOW" too.
            if at == 0 && element == "DEFAULT" && !self.own_words {
                let all = Entry::read("ALL").and_then(|all| all.brings_in());
                now = all.unwrap_or(now);
                for word in ["aNULL", "eNULL"] {
                    if let Some(entry) = Entry::read(word) {
                        self.take_out_for_good(entry);
                    }
                }
            }
            let taken = element
                .strip_prefix('!')
                .map(|words| (words, true))
                .or_else(|| element.strip_prefix('-').map(|words| (words, false)));
            if let Some((words, for_good)) = taken {
                if self.excluded.len() < MAX_ITEMS {
                    self.excluded.push(words.to_string());
                } else {
                    self.cut = true;
                }
                if let Some(entry) = Entry::read(words) {
                    now = now.without(entry.takes_out());
                    if for_good {
                        self.take_out_for_good(entry);
                    } else {
                        self.take_out_so_far(&entry, begins);
                    }
                }
                continue;
            }
            // "If + is used then the ciphers are moved to the end of the list.
            // This option doesn't add any new ciphers it just moves matching
            // existing ones" (openssl-ciphers).
            let moved = element.strip_prefix('+');
            let element = moved.unwrap_or(element);
            if let Some(level) = element.strip_prefix("@SECLEVEL=") {
                self.level = level.parse().ok();
            }
            let command = element.starts_with('@');
            let entry = Entry::read(element).filter(|_| !command);
            let mut left = entry.as_ref().and_then(Entry::brings_in);
            if moved.is_some() && !self.own_words {
                left = left.map(|left| left.both(now));
                let names_a_suite = entry.as_ref().is_some_and(Entry::names_a_suite);
                if names_a_suite && left.is_none_or(Suites::is_empty) {
                    continue;
                }
            }
            now = now.with(left.unwrap_or_default());
            if command || !self.add_suite(line, element) {
                // A keyword of an OpenSSL cipher list has no dash and no
                // underscore inside (`HIGH`, `ECDHE+AESGCM`): a name with one
                // that is no suite is said, as in a protocol entry.
                if !command && element.contains(['-', '_']) {
                    self.keep_not_read(line, element, SuiteParts::default());
                } else if self.selectors.len() < MAX_ITEMS {
                    self.selectors.push(Selector {
                        line,
                        words: element.to_string(),
                        left,
                        asks: entry,
                    });
                } else {
                    self.cut = true;
                }
            }
        }
    }

    /// The selectors that still have a suite. A plus joins conditions on
    /// one suite, and a suite has one key exchange: `ECDHE+RSA` asks for ECDHE
    /// and for RSA key exchange at once (the manual openssl-ciphers, on
    /// `RSA`: "using RSA key exchange, RSA authentication, or both of them"),
    /// and selects nothing.
    fn selecting(&self) -> impl Iterator<Item = (u32, &str)> {
        self.selectors
            .iter()
            .filter(|selector| selector.left.is_some_and(|left| !left.is_empty()))
            .map(|selector| (selector.line, selector.words.as_str()))
    }

    /// The selectors that select no suite, whatever the library offers.
    fn select_nothing(&self) -> Vec<&str> {
        self.selectors
            .iter()
            .filter(|selector| selector.left.is_some_and(Suites::is_empty))
            .map(|selector| selector.words.as_str())
            .collect()
    }

    fn selector_tokens(&self) -> impl Iterator<Item = &str> {
        self.selecting().flat_map(|(_, s)| s.split('+'))
    }

    fn selects(&self, names: &[&str]) -> Option<&str> {
        self.selector_tokens().find(|t| names.contains(t))
    }

    /// Anonymous suites: what the list permits, and why.
    ///
    /// The OpenSSL manual (openssl-ciphers): aNULL suites "are excluded from
    /// the DEFAULT ciphers, but included in the ALL ciphers", and "when in
    /// doubt, include !aNULL in your cipherlist". `HIGH` includes anonymous
    /// suites as well. From security level 1 on the library offers none of
    /// them, so a class of which they are only a part permits them for sure
    /// at level 0 alone. An anonymous suite that does not encrypt is
    /// anonymous too: aNULL are "The cipher suites offering no
    /// authentication", "the anonymous DH algorithms and anonymous ECDH
    /// algorithms" (the manual, lines 275 to 278); such a suite is also said
    /// as one that does not encrypt (`permits_null`), as in a document of
    /// another tool.
    fn permits_anonymous(&self, product: &str) -> Option<Permits> {
        if self.level.is_some_and(|level| level > 0) {
            return None;
        }
        let named = self.names_suite(|parts| parts.anonymous).or_else(|| {
            Some(format!(
                "the cipher list has {}",
                self.selects(&["aNULL", "ADH", "AECDH"])?
            ))
        });
        let (why, stated) = match named {
            Some(why) => (why, true),
            None => {
                let class = self.lets_in("aNULL")?;
                match self.level {
                    Some(0) => (
                        format!("the cipher list has {class} at security level 0 and does not exclude aNULL"),
                        true,
                    ),
                    _ => (
                        format!("the cipher list has {class} and does not exclude aNULL"),
                        false,
                    ),
                }
            }
        };
        Some(match (stated, is_apache(product)) {
            (true, false) => Permits::Stated(why),
            (false, false) => Permits::OldSoftware(format!("{why}: {NO_LEVELS}")),
            (true, true) => Permits::OldSoftware(format!("{why}: {APACHE_ADDS}")),
            (false, true) => Permits::OldSoftware(format!("{why}: {APACHE_ADDS} with {NO_LEVELS}")),
        })
    }

    /// The first keyword that still has a suite of a class (`aNULL`,
    /// `eNULL`) without naming it: "Be careful when building cipherlists out
    /// of lower-level primitives such as kRSA or aECDSA as these do overlap
    /// with the eNULL ciphers", and "kDHE or AES as these do overlap with the
    /// aNULL ciphers" (openssl-ciphers). Of a program with words of its own
    /// only the widest ones are known to have them.
    fn lets_in(&self, class: &str) -> Option<&str> {
        const WIDE: [&str; 3] = ["ALL", "COMPLEMENTOFDEFAULT", "HIGH"];
        let class = Entry::read(class)?.brings_in()?;
        let has_one = |selector: &&Selector| {
            let left = selector.left.map(|left| left.both(class));
            left.is_some_and(|left| !left.is_empty())
        };
        self.selectors.iter().filter(has_one).find_map(|selector| {
            let wide = selector.words.split('+').find(|word| WIDE.contains(word));
            wide.or_else(|| (!self.own_words).then_some(selector.words.as_str()))
        })
    }

    /// Suites without encryption, of those that the versions of the entry can
    /// use: a suite of TLS 1.3 is none of an older version (RFC 8446, section
    /// B.4). From security level 1 on, which asks for 80 bits of security,
    /// OpenSSL offers none of the older ones.
    fn permits_null(&self, product: &str, before13: bool) -> Option<Permits> {
        let of_a_level = self.level.is_some_and(|level| level > 0);
        let older = || {
            self.names_suite(|parts| parts.null_cipher && !parts.tls13)
                .or_else(|| {
                    self.selects(NULL_WORDS)
                        .or_else(|| self.selects(&["COMPLEMENTOFALL"]))
                        .map(|sel| format!("the cipher list has {sel}"))
                })
                .map(|why| stated_unless_apache(why, product))
        };
        // A keyword that has them beside others
        let beside = || {
            let class = self.lets_in("eNULL")?;
            let why = format!("the cipher list has {class}");
            Some(match (self.level, is_apache(product)) {
                (Some(_), false) => Permits::Stated(format!(
                    "{why} at security level 0 and does not exclude eNULL"
                )),
                (level, apache) => {
                    let by = match (level, apache) {
                        (_, false) => NO_LEVELS.to_string(),
                        (Some(_), true) => APACHE_ADDS.to_string(),
                        (None, true) => format!("{APACHE_ADDS} with {NO_LEVELS}"),
                    };
                    Permits::OldSoftware(format!("{why} and does not exclude eNULL: {by}"))
                }
            })
        };
        let of_13 = || {
            self.names_suite(|parts| parts.null_cipher && parts.tls13 && !before13)
                .map(|why| stated_unless_apache(why, product))
        };
        let stated = if of_a_level { None } else { older() };
        stated
            .or_else(of_13)
            .or_else(|| if of_a_level { None } else { beside() })
    }

    /// Export suites.
    fn permits_export(&self, product: &str) -> Option<Permits> {
        self.names_suite(|parts| parts.export)
            .or_else(|| {
                self.selector_tokens()
                    .find(|t| t.starts_with("EXP"))
                    .map(|sel| format!("the cipher list has {sel}"))
            })
            .map(|why| stated_unless_apache(why, product))
    }

    /// Selectors of weak classes that the list has and does not take out.
    fn weak_selectors(&self) -> Vec<&str> {
        let mut out: Vec<&str> = self
            .selector_tokens()
            .filter(|t| {
                matches!(
                    *t,
                    "RC4" | "3DES" | "DES" | "MD5" | "RC2" | "IDEA" | "SEED" | "LOW"
                )
            })
            .collect();
        out.sort_unstable();
        out.dedup();
        out
    }

    /// Whether the settings name every suite that can be used: there is a
    /// list, and in it no keyword and no name that was not understood.
    fn names_every_suite(&self) -> bool {
        !self.suites.is_empty()
            && self.selectors.is_empty()
            && self.unknown.is_empty()
            && self.not_read.is_empty()
            && !self.cut
    }

    /// Whether the settings choose suites, by name or by a keyword, for the
    /// versions before TLS 1.3.
    fn select_for_older(&self) -> bool {
        !self.selectors.is_empty()
            || self.suites.iter().any(|named| !named.parts.tls13)
            || self
                .not_read
                .iter()
                .any(|(_, name, ..)| !is_name_of_13(name))
    }

    /// The key exchange that selectors ask for by name.
    fn selector_key_exchange(&self) -> Vec<(u32, AlgorithmSpec)> {
        let mut out = Vec::new();
        for (names, spec) in [
            (
                RSA_EXCHANGE,
                AlgorithmSpec::new(Family::Rsa).scheme(RsaScheme::Pkcs1v15Encryption),
            ),
            (EC_EXCHANGE, AlgorithmSpec::new(Family::Ecdh).ephemeral()),
            (DH_EXCHANGE, AlgorithmSpec::new(Family::Dh).ephemeral()),
        ] {
            self.selected(names, false, spec, &mut out);
        }
        out
    }

    /// A class can appear on more than one line. The evidence comes from the
    /// lines that select a suite which is still there at the end.
    fn selected(
        &self,
        words: &[&str],
        conjunction: bool,
        spec: AlgorithmSpec,
        out: &mut Vec<(u32, AlgorithmSpec)>,
    ) {
        let mut seen = BTreeSet::new();
        for (line, selector) in self.selecting() {
            if (!conjunction || selector.contains('+'))
                && selector.split('+').any(|t| words.contains(&t))
                && seen.insert(line)
            {
                out.push((line, spec.clone()));
            }
        }
    }

    fn selector_signatures(&self) -> Vec<(u32, AlgorithmSpec)> {
        let mut out = Vec::new();
        for (words, family) in [
            (&["aRSA"][..], Family::Rsa),
            (&["aECDSA", "ECDSA"], Family::Ecdsa),
            (&["aDSS", "DSS"], Family::Dsa),
        ] {
            self.selected(words, true, AlgorithmSpec::new(family), &mut out);
        }
        out
    }

    /// The ciphers that selectors ask for by name, with the key size and the
    /// mode that the words of one selector give (`AES256+AESGCM`). What a
    /// class such as `HIGH` stands for is the library's choice.
    fn selector_ciphers(&self) -> Vec<(u32, AlgorithmSpec)> {
        let mut out = Vec::new();
        for (line, selector) in self.selecting() {
            let words: Vec<&str> = selector.split('+').collect();
            let has = |word: &str| words.contains(&word);
            let bits = [("AES128", 128), ("AES256", 256)]
                .into_iter()
                .find_map(|(word, bits)| has(word).then_some(bits));
            // `AESCCM8` is CCM with a tag of 8 bytes only.
            let short = has("AESCCM8");
            let mode = [
                ("AESGCM", Mode::Gcm),
                ("AESCCM", Mode::Ccm),
                ("AESCCM8", Mode::Ccm),
            ]
            .into_iter()
            .find_map(|(word, mode)| has(word).then_some(mode));
            let spec = if has("CHACHA20") {
                AlgorithmSpec::new(Family::ChaCha20).set("ChaCha20-Poly1305")
            } else if has("AES") || bits.is_some() || mode.is_some() {
                let mut spec = AlgorithmSpec::new(Family::Aes)
                    .maybe_bits(bits)
                    .maybe_mode(mode);
                spec.tag_bits = (short && mode == Some(Mode::Ccm)).then_some(64);
                spec
            } else {
                continue;
            };
            let choice = (line, spec);
            if !out.contains(&choice) {
                out.push(choice);
            }
        }
        out
    }
}

/// The entries of a cipher list. A colon, a comma, a semicolon and a space part
/// them (`ITEM_SEP` in `ssl_ciph.c`), and a command follows a word without any
/// of them too (`HIGH@SECLEVEL=1`).
fn list_entries(list: &str) -> impl Iterator<Item = &str> {
    list.split(|c: char| matches!(c, ':' | ',' | ';') || c.is_whitespace())
        .flat_map(|part| {
            let command = part.find('@').and_then(|at| part.split_at_checked(at));
            let (words, command) = command.unwrap_or((part, ""));
            [words, command]
        })
        .filter(|entry| !entry.is_empty())
}

/// Words of a cipher list for the suites that do not encrypt.
const NULL_WORDS: &[&str] = &["eNULL", "NULL"];

fn is_apache(product: &str) -> bool {
    matches!(product, APACHE | APACHE_PROXY)
}

fn stated_unless_apache(why: String, product: &str) -> Permits {
    if is_apache(product) {
        Permits::OldSoftware(format!("{why}: {APACHE_ADDS}"))
    } else {
        Permits::Stated(why)
    }
}

/// Words of a cipher list that ask for a key exchange (openssl-ciphers).
const EC_EXCHANGE: &[&str] = &["ECDHE", "EECDH", "kEECDH", "kECDHE", "ECDH"];
const DH_EXCHANGE: &[&str] = &["DHE", "EDH", "kDHE", "kEDH", "DH"];
const RSA_EXCHANGE: &[&str] = &["kRSA", "RSA"];

/// The setting line, the name as written and the algorithm it names.
type Choice = (u32, String, AlgorithmSpec);

/// Take one name of a list. Returns whether there was room for it.
fn keep(known: &mut Vec<Choice>, line: u32, word: &str, spec: AlgorithmSpec) -> bool {
    if known.iter().any(|(n, _, s)| *n == line && *s == spec) {
        return true;
    }
    if known.len() >= MAX_ITEMS {
        return false;
    }
    known.push((line, word.to_string(), spec));
    true
}

/// What the settings for the groups name.
#[derive(Debug, Default)]
struct Groups {
    known: Vec<Choice>,
    unknown: Vec<String>,
    /// The word that leaves the choice to the library (`auto`, `DEFAULT`)
    auto: Option<&'static str>,
    /// What the value takes out of the list of the library
    removed: Vec<String>,
    /// There were more groups than are kept
    cut: bool,
}

fn read_groups(values: &[(u32, String)]) -> Groups {
    let mut groups = Groups::default();
    for (line, value) in values {
        for (marks, word) in group_words(value) {
            if marks.contains('-') {
                let gone = group_of(word);
                groups
                    .known
                    .retain(|(_, _, spec)| Some(spec) != gone.as_ref());
                if groups.removed.len() < MAX_ITEMS {
                    groups.removed.push(word.to_string());
                }
                continue;
            }
            if word.eq_ignore_ascii_case(SUITE_B_GROUPS) {
                for name in SUITE_B {
                    if let Some(spec) = group_of(name) {
                        groups.cut |= !keep(&mut groups.known, *line, name, spec);
                    }
                }
                continue;
            }
            if let Some(auto) = ["auto", DEFAULT_GROUPS]
                .into_iter()
                .find(|auto| word.eq_ignore_ascii_case(auto))
            {
                groups.auto = Some(auto);
                continue;
            }
            match group_of(word) {
                Some(spec) => groups.cut |= !keep(&mut groups.known, *line, word, spec),
                None if groups.unknown.len() < MAX_ITEMS => groups.unknown.push(word.to_string()),
                None => groups.cut = true,
            }
        }
    }
    groups
}

/// The signature schemes of a setting, the names that are unknown, and
/// whether there were more than are kept.
fn read_sigalgs(values: &[(u32, String)]) -> (Vec<Choice>, Vec<String>, bool) {
    let mut known: Vec<Choice> = Vec::new();
    let mut unknown = Vec::new();
    let mut cut = false;
    for (line, value) in values {
        for word in value.split(|c: char| matches!(c, ':' | ',') || c.is_whitespace()) {
            // OpenSSL (3.3 and later) passes over a name behind `?` that it
            // does not know.
            let word = word.trim().trim_start_matches('?');
            if word.is_empty() {
                continue;
            }
            match tls_names::signature_scheme(word) {
                Some(spec) => cut |= !keep(&mut known, *line, word, spec),
                None => unknown.push(word.to_string()),
            }
        }
    }
    (known, unknown, cut)
}

/// What the words for versions on a `bind` line leave open is what the section
/// `global` says (`bind_parse_ssl` in `cfgparse-ssl.c`). A line without such a
/// word stays as it is: its entry names no version.
fn haproxy_defaults(all: &mut [Settings]) {
    let mut set = (None, None, BTreeSet::new());
    let is_global = |s: &Settings| s.product == HAPROXY && s.context.starts_with("global,");
    for s in all.iter().filter(|s| is_global(s)) {
        set.0 = s.min.or(set.0);
        set.1 = s.max.or(set.1);
        set.2.extend(s.disabled.iter().copied());
    }
    for s in all.iter_mut() {
        let has_words = s.min.is_some() || s.max.is_some() || !s.disabled.is_empty();
        if s.product == HAPROXY && has_words && !is_global(s) {
            s.min = s.min.or(set.0);
            s.max = s.max.or(set.1);
            s.disabled.extend(set.2.iter().copied());
        }
    }
}

/// Whether the words that switch a version off count. HAProxy: "no-sslv3/
/// no-tlsv1x are ignored", for `bind` and for `server`, when a lowest or a
/// highest version is set (`ssl_sock.c` since 1.8.0).
fn disabled_counts(s: &Settings) -> bool {
    !(matches!(s.product, HAPROXY | HAPROXY_SRV) && (s.min.is_some() || s.max.is_some()))
}

/// The versions that a product has when its file only switches some off.
struct OfItself {
    /// Those of every release
    always: &'static [Version],
    /// Those that only some releases have, and which ones
    by_release: &'static [(Version, &'static str)],
}

/// Known for the products that do not have every version by themselves. For
/// the others (Postfix, Squid, a `server` of HAProxy) what is not switched off
/// is on, SSL 3.0 too.
fn of_itself(product: &str) -> Option<OfItself> {
    use Version::{Ssl3, Tls10, Tls11, Tls12, Tls13};
    Some(match product {
        // `ssl_sock.c`: 1.8.0 to 2.1.0 "start with TLSv10 to remove SSLv3 per
        // default", and since 2.2.0 `default_min_ver` is TLS 1.2.
        HAPROXY => OfItself {
            always: &[Tls12, Tls13],
            by_release: &[
                (Ssl3, "HAProxy 1.7 and earlier"),
                (Tls10, "HAProxy 2.1 and earlier"),
                (Tls11, "HAProxy 2.1 and earlier"),
            ],
        },
        // `tls.c`: "We never want SSLv2 or SSLv3". The lowest version is 1.0
        // up to 3.0.21 and 1.2 since 3.0.22. Without `tls_max_version` the
        // highest one is 1.2 in 3.0.19 to 3.0.21 and since 3.0.23.
        RADIUS => OfItself {
            always: &[Tls12],
            by_release: &[
                (Tls10, "FreeRADIUS 3.0.21 and earlier"),
                (Tls11, "FreeRADIUS 3.0.21 and earlier"),
                (Tls13, RADIUS_TLS13),
            ],
        },
        // "FAQ: SSL" of IBM: "SSLv3 was disabled by default in 8.0.0.10,
        // 8.5.5.4, and 9.0.0.0". APAR PH36870, "Remove TLSv10 and TLSv11 from
        // IHS defaults", is in 8.5.5.20 and 9.0.5.9.
        IBM_HTTP_SERVER => OfItself {
            always: &[Tls12, Tls13],
            by_release: IBM_BY_RELEASE,
        },
        // The same page, `SSLProtocolDisable`: "TLSv13 is disabled by default
        // on z/OS and on PROXY (outbound via mod_proxy_http) connections".
        IBM_HTTP_PROXY => OfItself {
            always: &[Tls12],
            by_release: IBM_BY_RELEASE,
        },
        // `tcptls.c`: `disable_ssl = 1` for each server.
        ASTERISK => OfItself {
            always: &[Tls10, Tls11, Tls12, Tls13],
            by_release: &[],
        },
        _ => return None,
    })
}

const IBM_BY_RELEASE: &[(Version, &str)] = &[
    (
        Version::Ssl3,
        "IBM HTTP Server before 8.0.0.10, 8.5.5.4 and 9.0.0.0",
    ),
    (
        Version::Tls10,
        "IBM HTTP Server before 8.5.5.20 and 9.0.5.9",
    ),
    (
        Version::Tls11,
        "IBM HTTP Server before 8.5.5.20 and 9.0.5.9",
    ),
];

const RADIUS_TLS13: &str =
    "some releases of FreeRADIUS before 3.0.23, as tls_max_version is not set";

/// FreeRADIUS has TLS 1.3 only where `tls_max_version` names it: "yes, we only
/// use TLS 1.3 if it's EXPLICITELY ENABLED" (`tls.c`).
fn radius_leaves_13_out(s: &Settings) -> bool {
    s.product == RADIUS && s.max.is_none() && s.min.is_some_and(|min| min < Version::Tls13)
}

/// Whether a release that has SSL 3.0 by itself can read the file. The word
/// that turns TLS 1.3 off is younger than the releases that turned SSL 3.0 off
/// (HAProxy 1.8 brought both).
fn can_be_so_old(s: &Settings, version: Version) -> bool {
    version != Version::Ssl3 || !s.disabled.contains(&Version::Tls13)
}

/// The versions that are on in some releases of the product and off in the
/// others, each with the releases.
fn of_some_releases(s: &Settings, enabled: &[Version]) -> Vec<(Version, &'static str)> {
    if radius_leaves_13_out(s) {
        return vec![(Version::Tls13, RADIUS_TLS13)];
    }
    let only_switched_off =
        s.explicit.is_none() && s.min.is_none() && !s.disabled.is_empty() && disabled_counts(s);
    let Some(own) = of_itself(s.product).filter(|_| only_switched_off) else {
        return Vec::new();
    };
    let known = own.by_release.iter().copied();
    known
        .filter(|(v, _)| {
            !s.disabled.contains(v)
                && !enabled.contains(v)
                && can_be_so_old(s, *v)
                && s.max.is_none_or(|max| *v <= max)
        })
        .collect()
}

/// The same, as a sentence.
fn by_release(s: &Settings, enabled: &[Version]) -> Option<String> {
    let others = of_some_releases(s, enabled).into_iter();
    let others: Vec<String> = others
        .map(|(v, releases)| format!("{} with {releases}", v.label()))
        .collect();
    (!others.is_empty()).then(|| {
        format!(
            "also on, by release: {}. The file does not say which release reads it",
            others.join("; ")
        )
    })
}

/// The versions a block enables, and how that is known. `None` when the
/// file leaves the versions to the TLS library.
fn enabled_versions(s: &Settings) -> Option<(Vec<Version>, &'static str)> {
    let (mut set, basis): (BTreeSet<Version>, &'static str) = match (&s.explicit, s.min) {
        (Some(list), _) => (list.clone(), "listed in this file"),
        (None, Some(min)) => (
            Version::SUPPORTED
                .into_iter()
                .filter(|v| *v >= min)
                .collect(),
            "from the lowest version this file allows upward",
        ),
        (None, None) if !s.disabled.is_empty() && disabled_counts(s) => {
            let all = match of_itself(s.product) {
                None => Version::SUPPORTED.into_iter().collect(),
                Some(own) => {
                    let is_left =
                        |v: &Version| !s.disabled.contains(v) && s.max.is_none_or(|max| *v <= max);
                    let always = own.always.iter().copied().filter(is_left);
                    let always: BTreeSet<Version> = always.collect();
                    // A file that leaves none of them is for the releases
                    // that have older ones.
                    if always.is_empty() {
                        own.by_release
                            .iter()
                            .map(|(v, _)| *v)
                            .filter(|v| own.always.iter().all(|always| v < always))
                            .filter(|v| can_be_so_old(s, *v))
                            .collect()
                    } else {
                        always
                    }
                }
            };
            (all, "every version this file does not turn off")
        }
        (None, None) if !s.also.is_empty() => (BTreeSet::new(), TURNED_ON),
        // Up to TLS 1.3 is what every library does by itself.
        (None, None) => {
            let max = s.max.filter(|max| *max < Version::Tls13)?;
            return Some((vec![max], UP_TO));
        }
    };
    if disabled_counts(s) {
        set.retain(|v| !s.disabled.contains(v));
    }
    if radius_leaves_13_out(s) {
        set.remove(&Version::Tls13);
    }
    if let Some(min) = s.min {
        set.retain(|v| *v >= min);
    }
    if let Some(max) = s.max {
        set.retain(|v| *v <= max);
    }
    set.extend(s.also.iter().copied());
    Some((set.into_iter().collect(), basis))
}

/// The TLS algorithms the JDK's secure defaults disable and that a list in
/// a file leaves out.
fn java_not_disabled(items: &[String]) -> Vec<&'static str> {
    const EXPECTED: &[&str] = &[
        "SSLv3",
        "TLSv1",
        "TLSv1.1",
        "RC4",
        "DES",
        "3DES_EDE_CBC",
        "anon",
        "NULL",
    ];
    EXPECTED
        .iter()
        .copied()
        .filter(|name| {
            !items.iter().any(|item| {
                item.split_whitespace()
                    .next()
                    .is_some_and(|first| first.eq_ignore_ascii_case(name))
            })
        })
        .collect()
}

fn join_clipped(values: &[(u32, String)], separator: &str) -> String {
    clip(
        &values
            .iter()
            .map(|(_, v)| v.as_str())
            .collect::<Vec<_>>()
            .join(separator),
    )
}

/// What the settings of one file add to the report.
struct Report<'a> {
    rel: &'a str,
    file_name: &'a str,
    basis: Basis,
    /// The algorithms that are in the report, each with its line and how it
    /// is known. The versions of a block share most of theirs.
    held: HashMap<(u32, Basis, AlgorithmSpec), String>,
    /// How much was added
    added: usize,
}

impl<'a> Report<'a> {
    fn new(rel: &'a str, file_name: &'a str, basis: Basis) -> Self {
        Self {
            rel,
            file_name,
            basis,
            held: HashMap::new(),
            added: 0,
        }
    }

    /// Add an algorithm once for its line, and give its reference.
    fn algorithm(
        &mut self,
        out: &mut Found,
        spec: &AlgorithmSpec,
        basis: Basis,
        place: &Occurrence,
    ) -> String {
        let key = (place.line.unwrap_or(0), basis, spec.clone());
        if let Some(reference) = self.held.get(&key) {
            return reference.clone();
        }
        let reference = keys::emit_algorithm(out, spec, basis, place, &[], None);
        self.added += 1;
        self.held.insert(key, reference.clone());
        reference
    }
}

/// Add the protocol assets of one group of settings.
fn emit(s: &Settings, report: &mut Report<'_>, out: &mut Found) {
    if let Some(line) = s.static_key {
        return openvpn::emit_static(s, line, report, out);
    }
    let (rel, file_name, basis) = (report.rel, report.file_name, report.basis);
    let mut ciphers = Ciphers {
        own_words: s.product == "F5 BIG-IP",
        ..Ciphers::default()
    };
    for (line, value) in &s.cipher_strings {
        ciphers.read_string(*line, value);
    }
    ciphers.settle();
    for (line, value) in &s.suites13 {
        for name in value.split(|c: char| c == ':' || c == ',' || c.is_whitespace()) {
            let name = name.trim();
            if !name.is_empty() && !ciphers.add_suite(*line, name) {
                ciphers.unknown.push(name.to_string());
            }
        }
    }
    for (line, name) in &s.suite_names {
        if !ciphers.add_suite(*line, name) {
            ciphers.unknown.push(name.clone());
        }
    }
    let Groups {
        known: groups,
        unknown: unknown_groups,
        auto: auto_groups,
        removed: removed_groups,
        cut: groups_cut,
    } = read_groups(&s.groups);
    let (sigalgs, unknown_sigalgs, sigalgs_cut) = read_sigalgs(&s.sigalgs);
    out.partly_read |= s.cut || ciphers.cut || groups_cut || sigalgs_cut;
    let versions = enabled_versions(s);
    let mut slots: Vec<Option<Version>> = match &versions {
        Some((list, _)) if !list.is_empty() => list.iter().copied().map(Some).collect(),
        _ => vec![None],
    };
    // A version that is only turned on leaves the others as they are, and one
    // that is turned off leaves those that only some releases have. What the
    // versions here cannot use is for one of the others, and the file does not
    // say for which.
    let others = match &versions {
        Some((list, TURNED_ON)) => {
            let known = Version::SUPPORTED.into_iter();
            known
                .filter(|v| !list.contains(v) && !s.disabled.contains(v))
                .collect()
        }
        Some((list, _)) => of_some_releases(s, list).iter().map(|(v, _)| *v).collect(),
        None => Vec::new(),
    };
    if let Some((list, _)) = versions.as_ref().filter(|_| !others.is_empty()) {
        let by_none = |tls13: bool, tls12: bool| {
            !list.iter().any(|v| can_use(*v, tls13, tls12))
                && others.iter().any(|v| can_use(*v, tls13, tls12))
        };
        let suites = ciphers.suites.iter();
        let not_read = ciphers.not_read.iter();
        if suites
            .map(|named| (named.parts.tls13, named.needs_tls12()))
            .chain(not_read.map(|(_, written, ..)| (is_name_of_13(written), needs_tls12(written))))
            .any(|(tls13, tls12)| by_none(tls13, tls12))
            || (!list.contains(&Version::Tls13)
                && others.contains(&Version::Tls13)
                && groups
                    .iter()
                    .any(|(_, _, spec)| spec.class() != Class::ClassicalPublicKey))
        {
            slots.push(None);
        }
    }
    let place = |line| {
        let place = Occurrence::at(rel).line(line).symbol(s.product.to_string());
        if s.in_code {
            place.context("setting in source code; whether it ever runs is not known")
        } else {
            place
        }
    };
    let occurrence = place(s.line);
    for slot in slots {
        let is13 = slot == Some(Version::Tls13);
        let before13 = slot.is_some_and(|v| v < Version::Tls13);
        let before12 = slot.is_some_and(|v| v < Version::Tls12);
        let mut protocol = ProtocolAsset::new(ProtocolType::Tls, slot.map(Version::number));
        let mut references: BTreeSet<String> = BTreeSet::new();
        let relate = |protocol: &mut ProtocolAsset, role: &str, reference: &str| {
            let related = Related::new(role, reference);
            if !protocol.related.contains(&related) {
                protocol.related.push(related);
            }
        };

        // Groups: a post-quantum or hybrid group needs TLS 1.3. Before that
        // version only a suite with an ephemeral exchange uses a group (RFC
        // 8422, RFC 7919), so where every suite is named and none of them has
        // one, the groups of the file say nothing of the version.
        let no_group_is_used = before13
            && ciphers.names_every_suite()
            && !ciphers
                .suites
                .iter()
                .any(|named| named.is_ephemeral() && !(before12 && named.needs_tls12()));
        let mut group_names: Vec<String> = Vec::new();
        let mut key_exchange_known = false;
        for (line, word, spec) in &groups {
            let occurrence = place(*line);
            if no_group_is_used || (before13 && spec.class() != Class::ClassicalPublicKey) {
                continue;
            }
            let reference = report.algorithm(out, spec, basis, &occurrence);
            relate(&mut protocol, "keyExchange", &reference);
            references.insert(reference.clone());
            if !group_names.contains(word) {
                group_names.push(word.clone());
            }
            key_exchange_known = true;
        }
        for (line, role, spec) in &s.more {
            let exchange = *role == "keyExchange";
            // Parameters for Diffie-Hellman are for TLS 1.2 and earlier: in
            // TLS 1.3 a group is one with a name.
            if exchange && is13 {
                continue;
            }
            let occurrence = place(*line);
            let reference = report.algorithm(out, spec, basis, &occurrence);
            relate(&mut protocol, role, &reference);
            references.insert(reference);
            key_exchange_known |= exchange;
        }
        let mut signature_names: Vec<String> = Vec::new();
        for (line, word, spec) in &sigalgs {
            let occurrence = place(*line);
            let reference = report.algorithm(out, spec, basis, &occurrence);
            relate(&mut protocol, "signature", &reference);
            references.insert(reference.clone());
            if !signature_names.contains(word) {
                signature_names.push(word.clone());
            }
        }

        // OpenVPN: the ciphers and the HMAC of the data channel.
        let channel = openvpn::DataChannel::of(s);
        for (line, role, spec) in &channel.uses {
            let reference = report.algorithm(out, spec, basis, &place(*line));
            relate(&mut protocol, role, &reference);
            references.insert(reference);
        }

        // Cipher suites named in the file.
        let mut named_here = 0usize;
        let mut too_new = 0usize;
        for named in &ciphers.suites {
            if (is13 && !named.parts.tls13) || (before13 && named.parts.tls13) {
                continue;
            }
            if before12 && named.needs_tls12() {
                too_new += 1;
                continue;
            }
            named_here += 1;
            let mut suite = CipherSuite {
                name: Some(named.name().to_string()),
                ..CipherSuite::default()
            };
            let occurrence = place(named.line);
            for spec in named.parts.algorithms() {
                let reference = report.algorithm(out, spec, basis, &occurrence);
                if !suite.algorithms.contains(&reference) {
                    suite.algorithms.push(reference.clone());
                }
                references.insert(reference);
            }
            if let Some(found) = named.standard.and_then(iana::tls_suite_by_name) {
                suite.identifiers = vec![
                    format!("0x{:02X}", found.id.0),
                    format!("0x{:02X}", found.id.1),
                ];
            }
            if named.parts.tls13 || named.is_ephemeral() {
                suite.groups.clone_from(&group_names);
            }
            suite.signature_schemes.clone_from(&signature_names);
            if named.parts.key_exchange.is_some() {
                key_exchange_known = true;
            }
            if !protocol.cipher_suites.contains(&suite) {
                protocol.cipher_suites.push(suite);
            }
        }
        // Names that the suite reader does not read in full: each is said,
        // with what its runs of neighbours give, as in a protocol entry of a
        // document (`ingest::unread_suite`). A name in the TLS 1.3 form goes
        // with TLS 1.3, any other with the versions before it.
        for (line, written, ..) in &ciphers.not_read {
            let occurrence = place(*line);
            let tls13 = is_name_of_13(written);
            if (is13 && !tls13) || (before13 && tls13) {
                continue;
            }
            if before12 && needs_tls12(written) {
                too_new += 1;
                continue;
            }
            named_here += 1;
            let spec = crate::ingest::unread_suite(written);
            let reference = report.algorithm(out, &spec, basis, &occurrence);
            references.insert(reference.clone());
            let suite = CipherSuite {
                name: Some(written.clone()),
                algorithms: vec![reference],
                ..CipherSuite::default()
            };
            if !protocol.cipher_suites.contains(&suite) {
                protocol.cipher_suites.push(suite);
            }
        }

        // Key exchange that a selector asks for by name (TLS 1.2 and
        // earlier: a TLS 1.3 suite does not name its key exchange).
        if !is13 {
            for (line, spec) in ciphers.selector_key_exchange() {
                let occurrence = place(line);
                let reference =
                    report.algorithm(out, &spec, Basis::FamilyOnly.min(basis), &occurrence);
                relate(&mut protocol, "keyExchange", &reference);
                references.insert(reference);
                key_exchange_known = true;
            }
            for (role, specs) in [
                ("signature", ciphers.selector_signatures()),
                ("encryption", ciphers.selector_ciphers()),
            ] {
                for (line, spec) in specs {
                    let occurrence = place(line);
                    let basis = Basis::FamilyOnly.min(basis);
                    let reference = report.algorithm(out, &spec, basis, &occurrence);
                    relate(&mut protocol, role, &reference);
                    references.insert(reference);
                }
            }
        }

        report.added += 1 + protocol.cipher_suites.len() + references.len();
        let version_text = slot.map_or("TLS", Version::label);
        let id = keys::public_id(
            format!(
                "tls settings\0{rel}\0{}\0{}\0{}\0{version_text}",
                s.product, s.context, s.line
            )
            .as_bytes(),
        );
        let bom_ref = format!("crypto/protocol/tls/{id}");
        let name = format!("{version_text} settings: {}, {file_name}", s.product);
        let mut asset = Asset::new(
            bom_ref.clone(),
            name,
            AssetKind::Protocol(Box::new(protocol)),
            basis,
            occurrence.clone(),
        )
        .with("kind", "protocol-settings")
        .with("tls.product", s.product)
        .described(if s.in_code {
            "The TLS settings that one place of a program sets for one protocol version. Whether \
             this code ever runs is not known. What the program leaves unset, or sets in another \
             way, is not listed."
        } else {
            "The TLS settings one block of a configuration file sets for one protocol version. \
             What the file leaves unset is decided by the TLS library and is not listed."
        });
        if s.in_code {
            asset = asset.with(super::code::FOUND_BY, super::code::CALL);
        }
        if !s.context.is_empty() {
            asset = asset.with("tls.context", s.context.clone());
        }
        match &versions {
            Some((list, how)) => {
                let labels: Vec<&str> = list.iter().map(|v| v.label()).collect();
                asset = asset
                    .with(
                        "tls.versions",
                        if labels.is_empty() {
                            "none".to_string()
                        } else {
                            labels.join(", ")
                        },
                    )
                    .with("tls.versions.basis", *how);
                if let Some(text) = by_release(s, list) {
                    asset = asset.with("tls.versions.note", text);
                }
            }
            // Of a program only what it sets is said.
            None if s.in_code => {}
            None if s.notes.contains_key(UNKNOWN_VERSIONS) => {
                let text = "the setting for the versions names none that is known";
                asset = asset.with("tls.versions", text);
            }
            None => {
                // The reader knows the settings of each product by name: it
                // can say that it found none, not that the file has none.
                asset = asset.with(
                    "tls.versions",
                    Elsewhere::missing(s.elsewhere.versions, "versions"),
                );
            }
        }
        if s.all_word {
            // mod_ssl, `SSLProtocol`: "all" has SSL 3.0 as well, except where
            // OpenSSL was built without it.
            let old = is_apache(s.product) && !s.disabled.contains(&Version::Ssl3);
            asset = asset.with(
                "tls.versions.note",
                if old {
                    "\"all\" is read as TLS 1.0 and later: what it stands for depends on the TLS \
                     library, and SSL 3.0 is among them where the library still has it"
                } else {
                    ALL_VERSIONS
                },
            );
        }
        if let Some(max) = s.max {
            asset = asset.with("tls.maxVersion", max.label());
        }
        if let Some(reason) = slot.and_then(Version::weak) {
            let highest = versions.as_ref().is_some_and(|(_, how)| *how == UP_TO);
            asset = asset.with(
                "protocol.weakVersion",
                if highest {
                    format!("{version_text} is the highest version allowed")
                } else {
                    reason.to_string()
                },
            );
        }
        if !is13 {
            if !s.cipher_strings.is_empty() {
                asset = asset.with("tls.cipherList", join_clipped(&s.cipher_strings, " | "));
            }
            if !ciphers.selectors.is_empty() {
                let words = ciphers.selectors.iter().map(|s| s.words.as_str());
                let words: Vec<&str> = words.collect();
                asset = asset.with("tls.cipherList.selectors", clip(&words.join(" ")));
            }
            if let Some(level) = ciphers.level {
                asset = asset.with("tls.cipherList.securityLevel", level.to_string());
            }
            let nothing = ciphers.select_nothing();
            if !nothing.is_empty() {
                asset = asset.with("tls.cipherList.selectNothing", clip(&nothing.join(" ")));
            }
            if !ciphers.excluded.is_empty() {
                asset = asset.with("tls.cipherList.excluded", clip(&ciphers.excluded.join(" ")));
            }
            for (property, permits) in [
                (
                    "tls.permits.anonymous",
                    ciphers.permits_anonymous(s.product),
                ),
                (
                    "tls.permits.null",
                    ciphers.permits_null(s.product, before13),
                ),
                ("tls.permits.export", ciphers.permits_export(s.product)),
            ] {
                if let Some(permits) = permits {
                    asset = permits.note(asset, property);
                }
            }
            let weak = ciphers.weak_selectors();
            if !weak.is_empty() {
                asset = asset.with("tls.permits.weak", weak.join(", "));
            }
        }
        if !before13 && !s.suites13.is_empty() {
            asset = asset.with("tls.cipherSuites13", join_clipped(&s.suites13, " | "));
            // The suites of RFC 9150 protect against changes only.
            let open = s
                .suites13
                .iter()
                .flat_map(|(_, list)| list.split([':', ',', ' ']))
                .find_map(|name| {
                    let (standard, parts) = tls_names::suite(name.trim())?;
                    (parts.tls13 && parts.null_cipher).then_some(standard?)
                });
            if let Some(name) = open.filter(|_| !asset.properties.contains_key("tls.permits.null"))
            {
                let said = format!("{}{name}", tls_names::NAMES_THE_SUITE);
                asset = asset.with("tls.permits.null", said);
            }
        }
        if !s.groups.is_empty() {
            asset = asset.with("tls.groups", join_clipped(&s.groups, " | "));
        }
        asset = channel.describe(asset);
        if !s.sigalgs.is_empty() {
            asset = asset.with("tls.signatureSchemes", join_clipped(&s.sigalgs, " | "));
        }
        if !ciphers.unknown.is_empty() {
            asset = asset.with(
                "tls.cipherSuites.notRecognised",
                clip(&ciphers.unknown.join(" ")),
            );
        }
        if !unknown_groups.is_empty() {
            asset = asset.with("tls.groups.notRecognised", clip(&unknown_groups.join(" ")));
        }
        if !unknown_sigalgs.is_empty() {
            asset = asset.with(
                "tls.signatureSchemes.notRecognised",
                clip(&unknown_sigalgs.join(" ")),
            );
        }
        let no_suites = named_here == 0 && (ciphers.selectors.is_empty() || is13);
        if !(no_suites && s.in_code) {
            asset = asset.with(
                "tls.cipherSuites.source",
                if named_here > 0 {
                    "named in this file".to_string()
                } else if no_suites && too_new > 0 {
                    format!("none of the {too_new} suites that this file names works with {version_text}")
                } else if no_suites {
                    // The line of another block is of help only where this
                    // block sets no suites at all.
                    let none = s.cipher_strings.is_empty() && s.suites13.is_empty();
                    let elsewhere = s.elsewhere.suites.filter(|_| none);
                    let not_known = s.not_known.filter(|_| none && elsewhere.is_none());
                    if is13 && ciphers.select_for_older() {
                        FOR_OLDER.to_string()
                    } else if let Some(line) = not_known {
                        format!(
                            "line {line} has a setting for ciphers that is not read here: it can \
                             name the cipher suites"
                        )
                    } else {
                        format!(
                            "{}: the TLS library's default applies unless they are set elsewhere",
                            Elsewhere::missing(elsewhere, "cipher suites")
                        )
                    }
                } else {
                    "chosen by the TLS library from the keywords of the cipher list".to_string()
                },
            );
        }
        // Whether the file decides the key exchange. Before TLS 1.3 the
        // cipher suite names it; in TLS 1.3 only the groups do.
        let open = groups.is_empty() || auto_groups.is_some();
        let says_of_groups = auto_groups.is_some() || !s.in_code;
        if says_of_groups && (!key_exchange_known || (open && !before13)) {
            asset = asset.with(
                "tls.keyExchange.default",
                if let Some(word) = auto_groups {
                    let without = if removed_groups.is_empty() {
                        String::new()
                    } else {
                        format!(" without {}", clip(&removed_groups.join(", ")))
                    };
                    format!("the file leaves the groups to the TLS library ({word}{without})")
                } else {
                    let elsewhere = s.elsewhere.groups.filter(|_| s.groups.is_empty());
                    Elsewhere::missing(elsewhere, "groups")
                },
            );
        }
        if let Some(items) = &s.java_disabled {
            let missing = java_not_disabled(items);
            if !missing.is_empty() {
                asset = asset.with("java.tls.notDisabled", missing.join(", "));
            }
            asset = asset.with("java.tls.disabledAlgorithms", clip(&items.join(", ")));
        }
        for (name, value) in &s.notes {
            asset = asset.with(name, value.clone());
        }
        for (name, other) in [
            (CERTIFICATE_FILE, Holds::PrivateKey),
            (KEY_FILE, Holds::Certificate),
        ] {
            let paths: Vec<&str> = s
                .files
                .iter()
                .filter(|file| file.holds != other)
                .map(|file| file.path.as_str())
                .collect();
            if !paths.is_empty() {
                asset = asset.with(name, clip(&paths.join(" | ")));
            }
        }
        asset.names_files.clone_from(&s.files);
        let mut void = s.void.clone();
        if !s.disabled.is_empty() && !disabled_counts(s) {
            let words: Vec<&str> = s.disabled.iter().map(|v| v.label()).collect();
            void.push(format!(
                "the words that turn off {}: HAProxy passes over them where a lowest or a highest \
                 version is set",
                words.join(", ")
            ));
        }
        if !void.is_empty() {
            asset = asset.with("tls.setting.notInEffect", clip(&void.join(" | ")));
        }
        out.add(asset);
        for reference in references {
            out.uses(&bom_ref, &reference);
        }
    }
}

/// The TLS settings of one place in a file, for the readers of formats that
/// this one does not take apart. The product and the words for the place are
/// the reader's own: no name from the file may stand in them.
pub(super) struct Policy(Settings);

impl Policy {
    pub(super) fn new(product: &'static str, place: &str, line: u32) -> Self {
        Self(Settings {
            product,
            context: place.to_string(),
            line,
            ..Settings::default()
        })
    }

    /// The settings that the code of a program makes.
    pub(super) fn of_program(product: &'static str, line: u32) -> Self {
        let mut policy = Self::new(product, "", line);
        policy.0.in_code = true;
        policy
    }

    /// The line of a setting. The first one is where the settings stand, for
    /// a policy that was made with no line.
    pub(super) fn found_at(&mut self, line: u32) {
        if self.0.line == 0 {
            self.0.line = line;
        }
    }

    /// An OpenSSL cipher list, for TLS 1.2 and earlier.
    pub(super) fn cipher_list(&mut self, line: u32, list: &str) {
        self.0.cipher_strings.push((line, list.to_string()));
    }

    /// The suites of TLS 1.3, separated by colons.
    pub(super) fn suites13(&mut self, line: u32, list: &str) {
        self.0.suites13.push((line, list.to_string()));
    }

    /// One suite by its name.
    pub(super) fn suite(&mut self, line: u32, name: &str) {
        if self.0.suite_names.len() < MAX_ITEMS {
            self.0.suite_names.push((line, name.to_string()));
        } else {
            self.0.cut = true;
        }
    }

    pub(super) fn groups(&mut self, line: u32, list: &str) {
        self.0.groups.push((line, list.to_string()));
    }

    pub(super) fn signature_schemes(&mut self, line: u32, list: &str) {
        self.0.sigalgs.push((line, list.to_string()));
    }

    /// The versions are listed one by one, and this is one of them.
    pub(super) fn version(&mut self, version: Version) {
        self.0
            .explicit
            .get_or_insert_with(BTreeSet::new)
            .insert(version);
    }

    /// The version is on, whatever the other settings say of it.
    pub(super) fn also(&mut self, version: Version) {
        self.0.also.insert(version);
    }

    pub(super) fn without(&mut self, version: Version) {
        self.0.disabled.insert(version);
    }

    pub(super) fn at_least(&mut self, version: Version) {
        self.0.min = Some(version);
    }

    pub(super) fn at_most(&mut self, version: Version) {
        self.0.max = Some(version);
    }

    /// An algorithm that a setting names for a use of its own.
    pub(super) fn uses(&mut self, line: u32, role: &'static str, spec: AlgorithmSpec) {
        if self.0.more.len() < MAX_ITEMS {
            self.0.more.push((line, role, spec));
        } else {
            self.0.cut = true;
        }
    }

    pub(super) fn note(&mut self, name: &'static str, value: impl Into<String>) {
        self.0.notes.insert(name.to_string(), value.into());
    }

    /// A line of the file that does not count, and why.
    pub(super) fn not_counted(&mut self, why: String) {
        self.0.void.push(why);
    }

    /// A command of OpenSSL (`SSL_CONF_cmd`): its name and its value. Returns
    /// whether both are known.
    pub(super) fn command(&mut self, name: &str, value: &str, line: u32) -> bool {
        conf_command(name, value, line, &mut self.0)
    }

    /// Whether there is anything to say, a note too.
    pub(super) fn has_something(&self) -> bool {
        self.is_set() || !self.0.notes.is_empty()
    }

    /// Whether a setting for the versions, the suites or the groups was seen.
    pub(super) fn is_set(&self) -> bool {
        self.0.has_content()
    }

    pub(super) fn emit(&self, rel: &str, out: &mut Found) {
        self.emit_as(Basis::Read, rel, out);
    }

    /// The same for settings of which it is not known whether they are ever
    /// used, as those in the code of a program.
    pub(super) fn emit_as(&self, basis: Basis, rel: &str, out: &mut Found) {
        let file = rel.rsplit(['/', '!']).next().unwrap_or(rel);
        emit(&self.0, &mut Report::new(rel, file, basis), out);
    }
}

/// Whether the text can hold a TLS setting at all.
fn mentions_tls(data: &[u8]) -> bool {
    [
        &b"ssl"[..],
        b"SSL",
        b"Ssl",
        b"tls",
        b"TLS",
        b"Tls",
        b"ipher",
        b"MinProtocol",
    ]
    .iter()
    .any(|needle| find(data, needle).is_some())
        || mentions_groups(data)
        || mentions_a_tunnel(data)
}

/// Whether the text can be a tunnel of OpenVPN that names no cipher.
fn mentions_a_tunnel(data: &[u8]) -> bool {
    let has = |word: &[u8]| find(data, word).is_some();
    has(b"ncp-disable")
        || (has(b"secret")
            && (has(b"tun") || has(b"tap") || has(b"ifconfig") || has(b"OpenVPN Static key")))
        // `auth` stands in many texts, and the line for the device in few.
        || (has(b"auth")
            && [&b"dev tun"[..], b"dev\ttun", b"dev tap", b"dev\ttap", b"dev-type "]
                .iter()
                .any(|line| has(line)))
}

/// Whether the text can hold a list of groups that stands alone (`Groups =
/// X25519MLKEM768:X25519`): the name of the setting, and a word of the names
/// of groups.
fn mentions_groups(data: &[u8]) -> bool {
    let any = |words: &[&[u8]]| words.iter().any(|word| find(data, word).is_some());
    any(&[b"roups", b"urves"])
        && any(&[
            b"25519",
            b"MLKEM",
            b"mlkem",
            b"secp",
            b"prime256v1",
            b"P-256",
            b"P-384",
            b"P-521",
            b"X448",
            b"x448",
            b"ffdhe",
            b"brainpool",
            b"DEFAULT",
        ])
}

/// The statements of a text, as they are put together.
struct Statements<'a> {
    limits: &'a crate::limits::Limits,
    lines: Vec<Line>,
    current: String,
    /// The line at which the current statement starts
    start: u32,
    /// The current statement is longer than a line may be: it is left out
    too_long: bool,
    /// Something was left out
    cut: bool,
}

impl<'a> Statements<'a> {
    fn new(limits: &'a crate::limits::Limits) -> Self {
        Self {
            limits,
            lines: Vec::new(),
            current: String::new(),
            start: 1,
            too_long: false,
            cut: false,
        }
    }

    fn full(&self) -> bool {
        self.lines.len() >= self.limits.text_max_lines
    }

    fn push(&mut self, ch: char, number: u32) {
        if self.current.is_empty() {
            if ch.is_whitespace() {
                return;
            }
            self.start = number;
        }
        if self.current.len() >= self.limits.text_max_line_bytes {
            self.too_long = true;
            self.cut = true;
        }
        if !self.too_long {
            self.current.push(if ch == '\n' { ' ' } else { ch });
        }
    }

    /// End the current statement. `end` is what ended it, when it belongs to
    /// the statement.
    fn finish(&mut self, end: Option<char>) {
        if std::mem::take(&mut self.too_long) {
            self.current.clear();
        }
        self.current.extend(end);
        // A block whose name was left out still opens a block.
        if !self.current.is_empty() && self.current != ";" {
            self.lines
                .extend(conftext::split(self.start, 0, &self.current));
        }
        self.current.clear();
    }

    fn close_block(&mut self, number: u32) {
        self.finish(None);
        self.lines.extend(conftext::split(number, 0, "}"));
    }

    /// The end of a sentence or an example in a document: what stands there
    /// is no setting, unless it starts with the name of one. A setting that
    /// does not end is kept, and said where it is the end of an example
    /// (`last`); a quoted value goes on behind an empty line. Returns whether
    /// a new statement starts.
    fn end_of_text(&mut self, quoted: bool, last: bool) -> bool {
        let mut words = self.current.split_whitespace();
        if words.next().is_some_and(is_nginx_setting) {
            if quoted && !last {
                return false;
            }
            self.cut |= last;
            self.finish(None);
        } else {
            // A quote that does not end may be an apostrophe. What stands
            // behind it was not looked at.
            self.cut |= quoted && words.any(is_nginx_setting);
            self.current.clear();
            self.too_long = false;
        }
        true
    }

    /// What is left at the end of the text was not ended: it is kept, and
    /// the text is not called read whole.
    fn end(mut self, open: bool) -> (Vec<Line>, bool) {
        let unfinished = !self.current.trim().is_empty();
        self.finish(None);
        (self.lines, self.cut || unfinished || open)
    }
}

/// Where statements of nginx stand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Around {
    /// In a file of their own: what does not end was not read.
    File,
    /// In an example of a document, which may show other text as well.
    Example,
    /// Among the sentences of a document: an empty line ends a sentence.
    Sentences,
}

/// Whether a word is the name of a setting of nginx.
fn is_nginx_setting(word: &str) -> bool {
    word.contains("ssl_")
        && DIRECTIVES
            .iter()
            .any(|d| matches!(d.product, NGINX | NGINX_UP) && d.key == word)
}

/// Split an nginx configuration into its statements, the way nginx reads it.
/// A statement ends at `;` or opens a block with `{`. A quote, a `#` and a
/// `}` mean something only where a word starts: in `https://a.test/#home`
/// and in `/it's` they are part of the word. A `{` behind `$` belongs to the
/// name of a variable. Every statement keeps the number of its line, also
/// when several stand on one. The second value is true when something was
/// left out.
fn nginx_statements(
    text: &str,
    limits: &crate::limits::Limits,
    around: Around,
) -> (Vec<Line>, bool) {
    let mut out = Statements::new(limits);
    let mut number = 1u32;
    let mut in_word = false;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut variable = false;
    let mut comment = false;
    for (at, ch) in text.char_indices() {
        let here = number;
        if ch == '\n' {
            number = number.saturating_add(1);
            comment = false;
            let next = text.get(at + 1..).and_then(|rest| rest.lines().next());
            if around == Around::Sentences
                && next.is_none_or(|line| line.trim().is_empty())
                && out.end_of_text(quote.is_some(), false)
            {
                (in_word, quote, escaped, variable) = (false, None, false, false);
                continue;
            }
        }
        if comment {
            continue;
        }
        if out.full() || here as usize > limits.text_max_lines {
            out.cut = true;
            return out.end(false);
        }
        let after_dollar = std::mem::take(&mut variable);
        if escaped {
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
            in_word = true;
        } else if let Some(open) = quote {
            if ch == open {
                quote = None;
                in_word = false;
            }
        } else if ch.is_whitespace() {
            in_word = false;
        } else if ch == ';' || (ch == '{' && !(in_word && after_dollar)) {
            in_word = false;
            out.finish(Some(ch));
            continue;
        } else if !in_word {
            match ch {
                '#' => {
                    comment = true;
                    continue;
                }
                '}' => {
                    out.close_block(here);
                    continue;
                }
                '"' | '\'' => quote = Some(ch),
                _ => {
                    in_word = true;
                    variable = ch == '$';
                }
            }
        } else {
            variable = ch == '$';
        }
        out.push(ch, here);
    }
    if around == Around::File {
        return out.end(quote.is_some());
    }
    out.end_of_text(quote.is_some(), true);
    (out.lines, out.cut)
}

/// The mark of a line that starts or ends an example in a document. `open` is
/// that of the example around it: only the same one ends it.
fn fence_of(line: &str, open: Option<&str>) -> Option<&'static str> {
    let line = line.trim_start();
    let mark = FENCES.into_iter().find(|mark| line.starts_with(mark))?;
    // Code between backquotes on one line is no fence.
    let inline = mark == FENCES[0] && line.trim_start_matches('`').contains('`');
    (!inline && open.is_none_or(|open| open == mark)).then_some(mark)
}

/// The parts of a document: how many lines stand before each, its text, and
/// whether it is an example between two fences.
fn parts_of(text: &str) -> Vec<(u32, &str, bool)> {
    let mut parts = Vec::new();
    let mut fence: Option<&str> = None;
    let (mut from, mut at) = (0usize, 0usize);
    let mut before = 0u32;
    for (number, line) in (1u32..).zip(text.split_inclusive('\n')) {
        let start = at;
        at += line.len();
        let Some(mark) = fence_of(line, fence) else {
            continue;
        };
        parts.push((before, text.get(from..start).unwrap_or(""), fence.is_some()));
        fence = fence.is_none().then_some(mark);
        (from, before) = (at, number);
    }
    parts.push((before, text.get(from..).unwrap_or(""), fence.is_some()));
    parts
}

/// The setting lines of a document that holds settings of nginx. Each example
/// between fences is read by itself, as the file that it shows, and so is the
/// text between two of them.
fn document_lines(text: &str, limits: &crate::limits::Limits) -> SettingLines {
    let mut all = SettingLines {
        lines: Vec::new(),
        cut: false,
        known: true,
    };
    for (before, part, example) in parts_of(text) {
        if before as usize >= limits.text_max_lines {
            all.cut = true;
            break;
        }
        let (lines, cut) = if has_nginx_settings(part) {
            let around = if example {
                Around::Example
            } else {
                Around::Sentences
            };
            nginx_statements(part, limits, around)
        } else {
            code_lines(part, limits)
        };
        all.cut |= cut;
        // A block that an example leaves open ends with the example.
        let mut open = 0usize;
        for mut line in lines {
            if line.raw.starts_with('}') {
                open = open.saturating_sub(1);
            }
            if line.raw.ends_with('{') {
                open += 1;
            }
            line.number = line.number.saturating_add(before);
            all.lines.push(line);
        }
        for _ in 0..if example { open } else { 0 } {
            all.lines.extend(conftext::split(before, 0, "}"));
        }
    }
    all
}

/// How a `tls.Config` of a Go program opens.
const GO_CONFIG: &str = "tls.Config{";
/// How far behind that its end is looked for.
const MAX_GO_CONFIG: usize = 64 * 1024;
/// How much text is gone through for those that do not end.
const MAX_GO_LOST: usize = 4 * 1024 * 1024;
/// How many characters of names are looked at between a field and the sign
/// that sets it and others.
const MAX_GO_NAMES: usize = 256;

/// The length of the comment or the string of a Go program that starts here,
/// one for any other character. A string that does not end goes to the end of
/// its line.
pub(super) fn go_token(rest: &[u8]) -> usize {
    let end_of_line = || rest.iter().position(|b| *b == b'\n').unwrap_or(rest.len());
    let quoted = |quote: u8, most: usize| {
        let mut escaped = false;
        for (at, byte) in rest.iter().enumerate().skip(1).take(most) {
            match *byte {
                b'\n' => return None,
                _ if escaped => escaped = false,
                b'\\' => escaped = true,
                b if b == quote => return Some(at + 1),
                _ => {}
            }
        }
        None
    };
    match rest {
        [b'/', b'/', ..] => end_of_line(),
        [b'/', b'*', inside @ ..] => find(inside, b"*/").map_or(rest.len(), |end| end + 4),
        [b'`', inside @ ..] => find(inside, b"`").map_or(rest.len(), |end| end + 2),
        [b'"', ..] => quoted(b'"', usize::MAX).unwrap_or_else(end_of_line),
        // A character. In a sentence it is an apostrophe.
        [b'\'', ..] => quoted(b'\'', 12).unwrap_or(1),
        _ => 1,
    }
}

/// What a text in a Go program is called in a report.
const GO_STRING: &str = "a text in the program";
const GO_COMMENT: &str = "a comment in the program";

/// A comment or a raw string of a Go program over several lines, or one
/// without an end.
struct GoText<'a> {
    /// [`GO_STRING`] or [`GO_COMMENT`]
    kind: &'static str,
    /// How many lines of the program stand before it
    before: u32,
    text: &'a str,
    /// Its end is there. One without an end goes on to the end of the file.
    ends: bool,
}

/// The comments and the raw strings of a Go program: where each stands, and
/// what it is.
fn texts_of_go(program: &str) -> impl Iterator<Item = (Range<usize>, &'static str)> + '_ {
    let mut at = 0usize;
    std::iter::from_fn(move || {
        while let Some(rest) = program.as_bytes().get(at..).filter(|rest| !rest.is_empty()) {
            let start = at;
            at += go_token(rest);
            let kind = match rest {
                [b'/', b'/' | b'*', ..] => GO_COMMENT,
                [b'`', ..] => GO_STRING,
                _ => continue,
            };
            return Some((start..at, kind));
        }
        None
    })
}

/// A Go program without its comments and its raw strings, each line where it
/// was, and those of them that run over several lines or have no end.
fn code_and_texts_of_go(program: &str) -> (String, Vec<GoText<'_>>) {
    let count = |text: &str| u32::try_from(text.matches('\n').count()).unwrap_or(u32::MAX);
    let mut code = String::with_capacity(program.len());
    let mut texts = Vec::new();
    let (mut from, mut before) = (0usize, 0u32);
    for (place, kind) in texts_of_go(program) {
        let ahead = program.get(from..place.start).unwrap_or("");
        let (instead, open, close) = match kind {
            GO_STRING => ("\"\"", "`", "`"),
            _ => (" ", "/*", "*/"),
        };
        code.push_str(ahead);
        code.push_str(instead);
        before = before.saturating_add(count(ahead));
        from = place.end;
        let token = program.get(place).unwrap_or("");
        let lines = count(token);
        let inside = token.strip_prefix(open).unwrap_or(token);
        let whole = inside.strip_suffix(close);
        // One without an end may stand on the last line of the file. A comment
        // with `//` ends with its line.
        if lines > 0 || (whole.is_none() && !token.starts_with("//")) {
            code.extend((0..lines).map(|_| '\n'));
            texts.push(GoText {
                kind,
                before,
                text: whole.unwrap_or(inside),
                ends: whole.is_some(),
            });
            before = before.saturating_add(lines);
        }
    }
    code.push_str(program.get(from..).unwrap_or(""));
    (code, texts)
}

/// The other names that a Go program gives the package `crypto/tls`
/// (`import ctls "crypto/tls"`).
fn names_of_go_tls(code: &str) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for (at, _) in code.match_indices("\"crypto/tls\"") {
        let before = code.get(..at).unwrap_or("").trim_end_matches([' ', '\t']);
        let word = before
            .char_indices()
            .rev()
            .take_while(|(_, c)| c.is_alphanumeric() || *c == '_')
            .last();
        let name = word.and_then(|(from, _)| before.get(from..)).unwrap_or("");
        let known = matches!(name, "" | "_" | "import" | "tls");
        if !known && names.len() < MAX_ITEMS && !names.iter().any(|have| have == name) {
            names.push(name.to_string());
        }
    }
    names
}

/// Where the settings of a part of a file stand.
enum Place {
    /// In a file that is read as one
    File,
    /// In the code of a Go program that gives the package `crypto/tls` these
    /// other names
    Code(Vec<String>),
    /// In a comment or a raw string of a Go program, which is read by itself:
    /// what it is called, and its first line
    Text(&'static str, u32),
}

impl Place {
    /// The words for the place of a setting that stands in no block.
    fn text(&self) -> Option<(u32, String)> {
        match self {
            Self::Text(name, line) => Some((*line, (*name).to_string())),
            Self::File | Self::Code(_) => None,
        }
    }

    /// Whether the settings of a block are read with the calls of the program:
    /// `ctls.Config{`, where the package has another name (`code/tls.rs`).
    fn is_read_with_the_calls(&self, block: Option<&(u32, String)>) -> bool {
        let (Self::Code(names), Some((_, block))) = (self, block) else {
            return false;
        };
        let package = block.strip_suffix(".Config").and_then(|before| {
            before
                .rsplit(|c: char| !c.is_alphanumeric() && c != '_')
                .next()
        });
        names.iter().any(|name| Some(name.as_str()) == package)
    }
}

/// The setting lines of a part of a file.
struct Part {
    place: Place,
    lines: Vec<Line>,
}

/// The parts of a file, each to be read by itself, and how far the file was
/// read (see [`SettingLines`]).
struct Parts {
    all: Vec<Part>,
    cut: bool,
    known: bool,
}

/// The parts of a file: a Go program has its code and its texts, and so has an
/// example in Go in a document. Any other file is one part.
///
/// `with_calls` says that the reader of programs reads this file too: the
/// configs of Go whose values are names are left to it.
fn parts_of_file(
    text: &str,
    name: &str,
    with_calls: bool,
    limits: &crate::limits::Limits,
) -> Parts {
    if is_program_of_go(name) {
        let fields = if with_calls {
            go_config::fields_by_name(text.as_bytes())
        } else {
            Vec::new()
        };
        if fields.is_empty() {
            return parts_of_go(text, None, limits);
        }
        return parts_of_go(&go_config::without_fields(text, &fields), None, limits);
    }
    let (rest, examples) = without_examples_of_go(text);
    let SettingLines { lines, cut, known } = setting_lines(&rest, name, limits);
    let place = Place::File;
    let mut parts = Parts {
        all: vec![Part { place, lines }],
        cut,
        known,
    };
    for (before, example) in examples {
        let of_it = parts_of_go(example, Some(before), limits);
        parts.all.extend(of_it.all);
        parts.cut |= of_it.cut;
        parts.known |= of_it.cut && of_it.known;
    }
    parts
}

/// A document without its examples in Go that hold a `tls.Config`, each other
/// line where it was, and these examples: how many lines stand before each,
/// and its text.
fn without_examples_of_go(text: &str) -> (Cow<'_, str>, Vec<(u32, &str)>) {
    if !text.contains(GO_CONFIG) {
        return (Cow::Borrowed(text), Vec::new());
    }
    let mut examples = Vec::new();
    for (before, part, is_example) in parts_of(text) {
        if is_example && part.contains(GO_CONFIG) {
            examples.push((before, part));
        }
    }
    let mut rest = String::with_capacity(text.len());
    let mut next = examples.iter().peekable();
    let mut inside = 0usize;
    for (before, line) in (0u32..).zip(text.split_inclusive('\n')) {
        if let Some((_, example)) = next.next_if(|(at, _)| *at == before) {
            inside = example.split_inclusive('\n').count();
        }
        rest.push_str(if inside > 0 { "\n" } else { line });
        inside = inside.saturating_sub(1);
    }
    (Cow::Owned(rest), examples)
}

/// Whether a line is a field of a `tls.Config` as Go writes it. The settings
/// of Traefik have the same names, begin with a small letter and know no
/// package `tls`.
fn is_field_of_go(line: &Line) -> bool {
    matches!(
        line.key_lower().as_str(),
        "minversion" | "maxversion" | "ciphersuites" | "curvepreferences"
    ) && (line.key.starts_with(|c: char| c.is_ascii_uppercase()) || line.value.contains("tls."))
}

/// Whether a text of a Go program that has no end shows a setting of
/// `crypto/tls`, wherever on a line it stands: in a `tls.Config` on one line
/// (`&tls.Config{MinVersion: tls.VersionTLS10}`) or set on its own
/// (`c.MinVersion = tls.VersionTLS10`). The marks of strings and comments in
/// it say nothing, since nobody knows where its end belongs. `program` is the
/// whole program: where it takes in `crypto/tls`, a field needs no other sign,
/// since the package may have another name (`t.VersionTLS10`) and a version
/// may be a number (`c.MinVersion = 0x0301`).
fn shows_settings_of_go(text: &str, program: &str) -> bool {
    const FIELDS: [&str; 5] = [
        "MinVersion",
        "MaxVersion",
        "CipherSuites",
        "CurvePreferences",
        "InsecureSkipVerify",
    ];
    let is_set = |(at, field): (usize, &str)| {
        let before = text.get(..at).and_then(|before| before.chars().next_back());
        let behind = text.get(at + field.len()..).unwrap_or("");
        let behind = behind.trim_start_matches([' ', '\t']);
        // The first of several: `c.MinVersion, c.MaxVersion = low, high`.
        let behind = if behind.starts_with(',') {
            let names = |c: char| c.is_alphanumeric() || "_., \t".contains(c);
            let mut others = behind.char_indices().take(MAX_GO_NAMES);
            let ends = others.find(|(_, c)| !names(*c));
            ends.and_then(|(at, _)| behind.get(at..))
        } else {
            Some(behind)
        };
        let behind = behind.unwrap_or("");
        // A name of its own (`MinVersion := 3`) and a comparison set no field.
        let sets = (behind.starts_with(':') && !behind.starts_with(":="))
            || (behind.starts_with('=') && !behind.starts_with("=="));
        sets && !before.is_some_and(|c| c.is_alphanumeric() || c == '_')
    };
    // `http.Transport` has a `tls.Config` in a field of this name.
    let of_tls = ["tls.", "TLSClientConfig"]
        .iter()
        .any(|sign| text.contains(sign))
        || program.contains("crypto/tls\"");
    of_tls
        && FIELDS
            .iter()
            .any(|field| text.match_indices(field).any(is_set))
}

/// The parts of a Go program. The fields of a `tls.Config` count in its code
/// alone. The settings of other programs in its comments and in its raw strings
/// (a configuration that it writes) are read in each of these texts by itself,
/// as in a file of its own. A field of Go in one of them is no code. `example`
/// is the number of lines in front of an example in a document.
fn parts_of_go(program: &str, example: Option<u32>, limits: &crate::limits::Limits) -> Parts {
    let start = example.unwrap_or(0);
    let from_start = |mut lines: Vec<Line>, before: u32| {
        for line in &mut lines {
            line.number = line.number.saturating_add(before).saturating_add(start);
        }
        lines
    };
    let (code, texts) = code_and_texts_of_go(program);
    let (lines, cut) = code_lines(&code, limits);
    // The calls of an example in a document are not read.
    let names = example.map_or_else(|| names_of_go_tls(&code), |_| Vec::new());
    let mut parts = Parts {
        all: vec![Part {
            place: Place::Code(names),
            lines: from_start(lines, 0),
        }],
        cut,
        known: false,
    };
    for GoText {
        kind,
        before,
        text,
        ends,
    } in texts
    {
        let SettingLines {
            mut lines,
            cut,
            known,
        } = if has_nginx_settings(text) {
            document_lines(text, limits)
        } else {
            let (lines, cut) = conftext::lines(text, limits);
            with_lines_of_postfix(lines, cut, limits)
        };
        // One without an end hides what stands behind it: the file is cut off
        // there, or was never one that Go takes.
        let hidden = !ends
            && (shows_settings_of_go(text, program)
                || lines.iter().any(|line| {
                    is_field_of_go(line) || find_directive(line, None, GENERIC).is_some()
                }));
        parts.cut |= cut || hidden;
        parts.known |= (cut && known) || hidden;
        lines.retain(|line| !is_field_of_go(line));
        if !lines.is_empty() {
            let first = before.saturating_add(start).saturating_add(1);
            parts.all.push(Part {
                place: Place::Text(kind, first),
                lines: from_start(lines, before),
            });
        }
    }
    parts
}

/// Where the lines of a `tls.Config` are to be broken, so that each of its
/// fields stands on one of its own, and each of its braces. `open` is the
/// place behind its first brace. Returns where it ends, `None` when it does
/// not.
fn go_fields(text: &[u8], open: usize, breaks: &mut Vec<usize>) -> Option<usize> {
    let near = text.get(..text.len().min(open.saturating_add(MAX_GO_CONFIG)))?;
    // The brackets around the current place, and whether each holds fields.
    let mut around = vec![true];
    let mut before = b'{';
    let mut at = open;
    breaks.push(open);
    loop {
        let rest = near.get(at..).filter(|rest| !rest.is_empty())?;
        let token = go_token(rest);
        let byte = *rest.first()?;
        let fields = around.last() == Some(&true);
        match byte {
            _ if token > 1 => {}
            b'(' | b'[' => around.push(false),
            b'{' => {
                // A list of them leaves the name out: `[]tls.Config{{...}}`.
                let config = near
                    .get(..=at)
                    .is_some_and(|t| t.ends_with(GO_CONFIG.as_bytes()))
                    || (fields && matches!(before, b'{' | b',' | b':'));
                around.push(config);
                if config {
                    breaks.push(at + 1);
                }
            }
            b')' | b']' | b'}' => {
                let config = around.pop()?;
                if config {
                    breaks.push(at);
                }
                if around.is_empty() {
                    // What the same line opened before it closes here too.
                    let behind = near.get(at + 1..).unwrap_or(&[]);
                    let closing = behind.iter().take_while(|b| b"})],; \t".contains(b));
                    let end = at + 1 + closing.count();
                    breaks.push(end);
                    return Some(end);
                }
                if config {
                    breaks.push(at + 1);
                }
            }
            b',' if fields => breaks.push(at + 1),
            _ => {}
        }
        if !byte.is_ascii_whitespace() {
            before = byte;
        }
        at += token;
    }
}

/// The lines of a text, with each field of every `tls.Config` of Go on one of
/// its own: a program may write several on one line
/// (`&tls.Config{MinVersion: tls.VersionTLS10}`).
fn code_lines(text: &str, limits: &crate::limits::Limits) -> (Vec<Line>, bool) {
    let bytes = text.as_bytes();
    let mut breaks: Vec<usize> = Vec::new();
    let (mut from, mut lost, mut cut) = (0usize, 0usize, false);
    // The end of the line that the last one stood on
    let mut end = 0usize;
    while let Some(found) = text.get(from..).and_then(|rest| rest.find(GO_CONFIG)) {
        let config = from + found;
        let line = text.get(from..config).and_then(|before| before.rfind('\n'));
        if end <= config {
            let ends = text.get(config..).and_then(|behind| behind.find('\n'));
            end = ends.map_or(text.len(), |at| config + at);
        }
        // One in a comment or in a string is none.
        let mut at = line.map_or(from, |at| from + at + 1);
        while at < config {
            at += go_token(bytes.get(at..end).unwrap_or(&[]));
        }
        if at > config {
            from = at;
            continue;
        }
        let open = config + GO_CONFIG.len();
        let have = breaks.len();
        from = go_fields(bytes, open, &mut breaks).unwrap_or(open);
        if from == open {
            breaks.truncate(have);
            lost += (bytes.len() - open).min(MAX_GO_CONFIG);
            if lost > MAX_GO_LOST {
                cut = true;
                break;
            }
        }
    }
    if breaks.is_empty() {
        let (lines, more) = conftext::lines(text, limits);
        return (lines, cut || more);
    }
    // The text with its new lines, and for each of its lines the one of the
    // file that it stands on.
    let mut broken = String::with_capacity(text.len() + breaks.len());
    let mut number = 1u32;
    let mut numbers = vec![number];
    let mut from = 0usize;
    for at in breaks {
        let part = text.get(from..at).unwrap_or("");
        for _ in part.matches('\n') {
            number = number.saturating_add(1);
            numbers.push(number);
        }
        broken.push_str(part);
        broken.push('\n');
        numbers.push(number);
        from = at;
    }
    let part = text.get(from..).unwrap_or("");
    numbers.extend(
        (1u32..)
            .zip(part.matches('\n'))
            .map(|(more, _)| number.saturating_add(more)),
    );
    broken.push_str(part);
    let (mut lines, more) = conftext::lines(&broken, limits);
    for line in &mut lines {
        let index = usize::try_from(line.number).unwrap_or(0).saturating_sub(1);
        line.number = numbers.get(index).copied().unwrap_or(line.number);
    }
    (lines, cut || more)
}

/// Split the members of the objects of a JSON document into statements, one
/// member each. What stands in a string is never a separator.
fn json_statements(text: &str, limits: &crate::limits::Limits) -> (Vec<Line>, bool) {
    let mut out = Statements::new(limits);
    let mut number = 1u32;
    let mut in_string = false;
    let mut escaped = false;
    let mut in_array = false;
    for ch in text.chars() {
        let here = number;
        if ch == '\n' {
            number = number.saturating_add(1);
        }
        if out.full() || here as usize > limits.text_max_lines {
            out.cut = true;
            return out.end(false);
        }
        if in_string {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            out.push(ch, here);
            continue;
        }
        match ch {
            '"' => in_string = true,
            '[' => in_array = true,
            ']' if !in_array => continue,
            ']' => in_array = false,
            '{' => {
                in_array = false;
                out.push(ch, here);
                out.finish(None);
                continue;
            }
            '}' => {
                out.close_block(here);
                continue;
            }
            ',' if !in_array => {
                out.finish(None);
                continue;
            }
            _ => {}
        }
        out.push(ch, here);
    }
    out.end(in_string || in_array)
}

/// The setting lines of a file, and how far they were read.
struct SettingLines {
    lines: Vec<Line>,
    /// Something was left out
    cut: bool,
    /// The file is a configuration this reader knows by its name or by its
    /// own words, so that what was left out is said even when nothing was
    /// found in the rest
    known: bool,
}

/// The extensions of files in HCL, the language of Vault, Nomad, Packer and
/// Terraform.
const HCL: &[&str] = &["hcl", "nomad", "tf", "tfvars"];

/// Whether a text holds settings of nginx.
fn has_nginx_settings(text: &str) -> bool {
    text.contains(';')
        && text.contains("ssl_")
        && text
            .split(|c: char| c.is_whitespace() || matches!(c, ';' | '{' | '}'))
            .any(is_nginx_setting)
        && !text.contains("ssl_ciphers =")
        && !text.contains("ssl_protocols =")
}

fn is_yaml(extension: &str) -> bool {
    matches!(extension, "yml" | "yaml")
}

/// The settings of nginx that stand in the texts of a YAML file (`content: |`),
/// without the lines around them: to nginx the names of YAML would begin its
/// first statement. A line outside of the texts that names a setting itself
/// stays, and every line keeps its number.
fn files_in_yaml(text: &str) -> Cow<'_, str> {
    // The column of a name whose text begins below it.
    let begins_a_text = |line: &str| {
        let said = line.split(" #").next().unwrap_or(line).trim_end();
        let (before, mark) = said.rsplit_once([' ', '\t'])?;
        let is_mark = mark.starts_with(['|', '>'])
            && mark
                .chars()
                .skip(1)
                .all(|c| c.is_ascii_digit() || matches!(c, '+' | '-'));
        let is_name = before.trim_end().ends_with([':', '-']);
        (is_mark && is_name).then(|| {
            let mut name = line.trim_start();
            while let Some(rest) = name.strip_prefix("- ") {
                name = rest.trim_start();
            }
            line.len() - name.len()
        })
    };
    if !text.lines().any(|line| begins_a_text(line).is_some()) {
        return Cow::Borrowed(text);
    }
    let mut own = String::with_capacity(text.len());
    let mut within: Option<usize> = None;
    for line in text.split_inclusive('\n') {
        let indent = line.len() - line.trim_start().len();
        let is_empty = line.trim().is_empty();
        let begins = begins_a_text(line);
        if within.is_some_and(|column| is_empty || indent > column) {
            // A document in a text can hold a text itself.
            if begins.is_none() {
                own.push_str(line);
                continue;
            }
        } else {
            within = begins;
        }
        if begins.is_none() && line.contains("ssl_") {
            own.push_str(line);
        } else {
            own.push_str(if line.ends_with('\n') { ";\n" } else { ";" });
        }
    }
    Cow::Owned(own)
}

fn setting_lines(text: &str, name: &str, limits: &crate::limits::Limits) -> SettingLines {
    let as_known = |(lines, cut): (Vec<Line>, bool)| SettingLines {
        lines,
        cut,
        known: true,
    };
    if text.trim_start().starts_with(['{', '['])
        && text.contains('"')
        && (text.contains("\"tls_connection_policies\"")
            || text.contains("\"protocol_min\"")
            || text.contains("\"cipher_suites\"")
            || text.contains("\"tls_minimum_protocol_version\"")
            || text.contains("\"minimumTlsVersion\"")
            || text.contains("\"minTlsVersion\"")
            || text.contains("\"minProtocolVersion\"")
            || text.contains("\"tls_min_version\"")
            || text.contains("\"tls_disable\"")
            || text.contains("\"min_tls_version\""))
    {
        // The templates of Azure may hold comments.
        let (text, whole) = conftext::without_comments(text, &['"'], &["//"]);
        let (lines, cut) = json_statements(&text, limits);
        return as_known((lines, cut || !whole));
    }
    if name.eq_ignore_ascii_case("nginx.conf") {
        return as_known(nginx_statements(text, limits, Around::File));
    }
    if has_nginx_settings(text) {
        let fenced = |line: &str| {
            FENCES
                .iter()
                .any(|mark| line.trim_start().starts_with(mark))
        };
        let ending = extension(name);
        if PROSE.contains(&ending.as_str()) || text.lines().any(fenced) {
            return document_lines(text, limits);
        }
        if NOT_CONFIGURATION.contains(&ending.as_str()) {
            // Settings in program code stand in a string. The marks that open
            // and close one of several lines would be quotes to nginx.
            let told = text.replace("\"\"\"", "   ").replace("'''", "   ");
            return document_lines(&told, limits);
        }
        let text = if is_yaml(&ending) {
            files_in_yaml(text)
        } else {
            Cow::Borrowed(text)
        };
        return as_known(nginx_statements(&text, limits, Around::File));
    }
    let (text, whole) = if HCL.contains(&extension(name).as_str()) {
        conftext::without_comments_of_hcl(text)
    } else {
        (Cow::Borrowed(text), true)
    };
    let (mut lines, mut cut) = code_lines(&text, limits);
    let (of_lighttpd, left_out) = lighttpd::one_line_each(&mut lines, &text);
    cut |= !whole || left_out;
    if name.eq_ignore_ascii_case("main.cf") {
        return as_known(joined_for_postfix(lines, cut, limits));
    }
    let mut read = with_lines_of_postfix(lines, cut, limits);
    read.known |= of_lighttpd && !NOT_CONFIGURATION.contains(&extension(name).as_str());
    read
}

/// The lines of a text of which it is not known whose settings it holds, read
/// as those of Postfix where one of them is.
fn with_lines_of_postfix(
    lines: Vec<Line>,
    cut: bool,
    limits: &crate::limits::Limits,
) -> SettingLines {
    let of_postfix = lines.iter().any(|line| {
        BY_KEY.get(line.key.as_str()).is_some_and(|all| {
            all.iter()
                .any(|d| matches!(d.product, POSTFIX | POSTFIX_SRV | POSTFIX_CLI))
        })
    });
    let (lines, cut) = if of_postfix {
        joined_for_postfix(lines, cut, limits)
    } else {
        (lines, cut)
    };
    SettingLines {
        lines,
        cut,
        known: of_postfix,
    }
}

/// Postfix `main.cf` continues a setting on each following indented line.
fn joined_for_postfix(
    lines: Vec<Line>,
    mut cut: bool,
    limits: &crate::limits::Limits,
) -> (Vec<Line>, bool) {
    let mut joined: Vec<Line> = Vec::new();
    for line in lines {
        if let Some(last) = joined
            .last_mut()
            .filter(|last| line.indent > last.indent && last.sep == Sep::Assign)
        {
            if last.value.len().saturating_add(line.raw.len()) >= limits.text_max_line_bytes {
                cut = true;
                continue;
            }
            last.value.push(' ');
            last.value.push_str(&line.raw);
        } else {
            joined.push(line);
        }
    }
    (joined, cut)
}

/// Read one file.
pub fn read(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    if !looks_like_text(view.head()) {
        return Ok(());
    }
    let (rel, place_of_file) = (view.rel().to_string(), view.place().to_string());
    if super::tools::has_its_own_grammar(&place_of_file) {
        return Ok(());
    }
    let name = view.written_name().to_string();
    // The settings of Oracle Net have a reader of their own, and so have those
    // of the programs and the stores that are known by the name of their file.
    if super::legacy::of_oracle(view.name())
        || super::services::programs::owns(&place_of_file)
        || super::services::stores::owns(view.name())
    {
        return Ok(());
    }
    let extension = view.ext().to_ascii_lowercase();
    let Some(data) = view.full(cx.limits.max_file_bytes)? else {
        return Ok(());
    };
    if !mentions_tls(data) {
        return Ok(());
    }
    let whole = crate::parse::text(data);
    let text = Cow::Borrowed(&*whole);
    let Some(text) = super::services::stores::without_ours(&name.to_ascii_lowercase(), text) else {
        return Ok(());
    };
    let text = if is_yaml(&extension) {
        super::services::without_unused(text, &rel)
    } else {
        text
    };
    let text = super::tools::as_xrdp_reads_it(&place_of_file, text);
    let Parts { all, cut, known } =
        parts_of_file(&text, &name, cx.limits.code && extension == "go", cx.limits);
    let elsewhere = super::tools::taken_for_radius(&place_of_file, &text);
    let (mut found, mut off, mut more_blocks) = (Vec::new(), Vec::new(), false);
    for Part { place, mut lines } in all {
        if found.len() >= MAX_BLOCKS {
            more_blocks = true;
            break;
        }
        with_equal_signs(&mut lines, &rel);
        lines.retain(|line| !elsewhere.contains(&line.number));
        let told = settings(&lines, &place, &rel, &name);
        found.extend(told.settings);
        off.extend(told.off);
        more_blocks |= told.cut;
    }
    if super::code::reads_general_names(&extension) {
        // `minVersion: 'TLSv1'` in a program: the reader of programs knows
        // the object that it belongs to.
        found.retain(|s| s.product != GENERIC);
        off.retain(|off| off.product != GENERIC);
    }
    if found.is_empty() && off.is_empty() {
        let is_setting = |line: &Line| {
            let key = line.key_lower();
            matches!(
                key.as_str(),
                "groups" | "curves" | "ciphers" | "ciphersuites"
            ) || DIRECTIVES.iter().any(|d| d.key == key)
        };
        out.partly_read |= cut && (known || conftext::leaves_out(&text, cx.limits, is_setting));
        return Ok(());
    }
    let basis = if NOT_CONFIGURATION.contains(&extension.as_str()) || is_program_of_go(&name) {
        Basis::Mentioned
    } else {
        Basis::Read
    };
    for place in &off {
        place.emit(&rel, basis, out);
    }
    let mut report = Report::new(&rel, &name, basis);
    for s in &found {
        if report.added >= MAX_ADDED {
            out.partly_read = true;
            break;
        }
        emit(s, &mut report, out);
    }
    out.partly_read |= cut || more_blocks;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::Limits;
    use crate::model::Asset;

    pub(super) fn scan(name: &str, text: &str) -> Found {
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

    pub(super) fn protocols(found: &Found) -> Vec<&Asset> {
        found
            .assets
            .iter()
            .filter(|a| matches!(a.kind, AssetKind::Protocol(_)))
            .collect()
    }

    fn protocol_of(asset: &Asset) -> &ProtocolAsset {
        match &asset.kind {
            AssetKind::Protocol(p) => p,
            _ => panic!("not a protocol"),
        }
    }

    fn names(found: &Found) -> Vec<String> {
        found
            .assets
            .iter()
            .filter(|a| matches!(a.kind, AssetKind::Algorithm(_)))
            .map(|a| a.name.clone())
            .collect()
    }

    #[test]
    fn a_setting_in_a_line_that_is_too_long_is_said_to_be_left_out() {
        let many = |word: &str, between: &str| vec![word; 6_000].join(between);
        let groups = many("X25519MLKEM768", ":");
        let suites = many("AES128-SHA256", ":");
        let joined = many("AES128-SHA256", ":\\\n  ");
        let lines = "a = b\n".repeat(200_000);
        for (name, text) in [
            ("openssl.cnf", format!("[a]\nGroups = {groups}\n")),
            ("httpd.conf", format!("SSLCipherSuite {suites}\n")),
            ("httpd.conf", format!("SSLCipherSuite \\\n  {joined}\n")),
            (
                "haproxy.cfg",
                format!("ssl-default-bind-ciphers {suites}\n"),
            ),
            ("openssl.cnf", format!("[a]\n{lines}Groups = X25519\n")),
        ] {
            let found = scan(name, &text);
            assert!(found.assets.is_empty() && found.partly_read, "{name}");
        }
        // Long lines of files that only mention TLS lose nothing.
        for (name, text) in [
            ("data.js", format!("var a=\"{suites}\"; // TLSv1.2\n")),
            ("words.txt", format!("{groups}\nGroups of people\n")),
        ] {
            assert!(!scan(name, &text).partly_read, "{name}");
        }
    }

    /// The first setting of a text in YAML counts like the others, and so do
    /// the names around the text, which are none of nginx.
    #[test]
    fn settings_of_nginx_in_a_text_of_yaml_are_all_read() {
        let set = "ssl_protocols TLSv1;";
        let of = |name: &str, text: &str| -> Vec<(String, u32)> {
            let found = scan(name, text);
            assert!(!found.partly_read, "{text}");
            let found = protocols(&found).into_iter();
            found
                .map(|a| (a.name.clone(), a.occurrences[0].line.unwrap()))
                .collect()
        };
        let old = |line| vec![("TLS 1.0 settings: nginx, a.yaml".to_string(), line)];
        for (text, line) in [
            (
                format!("a:\n  b: |\n    {set}\n    ssl_ciphers DES-CBC3-SHA;\n"),
                3,
            ),
            (format!("a:\n  b: |-\n    {set}\n  mode: '0644'\n"), 3),
            (format!("- b: >2+ # don't\n    {set}\n  c: d\n"), 2),
            (format!("- b:   |\n\n    {set}\n- it's: {{{{ x }}}}\n"), 3),
            (format!("a: |\r\n  {set}\r\nb: 1\r\n"), 2),
            (format!("a: |\n  x y;\n  {set}\nb: |\n  z;\n"), 3),
            (format!("a: |\n  # ssl_protocols SSLv3;\n  {set}\n"), 3),
            (format!("a: |\n  b: |\n    {set}\n"), 3),
        ] {
            assert_eq!(of("a.yaml", &text), old(line), "{text}");
        }
        let good = "a:\n  b: |\n    ssl_protocols TLSv1.3;\n  c: d\n";
        let good = of("a.yaml", good);
        assert_eq!(good, [("TLS 1.3 settings: nginx, a.yaml".to_string(), 3)]);
        // Cut off in the setting: that is said.
        assert!(
            scan(
                "a.yaml",
                "a: |\n  ssl_ciphers AES128-SHA;\n  ssl_protocols TLSv1"
            )
            .partly_read
        );
    }

    #[test]
    fn versions_in_every_spelling() {
        for (word, want) in [
            ("TLSv1.2", Version::Tls12),
            ("tls1.3", Version::Tls13),
            ("TLSv1_2", Version::Tls12),
            ("VersionTLS13", Version::Tls13),
            ("TLSv1", Version::Tls10),
            ("TLSv1.1", Version::Tls11),
            ("SSLv3", Version::Ssl3),
            ("SSLv2", Version::Ssl2),
            ("1.2", Version::Tls12),
        ] {
            assert_eq!(Version::parse(word), Some(want), "{word}");
        }
        for word in [
            "all",
            "TLS_AES_128_GCM_SHA256",
            "12",
            "DTLSv1.2",
            "tls",
            "SSLv23x",
        ] {
            assert_eq!(Version::parse(word), None, "{word}");
        }
    }

    #[test]
    fn nginx_statements_keep_boundaries_quotes_and_line_numbers() {
        for text in [
            "# test\nserver { set $v '#; }'; ssl_protocols TLSv1.2; ssl_ciphers DES-CBC3-SHA; } server { ssl_protocols TLSv1.3; }",
            "# test\nserver {\n ssl_protocols TLSv1.2; # ssl_protocols TLSv1;\n ssl_ciphers 'AES128-SHA:\n DES-CBC3-SHA';\n}\nserver {\n ssl_protocols TLSv1.3;\n}",
        ] {
            let found = scan("nginx.conf", text);
            let p = protocols(&found);
            assert_eq!(p.len(), 2);
            assert!(p[0].name.starts_with("TLS 1.2"));
            assert!(p[1].name.starts_with("TLS 1.3"));
            assert_eq!(p[0].properties["tls.context"], "server, line 2");
            assert!(rules(found).contains(&"weak/triple-des"));
        }
    }

    /// `ngx_http_ssl_protocols` holds the names of versions only.
    #[test]
    fn nginx_takes_no_signs_and_no_all_in_its_versions() {
        for (words, name, unknown) in [
            ("TLSv1.3", "TLS 1.3", None),
            ("tlsv1.3", "TLS 1.3", None),
            ("-SSLv3 -TLSv1", "TLS", Some("-SSLv3 -TLSv1")),
            ("all -SSLv3", "TLS", Some("all -SSLv3")),
            ("TLSv1.3 !SSLv3", "TLS 1.3", Some("!SSLv3")),
            ("TLSv1.3 FILLER", "TLS 1.3", Some("FILLER")),
        ] {
            for key in ["ssl_protocols", "proxy_ssl_protocols"] {
                let text = format!("server {{\n {key} {words};\n}}\n");
                let found = scan("nginx.conf", &text);
                let p = protocols(&found);
                assert_eq!(p.len(), 1, "{text}");
                assert!(p[0].name.starts_with(&format!("{name} settings: nginx")));
                let of = |name: &str| p[0].properties.get(name).map(String::as_str);
                assert_eq!(of("tls.versions.notRecognised"), unknown, "{text}");
                let versions = match name {
                    "TLS" => "the setting for the versions names none that is known",
                    name => name,
                };
                assert_eq!(of("tls.versions"), Some(versions), "{text}");
                let off = text.replace(key, &format!("# {key}"));
                assert!(protocols(&scan("nginx.conf", &off)).is_empty());
            }
        }
        // A program or a template fills in the versions.
        let template = "ssl_protocols {{ versions }};\nssl_ciphers AES128-SHA;\n";
        let found = scan("nginx.conf", template);
        assert!(!protocols(&found)[0]
            .properties
            .contains_key("tls.versions.notRecognised"));
        // Apache httpd has both.
        let found = scan("ssl.conf", "SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1\n");
        assert_eq!(protocols(&found).len(), 2);
    }

    #[test]
    fn nginx_words_with_a_hash_or_an_apostrophe_hide_nothing_behind_them() {
        for before in [
            "return 301 https://a.test/#home;",
            "location /it's.html { return 200; }",
            "rewrite ^/say\"hi$ /x;",
            "set $x ${host}y;",
            "set $x a\\;b;",
            "# don't\n",
            "add_header X \"a;b}#\";",
        ] {
            let text = format!("server {{\n {before}\n ssl_protocols TLSv1;\n}}\n");
            let found = scan("nginx.conf", &text);
            let p = protocols(&found);
            assert_eq!(p.len(), 1, "{before}");
            assert!(p[0].name.starts_with("TLS 1.0"), "{before}: {}", p[0].name);
            assert_eq!(p[0].properties["tls.context"], "server, line 1", "{before}");
            assert!(!found.partly_read, "{before}");
        }
        // The same without white space, under a name that says nothing.
        let found = scan(
            "site",
            "server{listen 443 ssl;ssl_protocols TLSv1;ssl_ciphers DES-CBC3-SHA;}",
        );
        assert!(protocols(&found)[0].name.starts_with("TLS 1.0"));
        assert!(rules(found).contains(&"weak/triple-des"));
    }

    #[test]
    fn an_nginx_file_that_is_not_read_whole_says_so() {
        // A quote that is never closed hides the rest from nginx too.
        let found = scan("nginx.conf", "server { set $a \"x; ssl_protocols TLSv1; }");
        assert!(found.partly_read);
        // One statement longer than a line may be is left out, and what
        // follows is read, in its own block.
        let long = format!(
            "server {{ add_header X \"{}\"; ssl_protocols TLSv1; }}\nserver {{ ssl_protocols TLSv1.3; }}",
            "a".repeat(70_000)
        );
        let found = scan("nginx.conf", &long);
        assert_eq!(protocols(&found).len(), 2);
        assert!(found.partly_read);
        // A long line in a text that only mentions TLS is no such file.
        let found = scan("notes.txt", &format!("about tls\n{}\n", "a".repeat(70_000)));
        assert!(!found.partly_read);
    }

    #[test]
    fn a_ciphersuites_line_is_openssl_only_beside_a_setting_of_openssl() {
        let line = "Ciphersuites = TLS_AES_256_GCM_SHA384\n";
        let found = scan("app.properties", line);
        assert_eq!(protocols(&found)[0].properties["tls.product"], GENERIC);
        let found = scan("my.cnf", &format!("[tls]\nMinProtocol = TLSv1.3\n{line}"));
        assert_eq!(protocols(&found).len(), 1);
        assert_eq!(protocols(&found)[0].properties["tls.product"], OPENSSL);
        let found = scan("openssl.cnf", line);
        assert_eq!(protocols(&found)[0].properties["tls.product"], OPENSSL);
    }

    #[test]
    fn postfix_continuations_keep_exclusions_and_cipher_names() {
        let found = scan("main.cf", "smtpd_tls_protocols = !SSLv2,\n  !SSLv3\ntls_high_cipherlist = AES128-SHA:\n DES-CBC3-SHA\n");
        let p = protocols(&found);
        assert_eq!(
            p.iter()
                .filter(|a| a.properties["tls.product"] == POSTFIX_SRV)
                .count(),
            4
        );
        assert_eq!(
            p.iter()
                .filter(|a| a.properties["tls.product"] == POSTFIX)
                .count(),
            1
        );
        assert!(p.iter().all(|a| !a.name.starts_with("SSL ")));
        assert!(rules(found).contains(&"weak/triple-des"));
    }

    #[test]
    fn compact_caddy_json_keeps_distinct_policies() {
        let found = scan(
            "caddy.json",
            r#"{"apps":{"http":{"servers":{"a":{"tls_connection_policies":[{"protocol_min":"tls1.0","protocol_max":"tls1.0","cipher_suites":["TLS_RSA_WITH_3DES_EDE_CBC_SHA"]},{"protocol_min":"tls1.3"}]}}}}}"#,
        );
        let p = protocols(&found);
        assert_eq!(p.len(), 2);
        assert!(p.iter().all(|a| a.properties["tls.product"] == "Caddy"));
        assert!(rules(found).contains(&"weak/triple-des"));
    }

    #[test]
    fn suites_store_tls_names_while_protocol_references_keep_identifiers() {
        let found = scan("openssl.cnf", "MinProtocol = TLSv1.3\nCiphersuites = TLS_AES_256_GCM_SHA384\nGroups = x25519\nSignatureAlgorithms = rsa_pss_rsae_sha256\n");
        let p = protocols(&found);
        let suite = &protocol_of(p[0]).cipher_suites[0];
        assert_eq!(suite.groups, ["x25519"]);
        assert_eq!(suite.signature_schemes, ["rsa_pss_rsae_sha256"]);
        assert!(p[0]
            .references()
            .iter()
            .all(|r| found.assets.iter().any(|a| a.bom_ref == *r)));
    }

    fn algorithm_lines(found: &Found, name: &str) -> BTreeSet<u32> {
        found
            .assets
            .iter()
            .filter(|a| a.name == name)
            .flat_map(|a| a.occurrences.iter().filter_map(|o| o.line))
            .collect()
    }

    #[test]
    fn setting_lines_distinguish_suites_groups_signatures_and_selectors() {
        let found = scan("openssl.cnf",
            "MinProtocol = TLSv1.2\nCipherString = ECDHE+aRSA+AESGCM\nCiphersuites = TLS_AES_256_GCM_SHA384\nGroups = X25519MLKEM768\nSignatureAlgorithms = mldsa44\n");
        for (name, line) in [
            ("ECDHE", 2),
            ("RSA", 2),
            ("AES-GCM", 2),
            ("AES-256-GCM", 3),
            ("X25519MLKEM768", 4),
            ("ML-DSA-44", 5),
        ] {
            assert_eq!(
                algorithm_lines(&found, name),
                BTreeSet::from([line]),
                "{name}"
            );
        }
        assert_eq!(protocols(&found).len(), 2);
        assert!(protocols(&found)
            .iter()
            .all(|p| p.occurrences[0].line == Some(1)));
    }

    #[test]
    fn setting_lines_keep_distinct_openvpn_control_and_data_evidence() {
        let found = scan("client.ovpn", "tls-version-min 1.2\ntls-cipher TLS-ECDHE-RSA-WITH-AES-256-GCM-SHA384\ntls-groups X25519MLKEM768\ndata-ciphers AES-256-GCM:BF-CBC\nauth SHA1\n");
        assert_eq!(
            algorithm_lines(&found, "AES-256-GCM"),
            BTreeSet::from([2, 4])
        );
        assert_eq!(algorithm_lines(&found, "Blowfish-CBC"), BTreeSet::from([4]));
        assert_eq!(algorithm_lines(&found, "HMAC-SHA-1"), BTreeSet::from([5]));
    }

    #[test]
    fn setting_lines_follow_individual_yaml_items() {
        let found = scan("traefik.yml",
            "tls:\n  options:\n    default:\n      minVersion: VersionTLS12\n      cipherSuites:\n        - TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384\n        - TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256\n      curvePreferences:\n        - CurveP521\n        - X25519MLKEM768\n");
        assert_eq!(algorithm_lines(&found, "AES-256-GCM"), BTreeSet::from([6]));
        assert_eq!(algorithm_lines(&found, "AES-128-GCM"), BTreeSet::from([7]));
        assert_eq!(
            algorithm_lines(&found, "X25519MLKEM768"),
            BTreeSet::from([10])
        );
    }

    #[test]
    fn setting_lines_reach_settings_supplied_by_other_readers() {
        let mut out = Found::new();
        let mut block = Block::new("test");
        block.min(2, "TLSv1.2");
        block.ciphers(4, "ECDHE+aRSA+AESGCM");
        block.suites13(6, "TLS_AES_256_GCM_SHA384");
        block.groups(9, "X25519MLKEM768");
        block.emit("test.conf", &mut out);
        assert_eq!(algorithm_lines(&out, "AES-GCM"), BTreeSet::from([4]));
        assert_eq!(algorithm_lines(&out, "AES-256-GCM"), BTreeSet::from([6]));
        assert_eq!(algorithm_lines(&out, "X25519MLKEM768"), BTreeSet::from([9]));
    }

    #[test]
    fn setting_lines_retain_repetitions_but_no_exclusions_or_comments() {
        let found = scan("openssl.cnf",
            "MinProtocol = TLSv1.3\n# Ciphersuites = TLS_AES_128_GCM_SHA256\nCiphersuites = TLS_AES_256_GCM_SHA384\nGroups = -X25519MLKEM768\nCiphersuites = TLS_AES_256_GCM_SHA384\n");
        // "All but the last value are ignored" (config(5) of OpenSSL).
        assert_eq!(algorithm_lines(&found, "AES-256-GCM"), BTreeSet::from([5]));
        assert!(algorithm_lines(&found, "AES-128-GCM").is_empty());
        assert!(algorithm_lines(&found, "X25519MLKEM768").is_empty());
        assert_eq!(protocol_of(protocols(&found)[0]).cipher_suites.len(), 1);
        let other = scan("openssl.cnf",
            "MinProtocol = TLSv1.2\nCipherString = ECDHE+aRSA+AESGCM\nCipherString = !ECDHE:!aRSA:!AESGCM\n");
        assert!(names(&other).is_empty());
    }

    #[test]
    fn comments_in_json_are_no_settings() {
        let text = "{ \"resources\": [ {\n  \"url\": \"https://filler/*\",\n  // \"properties\": { \"a\": 1, \"minimumTlsVersion\": \"TLS1_0\" },\n  \"properties\": { /* \"b\": 2, \"minimumTlsVersion\": \"TLS1_1\", */\n    \"minimumTlsVersion\": \"TLS1_2\" // \"b\": { \"minimumTlsVersion\": \"TLS1_0\" }\n  }\n} ] }\n";
        assert_eq!(in_use("azuredeploy.json", text).0, ["1.2", "1.3"]);
        assert!(!scan("azuredeploy.json", text).partly_read);
        // One without an end takes the rest with it, and that is said.
        let text = "{ \"minimumTlsVersion\": \"TLS1_2\",\n/* \"minimumTlsVersion\": \"TLS1_0\" }\n";
        assert_eq!(in_use("azuredeploy.json", text).0, ["1.2", "1.3"]);
        assert!(scan("azuredeploy.json", text).partly_read);
    }

    #[test]
    fn comments_in_hcl_are_no_settings() {
        let old = "min_tls_version = \"TLS1_0\"";
        let text = format!("/* resource \"a\" \"b\" {{\n  {old}\n}} */\nresource \"a\" \"c\" {{\n  # {old}\n  url = \"https://filler/*\"\n  min_tls_version = \"TLS1_2\" // {old}\n}}\n");
        assert_eq!(in_use("main.tf", &text).0, ["1.2", "1.3"]);
        assert!(!scan("main.tf", &text).partly_read);
        // The settings of another program in a text of its own.
        let text = "template {\n  data = <<EOH\nssl_ciphers: AES128-SHA /* a\nssl-default-bind-options ssl-min-ver TLSv1.2\nEOH\n}\n";
        assert_eq!(in_use("job.nomad", text).0, ["1.2", "1.3"]);
        // One without an end takes the rest with it, and that is said.
        let text = format!("a {{\n  min_tls_version = \"TLS1_2\"\n}}\n/* b {{\n  {old}\n");
        assert_eq!(in_use("main.tf", &text).0, ["1.2", "1.3"]);
        assert!(scan("main.tf", &text).partly_read);
    }

    #[test]
    fn the_last_line_of_a_listener_of_vault_counts() {
        let text = "listener \"tcp\" {\n  tls_min_version = \"tls10\"\n  tls_cipher_suites = \"TLS_RSA_WITH_RC4_128_SHA\"\n  tls_min_version = \"tls12\"\n  tls_cipher_suites = \"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256\"\n}\n";
        assert_eq!(in_use("vault.hcl", text).0, ["1.2", "1.3"]);
        let found = scan("vault.hcl", text);
        assert_eq!(
            protocols(&found)[0].properties["tls.setting.notInEffect"],
            "line 2 (lowest version): line 4 sets it again, and the last one counts | line 3 (suites): line 5 sets it again, and the last one counts"
        );
        assert!(!names(&found).iter().any(|name| name.starts_with("RC4")));
        // Of a program that is not known each line is reported.
        let text = text.replace("listener \"tcp\"", "server");
        assert!(names(&scan("a.hcl", &text))
            .iter()
            .any(|name| name.starts_with("RC4")));
    }

    #[test]
    fn setting_lines_preserve_the_location_of_each_policy_value() {
        let mut policy = Policy::new("test", "", 1);
        policy.cipher_list(3, "ECDHE+aRSA+AESGCM");
        policy.suite(4, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256");
        policy.groups(7, "X25519MLKEM768");
        policy.suites13(9, "TLS_AES_256_GCM_SHA384");
        let mut out = Found::new();
        policy.emit("test.conf", &mut out);
        assert_eq!(algorithm_lines(&out, "AES-GCM"), BTreeSet::from([3]));
        assert_eq!(algorithm_lines(&out, "AES-128-GCM"), BTreeSet::from([4]));
        assert_eq!(algorithm_lines(&out, "X25519MLKEM768"), BTreeSet::from([7]));
        assert_eq!(algorithm_lines(&out, "AES-256-GCM"), BTreeSet::from([9]));
        assert_eq!(protocols(&out)[0].occurrences[0].line, Some(1));
    }

    /// Which lines name what is in use, by the algorithms and the versions.
    fn in_use(name: &str, text: &str) -> (Vec<String>, BTreeSet<u32>) {
        let found = scan(name, text);
        let versions = protocols(&found)
            .iter()
            .map(|a| {
                let version = a.name.split(" settings").next().unwrap_or("");
                version.trim_start_matches("TLS ").to_string()
            })
            .collect();
        let lines = found
            .assets
            .iter()
            .filter(|a| matches!(a.kind, AssetKind::Algorithm(_)))
            .filter_map(|a| a.occurrences[0].line)
            .collect();
        (versions, lines)
    }

    /// The manual of each product says which of two lines counts.
    #[test]
    fn the_last_line_of_a_setting_counts_where_the_manual_says_so() {
        for (name, text) in [
            ("ssl.conf", "SSLProtocol TLSv1\nSSLCipherSuite DES-CBC3-SHA\nSSLProtocol TLSv1.2\nSSLCipherSuite ECDHE-RSA-AES128-GCM-SHA256\n"),
            ("openssl.cnf", "MinProtocol = TLSv1\nCipherString = DES-CBC3-SHA\nMinProtocol = TLSv1.2\nCipherString = ECDHE-RSA-AES128-GCM-SHA256\nMaxProtocol = TLSv1.2\n"),
            ("postgresql.conf", "ssl_min_protocol_version = 'TLSv1'\nssl_ciphers = 'DES-CBC3-SHA'\nssl_min_protocol_version = 'TLSv1.2'\nssl_ciphers = 'ECDHE-RSA-AES128-GCM-SHA256'\nssl_max_protocol_version = 'TLSv1.2'\n"),
            ("my.cnf", "[mysqld]\ntls_version=TLSv1\nssl_cipher=DES-CBC3-SHA\n[mysqld]\ntls-version=TLSv1.2\nssl-cipher=ECDHE-RSA-AES128-GCM-SHA256\n"),
            ("redis.conf", "tls-protocols TLSv1\ntls-ciphers DES-CBC3-SHA\ntls-protocols TLSv1.2\ntls-ciphers ECDHE-RSA-AES128-GCM-SHA256\n"),
            ("10-ssl.conf", "ssl_min_protocol = TLSv1\nssl_cipher_list = DES-CBC3-SHA\nssl_min_protocol = TLSv1.2\nssl_cipher_list = ECDHE-RSA-AES128-GCM-SHA256\n"),
            ("server.ovpn", "tls-version-min 1.0\ntls-cipher DES-CBC3-SHA\ntls-version-min 1.2\ntls-cipher ECDHE-RSA-AES128-GCM-SHA256\ntls-version-max 1.2\n"),
            ("stunnel.conf", "[a]\nsslVersion = TLSv1\nciphers = DES-CBC3-SHA\nsslVersion = TLSv1.2\nciphers = ECDHE-RSA-AES128-GCM-SHA256\n"),
            ("haproxy.cfg", "global\n ssl-default-bind-ciphers DES-CBC3-SHA\n ssl-default-bind-options force-tlsv12\n ssl-default-bind-ciphers ECDHE-RSA-AES128-GCM-SHA256\n"),
        ] {
            let found = scan(name, text);
            assert!(algorithm_lines(&found, "3DES-168-CBC").is_empty(), "{name}");
            assert!(!algorithm_lines(&found, "AES-128-GCM").is_empty(), "{name}");
            let p = protocols(&found);
            assert!(!p.iter().any(|a| a.name.starts_with("TLS 1.0")), "{name}");
            let said = &p[0].properties["tls.setting.notInEffect"];
            assert!(said.contains("the last one counts"), "{name}: {said}");
        }
        // The other way round the weak one is found.
        let found = scan(
            "openssl.cnf",
            "MinProtocol = TLSv1.2\nMinProtocol = TLSv1\n",
        );
        assert!(protocols(&found)
            .iter()
            .any(|a| a.name.starts_with("TLS 1.0")));
        // nginx takes the versions of both lines (`*np |= mask`), and a file
        // of a product that is not known keeps both.
        let both = "ssl_protocols TLSv1;\nssl_protocols TLSv1.3;\n";
        assert_eq!(in_use("nginx.conf", both).0, ["1.0", "1.3"]);
        // A manual page gives several examples, not one configuration.
        let manual = scan(
            "notes.md",
            "```\nSSLProtocol TLSv1\nSSLProtocol TLSv1.3\n```\n",
        );
        assert!(!protocols(&manual)
            .iter()
            .any(|a| a.properties.contains_key("tls.setting.notInEffect")));
    }

    #[test]
    fn words_and_commands_that_replace_a_setting() {
        // Apache: a word with no sign starts again.
        assert_eq!(in_use("ssl.conf", "SSLProtocol TLSv1 TLSv1.3\n").0, ["1.3"]);
        assert_eq!(
            in_use("ssl.conf", "SSLProtocol all -TLSv1 -TLSv1.1\n").0,
            ["1.2", "1.3"]
        );
        assert_eq!(
            in_use("ssl.conf", "SSLProtocol +TLSv1.2 +TLSv1.3\n").0,
            ["1.2", "1.3"]
        );
        assert_eq!(in_use("ssl.conf", "SSLProtocol -all +TLSv1.2\n").0, ["1.2"]);
        // The commands for OpenSSL come after every other setting, wherever
        // they stand.
        for text in [
            "ssl_protocols TLSv1.3;\nssl_ecdh_curve secp256r1;\nssl_conf_command Groups X25519MLKEM768;\n",
            "ssl_protocols TLSv1.3;\nssl_conf_command Groups X25519MLKEM768;\nssl_ecdh_curve secp256r1;\n",
        ] {
            let found = scan("nginx.conf", text);
            assert!(algorithm_lines(&found, "ECDH P-256").is_empty(), "{:?}", names(&found));
            assert!(!algorithm_lines(&found, "X25519MLKEM768").is_empty());
        }
        // The suites of TLS 1.3 and the list for the versions before it are
        // two settings.
        let found = scan(
            "ssl.conf",
            "SSLCipherSuite TLSv1.3 TLS_AES_256_GCM_SHA384\nSSLCipherSuite ECDHE-RSA-AES128-GCM-SHA256\n",
        );
        assert!(!algorithm_lines(&found, "AES-256-GCM").is_empty());
        assert!(!algorithm_lines(&found, "AES-128-GCM").is_empty());
        // OpenVPN: an old name of the same option.
        let found = scan(
            "server.ovpn",
            "tls-version-min 1.2\nncp-ciphers BF-CBC\ndata-ciphers AES-256-GCM\n",
        );
        assert!(
            algorithm_lines(&found, "Blowfish-CBC").is_empty(),
            "{:?}",
            names(&found)
        );
    }

    /// Every `bind` line of HAProxy is a listener with settings of its own.
    #[test]
    fn two_listeners_of_haproxy_do_not_share_their_settings() {
        let found = scan(
            "haproxy.cfg",
            "frontend a\n bind :80\n bind :443 ssl crt a.pem ssl-min-ver TLSv1.3\n\
             \x20bind :8443 ssl crt a.pem force-tlsv10 ciphers DES-CBC3-SHA\n",
        );
        let p = protocols(&found);
        let of = |line: u32| -> Vec<&str> {
            p.iter()
                .filter(|a| a.occurrences[0].line == Some(line))
                .map(|a| a.name.split(" settings").next().unwrap_or(""))
                .collect()
        };
        assert_eq!(p.len(), 2);
        assert_eq!(of(3), ["TLS 1.3"]);
        assert_eq!(of(4), ["TLS 1.0"]);
    }

    /// The line of the groups decides whether a key exchange is
    /// post-quantum, also where nothing else is set.
    #[test]
    fn groups_that_stand_alone_are_read() {
        for (name, text, product, line) in [
            (
                "openssl.cnf",
                "openssl_conf = i\n[i]\nssl_conf = s\n[s]\nsystem_default = d\n[d]\nGroups = secp256r1:X25519\n",
                OPENSSL,
                7,
            ),
            (
                "openssl.cnf",
                "[d]\nCurves = secp256r1:X25519\n",
                OPENSSL,
                2,
            ),
            (
                "app.cnf",
                "ssl_conf = s\n[s]\nGroups = X25519\n",
                OPENSSL,
                3,
            ),
            (
                "other.ini",
                "[tls]\ngroups = X25519:P-256\n",
                GENERIC,
                2,
            ),
            (
                "nginx.conf",
                "ssl_ecdh_curve X25519:prime256v1;\n",
                NGINX,
                1,
            ),
            (
                "nginx.conf",
                "ssl_conf_command Groups X25519;\n",
                NGINX,
                1,
            ),
            (
                "ssl.conf",
                "SSLOpenSSLConfCmd Curves X25519:secp384r1\n",
                APACHE,
                1,
            ),
            (
                "ssl.conf",
                "SSLOpenSSLConfCmd Groups X25519\n",
                APACHE,
                1,
            ),
            (
                "postgresql.conf",
                "ssl_ecdh_curve = 'prime256v1'\n",
                POSTGRES,
                1,
            ),
            (
                "postgresql.conf",
                "ssl_groups = 'X25519:prime256v1'\n",
                POSTGRES,
                1,
            ),
            (
                "10-ssl.conf",
                "ssl_curve_list = X25519\n",
                DOVECOT,
                1,
            ),
            (
                "haproxy.cfg",
                "global\n ssl-default-bind-curves X25519:P-256\n",
                HAPROXY,
                2,
            ),
            (
                "system.properties",
                "jdk.tls.namedGroups=secp256r1, x25519\n",
                JAVA_SYSTEM,
                1,
            ),
        ] {
            let found = scan(name, text);
            let p = protocols(&found);
            assert_eq!(p.len(), 1, "{name}: {text}");
            assert_eq!(p[0].properties["tls.product"], product, "{text}");
            let (_, lines) = in_use(name, text);
            assert_eq!(lines, BTreeSet::from([line]), "{text}");
            assert!(
                rules(found).contains(&"quantum/harvest-now-decrypt-later"),
                "{text}"
            );
        }
        let hybrid = scan("openssl.cnf", "[d]\nGroups = X25519MLKEM768\n");
        assert!(!rules(hybrid).contains(&"quantum/harvest-now-decrypt-later"));
        // Words of other software.
        for text in [
            "[draw]\ncurves = bezier\n",
            "[users]\ngroups = wheel\n",
            "[users]\ngroups = 1000, 29\n",
            "groups = DEFAULT\n",
        ] {
            assert!(scan("app.ini", text).is_empty(), "{text}");
        }
        // Java takes this one from the command line, not from this file.
        let found = scan("java.security", "jdk.tls.namedGroups=X25519MLKEM768\n");
        assert!(names(&found).is_empty());
        assert!(
            protocols(&found)[0].properties["tls.setting.notInEffect"].contains("system property")
        );
    }

    /// The marks and the built-in names of OpenSSL 3.5.
    #[test]
    fn the_syntax_of_a_group_list_is_understood() {
        let read = |value: &str| {
            let groups = read_groups(&[(1, value.to_string())]);
            let names: Vec<String> = groups
                .known
                .iter()
                .map(|(_, name, _)| name.clone())
                .collect();
            (
                names.join(" "),
                groups.unknown.join(" "),
                groups.auto,
                groups.removed.join(" "),
            )
        };
        let plain = |known: &str| (known.to_string(), String::new(), None, String::new());
        assert_eq!(
            read("?*X25519MLKEM768 / ?*X25519:?secp256r1 / ?X448:?secp384r1:?secp521r1 / ?ffdhe2048:?ffdhe3072"),
            plain("X25519MLKEM768 X25519 secp256r1 X448 secp384r1 secp521r1 ffdhe2048 ffdhe3072")
        );
        assert_eq!(read("*?x25519:x448"), plain("x25519 x448"));
        // Taken out of the list so far, and put in again.
        assert_eq!(
            read("X25519:X448:-X25519"),
            ("X448".into(), String::new(), None, "X25519".into())
        );
        assert_eq!(read("X25519:-x25519:X25519").0, "X25519");
        assert_eq!(
            read("DEFAULT"),
            (String::new(), String::new(), Some("DEFAULT"), String::new())
        );
        assert_eq!(
            read("*DEFAULT:-X25519MLKEM768"),
            (
                String::new(),
                String::new(),
                Some("DEFAULT"),
                "X25519MLKEM768".into()
            )
        );
        assert_eq!(read("DEFAULT_SUITE_B"), plain("secp256r1 secp384r1"));
        assert_eq!(read("auto").2, Some("auto"));
        assert_eq!(read("?no-such-group:X25519").1, "no-such-group");
        assert_eq!(read(" : / ?* :-"), plain(""));
        // What is left to the library is said, and what is taken out of it.
        let found = scan(
            "openssl.cnf",
            "[d]\nMinProtocol = TLSv1.3\nGroups = DEFAULT:-X25519MLKEM768\n",
        );
        assert_eq!(
            protocols(&found)[0].properties["tls.keyExchange.default"],
            "the file leaves the groups to the TLS library (DEFAULT without X25519MLKEM768)"
        );
        assert!(names(&found).is_empty());
    }

    #[test]
    fn a_setting_of_another_block_is_not_said_to_be_missing_in_the_file() {
        let found = scan(
            "nginx.conf",
            "http {\n ssl_protocols TLSv1.3;\n ssl_ecdh_curve X25519MLKEM768;\n server {\n  ssl_ciphers HIGH:!aNULL;\n }\n}\n",
        );
        let p = protocols(&found);
        let server = p
            .iter()
            .find(|a| a.properties["tls.context"].starts_with("server"))
            .unwrap();
        assert_eq!(
            server.properties["tls.versions"],
            "this block has no setting for the versions, line 2 of the file has one"
        );
        assert_eq!(
            server.properties["tls.keyExchange.default"],
            "this block has no setting for the groups, line 3 of the file has one"
        );
    }

    /// What a cipher list permits is claimed only where the file says it for
    /// every version of the software that reads it.
    #[test]
    fn suites_without_authentication_are_claimed_only_where_it_is_certain() {
        // The high finding, the finding for the record, neither.
        let said = |name: &str, text: &str| {
            let found = scan(name, text);
            let p = protocols(&found)[0].properties.clone();
            let mut inv = crate::model::Inventory::new(100);
            inv.absorb(found);
            inv.finish();
            crate::assess::assess(&mut inv);
            let of_rule: Vec<String> = inv
                .findings
                .iter()
                .filter(|f| f.rule == "weak/no-authentication")
                .map(|f| f.severity.as_str().to_string())
                .collect();
            assert!(of_rule.len() < 2, "{text}: {of_rule:?}");
            let high = p.contains_key("tls.permits.anonymous");
            let old = p.contains_key("tls.permits.anonymous.oldSoftware");
            assert!(!(high && old));
            assert_eq!(high, of_rule == ["high"], "{text}: {of_rule:?}");
            assert_eq!(old, of_rule == ["info"], "{text}: {of_rule:?}");
            of_rule.into_iter().next().unwrap_or_default()
        };
        let nginx = |list: &str| said("nginx.conf", &format!("ssl_ciphers {list};\n"));
        // Every OpenSSL that knows security levels offers none for HIGH.
        assert_eq!(nginx("HIGH:!MD5"), "info");
        assert_eq!(nginx("ALL"), "info");
        assert_eq!(nginx("HIGH:!aNULL"), "");
        assert_eq!(nginx("HIGH:@SECLEVEL=1"), "");
        assert_eq!(nginx("HIGH:@SECLEVEL=2:!MD5"), "");
        assert_eq!(nginx("DEFAULT"), "");
        // Level 0 permits everything, and these ask for nothing else.
        assert_eq!(nginx("HIGH:@SECLEVEL=0"), "high");
        assert_eq!(nginx("DEFAULT@SECLEVEL=0"), "");
        assert_eq!(nginx("HIGH:!aNULL:@SECLEVEL=0"), "");
        assert_eq!(nginx("ADH-AES256-GCM-SHA384"), "high");
        assert_eq!(nginx("HIGH:aNULL"), "high");
        assert_eq!(nginx("AECDH"), "high");
        // What is killed "can never reappear in the list even if they are
        // explicitly stated".
        assert_eq!(nginx("ADH-AES256-GCM-SHA384:HIGH:!aNULL"), "");
        assert_eq!(nginx("ADH-AES256-GCM-SHA384:@SECLEVEL=1"), "");
        // Apache takes them out itself, since 2.4.7.
        let apache = |list: &str| said("httpd.conf", &format!("SSLCipherSuite {list}\n"));
        assert_eq!(apache("HIGH:MEDIUM:!MD5:!RC4"), "info");
        assert_eq!(apache("HIGH:@SECLEVEL=0"), "info");
        assert_eq!(apache("ADH-AES256-GCM-SHA384"), "info");
        assert_eq!(apache("HIGH:!aNULL"), "");
        assert_eq!(
            said(
                "openssl.cnf",
                "[s]\nMinProtocol = TLSv1.2\nCipherString = HIGH:@SECLEVEL=2\n"
            ),
            ""
        );
    }

    #[test]
    fn suites_without_encryption_are_not_claimed_for_a_word_that_moves_them() {
        let permits = |name: &str, text: &str| {
            let found = scan(name, text);
            let p = &protocols(&found)[0].properties;
            [
                "tls.permits.null",
                "tls.permits.null.oldSoftware",
                "tls.permits.export",
                "tls.permits.export.oldSoftware",
            ]
            .into_iter()
            .filter(|name| p.contains_key(*name))
            .collect::<Vec<_>>()
        };
        // ALL has none, and a plus adds none.
        assert_eq!(
            permits("nginx.conf", "ssl_ciphers ALL:+eNULL;\n"),
            Vec::<&str>::new()
        );
        assert_eq!(
            permits("nginx.conf", "ssl_ciphers ALL:eNULL:+eNULL;\n"),
            ["tls.permits.null"]
        );
        assert_eq!(
            permits("nginx.conf", "ssl_ciphers NULL-SHA;\n"),
            ["tls.permits.null"]
        );
        assert_eq!(
            permits("nginx.conf", "ssl_ciphers NULL-SHA:!eNULL;\n"),
            Vec::<&str>::new()
        );
        assert_eq!(
            permits("nginx.conf", "ssl_ciphers EXP-RC4-MD5:!EXP;\n"),
            Vec::<&str>::new()
        );
        assert_eq!(
            permits("nginx.conf", "ssl_ciphers ALL:+EXP;\n"),
            ["tls.permits.export"]
        );
        assert_eq!(
            permits("ssl.conf", "SSLCipherSuite ALL:eNULL:+EXP\n"),
            [
                "tls.permits.null.oldSoftware",
                "tls.permits.export.oldSoftware"
            ]
        );
    }

    /// The end of a file with very many blocks counts as much as its start.
    #[test]
    fn the_last_of_many_blocks_is_read_in_every_format() {
        type Block = fn(usize, &str) -> String;
        let formats: &[(&str, &str, Block, &str, &str)] = &[
            (
                "nginx.conf",
                "http {\n",
                |n, v| format!("server {{\n server_name a{n}.test;\n ssl_protocols {v};\n}}\n"),
                "TLSv1.3",
                "TLSv1",
            ),
            (
                "httpd.conf",
                "",
                |n, v| format!("<VirtualHost *:{n}>\nSSLProtocol {v}\n</VirtualHost>\n"),
                "TLSv1.3",
                "TLSv1",
            ),
            (
                "haproxy.cfg",
                "",
                |n, v| format!("frontend f{n}\n    bind :443 ssl crt a.pem force-tlsv{v}\n"),
                "13",
                "10",
            ),
            (
                "Caddyfile",
                "",
                |n, v| format!("a{n}.test {{\n tls {{\n  protocols {v} {v}\n }}\n}}\n"),
                "tls1.3",
                "tls1.0",
            ),
            (
                "envoy.yaml",
                "static_resources:\n",
                |_, v| format!("- tls_params:\n    tls_minimum_protocol_version: TLSv1_{v}\n"),
                "3",
                "0",
            ),
            (
                "lighttpd.conf",
                "",
                |n, v| {
                    format!(
                        "$SERVER[\"socket\"] == \":{n}\" {{\n ssl.openssl.ssl-conf-cmd = (\"MinProtocol\" => \"TLSv1.{v}\")\n}}\n"
                    )
                },
                "3",
                "0",
            ),
            (
                "stunnel.conf",
                "",
                |n, v| format!("[s{n}]\naccept = {n}\nsslVersion = TLSv1{v}\n"),
                ".3",
                "",
            ),
            (
                "openssl.cnf",
                "",
                |n, v| format!("[s{n}]\nMinProtocol = TLSv1.{v}\n"),
                "3",
                "0",
            ),
            (
                "main.go",
                "package main\n",
                |n, v| format!("var c{n} = &tls.Config{{\n\tMinVersion: tls.VersionTLS1{v},\n}}\n"),
                "3",
                "0",
            ),
        ];
        for (name, head, block, good, old) in formats {
            let mut text = (*head).to_string();
            for n in 0..1_500 {
                text.push_str(&block(n, good));
            }
            text.push_str(&block(1_500, old));
            let found = scan(name, &text);
            let p = protocols(&found);
            assert!(p.len() > 1_500, "{name}: {}", p.len());
            assert!(!found.partly_read, "{name}");
            assert!(
                p.iter().any(|a| a.name.starts_with("TLS 1.0")),
                "{name}: the last block"
            );
        }
        // The same in JSON, as Caddy and Envoy write it, on one line.
        let policy = |v: &str| format!(r#"{{"protocol_min":"{v}","protocol_max":"{v}"}}"#);
        let mut all = vec![policy("tls1.3"); 1_500];
        all.push(policy("tls1.0"));
        let text = format!(r#"{{"tls_connection_policies":[{}]}}"#, all.join(","));
        let found = scan("caddy.json", &text);
        assert_eq!(protocols(&found).len(), 1_501);
        assert!(!found.partly_read);
        assert!(protocols(&found)
            .iter()
            .any(|a| a.name.starts_with("TLS 1.0")));
    }

    /// A file can be too large to be read to its end. Then it says so, and
    /// costs neither minutes nor gigabytes.
    #[test]
    fn a_file_with_more_blocks_than_are_read_says_so() {
        let found = scan(
            "nginx.conf",
            &"server{ssl_protocols TLSv1;}".repeat(MAX_BLOCKS + 1),
        );
        assert_eq!(protocols(&found).len(), MAX_BLOCKS);
        assert!(found.partly_read);
        // Many blocks, each with the same long list for every version.
        let suites: Vec<&str> = iana::tls_suites().map(|s| s.name).take(100).collect();
        let block = format!(
            "server{{ssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3;ssl_ciphers {};}}\n",
            suites.join(":")
        );
        let found = scan("nginx.conf", &block.repeat(4_000_000 / block.len()));
        assert!(found.partly_read);
        let listed: usize = protocols(&found)
            .iter()
            .map(|a| protocol_of(a).cipher_suites.len())
            .sum();
        assert!(listed <= MAX_ADDED + 2_048, "{listed}");
    }

    #[test]
    fn a_list_that_is_longer_than_what_is_kept_says_so() {
        let many = |word: &str| {
            (0..=MAX_ITEMS)
                .map(|n| format!("{word}{n}"))
                .collect::<Vec<_>>()
        };
        for text in [
            format!("ssl_ciphers {};\n", many("A").join(":")),
            format!("ssl_ciphers {};\n", many("A-").join(":")),
            format!("ssl_ciphers HIGH:!{};\n", many("A").join(":!")),
        ] {
            assert!(scan("nginx.conf", &text).partly_read, "{}", &text[..40]);
        }
        let found = scan(
            "java.security",
            &format!(
                "jdk.tls.disabledAlgorithms=SSLv3, {}\n",
                many("A").join(", ")
            ),
        );
        assert!(found.partly_read);
        let list: String = many("TLS_").iter().map(|n| format!("  - {n}\n")).collect();
        let found = scan(
            "a.yaml",
            &format!(
                "tlsMinVersion: VersionTLS12\ntlsCipherSuites:\n  - TLS_AES_128_GCM_SHA256\n{list}"
            ),
        );
        assert!(found.partly_read);
        // Of a list with more exclusions than are kept nothing is said to be
        // left in.
        let found = scan(
            "nginx.conf",
            &format!("ssl_ciphers ALL:!{}:!aNULL;\n", many("A").join(":!")),
        );
        assert!(!protocols(&found)[0]
            .properties
            .contains_key("tls.permits.anonymous"));
        // As long as what is kept: nothing is missing.
        let list = many("A").into_iter().skip(1).collect::<Vec<_>>().join(":");
        assert!(!scan("nginx.conf", &format!("ssl_ciphers {list};\n")).partly_read);
    }

    #[test]
    fn nginx_server_block() {
        let found = scan(
            "nginx.conf",
            "http {\n  server {\n    listen 443 ssl;\n    ssl_protocols TLSv1.2 TLSv1.3;\n    \
             ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256;\n    \
             ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;\n    ssl_prefer_server_ciphers on;\n  }\n}\n",
        );
        let p = protocols(&found);
        assert_eq!(p.len(), 2);
        let v12 = p.iter().find(|a| a.name.starts_with("TLS 1.2")).unwrap();
        let v13 = p.iter().find(|a| a.name.starts_with("TLS 1.3")).unwrap();
        assert_eq!(v12.name, "TLS 1.2 settings: nginx, nginx.conf");
        assert_eq!(v12.properties["tls.versions"], "TLS 1.2, TLS 1.3");
        assert_eq!(v12.properties["tls.context"], "server, line 2");
        assert_eq!(
            v12.properties["tls.setting.ssl_prefer_server_ciphers"],
            "on"
        );
        let suites = &protocol_of(v12).cipher_suites;
        assert_eq!(suites.len(), 2);
        assert_eq!(
            suites[0].name.as_deref(),
            Some("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384")
        );
        assert_eq!(suites[0].identifiers, vec!["0xC0", "0x30"]);
        assert_eq!(suites[0].algorithms.len(), 3);
        // The hybrid group is offered only with TLS 1.3.
        assert_eq!(suites[0].groups.len(), 2);
        assert_eq!(protocol_of(v13).related.len(), 3);
        assert!(protocol_of(v13).cipher_suites.is_empty());
        assert!(names(&found).contains(&"X25519MLKEM768".to_string()));
        assert!(!v13.properties.contains_key("tls.keyExchange.default"));
        assert!(!v12.properties.contains_key("protocol.weakVersion"));
        assert_eq!(v12.occurrences[0].line, Some(4));
    }

    /// A group is used only by a suite that makes a key for each connection.
    #[test]
    fn a_group_stands_only_with_the_versions_that_can_use_it() {
        let versions_with_a_group = |ciphers: &str| {
            let found = scan(
                "nginx.conf",
                &format!(
                    "ssl_protocols TLSv1 TLSv1.2 TLSv1.3;\nssl_ciphers {ciphers};\n\
                     ssl_ecdh_curve X25519;\n"
                ),
            );
            let mut versions: Vec<String> = protocols(&found)
                .iter()
                .filter(|a| {
                    let related = &protocol_of(a).related;
                    related.iter().any(|r| r.role == "keyExchange")
                })
                .map(|a| a.name.split(" settings").next().unwrap().to_string())
                .collect();
            versions.sort();
            versions.join(", ")
        };
        // The only suite that TLS 1.0 knows of this list has no group.
        assert_eq!(
            versions_with_a_group("ECDHE-RSA-AES256-GCM-SHA384:DES-CBC3-SHA"),
            "TLS 1.2, TLS 1.3"
        );
        assert_eq!(versions_with_a_group("AES256-SHA"), "TLS 1.3");
        // One with a group for every version, and lists that leave open which
        // suites there are.
        for open in [
            "ECDHE-RSA-AES256-SHA:DES-CBC3-SHA",
            "HIGH",
            "AES256-SHA:HIGH",
            "AES256-SHA:FILLER-NAME",
        ] {
            assert_eq!(
                versions_with_a_group(open),
                "TLS 1.0, TLS 1.2, TLS 1.3",
                "{open}"
            );
        }
    }

    #[test]
    fn old_versions_and_keywords_are_reported_as_what_the_file_permits() {
        let found = scan(
            "site.conf",
            "ssl_protocols SSLv3 TLSv1 TLSv1.2;\nssl_ciphers HIGH:MEDIUM:RC4:!MD5;\n",
        );
        let p = protocols(&found);
        assert_eq!(p.len(), 3);
        let old = p.iter().find(|a| a.name.starts_with("SSL 3.0")).unwrap();
        assert_eq!(old.properties["protocol.weakVersion"], "SSL 3.0 is enabled");
        // Only an OpenSSL from before the security levels offers them.
        assert!(!old.properties.contains_key("tls.permits.anonymous"));
        assert!(old.properties["tls.permits.anonymous.oldSoftware"]
            .starts_with("the cipher list has HIGH and does not exclude aNULL: OpenSSL before"));
        assert_eq!(old.properties["tls.permits.weak"], "RC4");
        assert_eq!(
            old.properties["tls.cipherSuites.source"],
            "chosen by the TLS library from the keywords of the cipher list"
        );
        assert!(old.properties.contains_key("tls.keyExchange.default"));
        let safe = scan("site.conf", "ssl_ciphers HIGH:!aNULL:!MD5;\n");
        let p = protocols(&safe);
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].name, "TLS settings: nginx, site.conf");
        assert_eq!(
            p[0].properties["tls.versions"],
            "no setting for the versions was found in this file"
        );
        assert!(!p[0].properties.contains_key("tls.permits.anonymous"));
    }

    #[test]
    fn a_list_for_older_versions_is_not_said_to_be_missing_for_tls_1_3() {
        let of_13 = |name: &str, text: &str| {
            let found = scan(name, text);
            let entries = protocols(&found).into_iter();
            let new = entries.filter(|asset| asset.name.starts_with("TLS 1.3"));
            let said: Vec<String> = new
                .map(|asset| asset.properties["tls.cipherSuites.source"].clone())
                .collect();
            said.join("|")
        };
        for (name, text, starts) in [
            (
                "nginx.conf",
                "ssl_protocols TLSv1.2 TLSv1.3;\nssl_ciphers ECDHE-RSA-AES256-GCM-SHA384;\n",
                "the list of cipher suites in this file is for TLS 1.2 and earlier: ",
            ),
            (
                "nginx.conf",
                "ssl_protocols TLSv1.3;\nssl_ciphers HIGH:!aNULL;\n",
                "the list of cipher suites in this file is for TLS 1.2 and earlier: ",
            ),
            (
                "nginx.conf",
                "ssl_protocols TLSv1.2 TLSv1.3;\n",
                "no setting for the cipher suites was found in this file: ",
            ),
            (
                "nginx.conf",
                "ssl_protocols TLSv1.3;\n#ssl_ciphers HIGH:!aNULL;\n",
                "no setting for the cipher suites was found in this file: ",
            ),
            (
                "redis.conf",
                "tls-protocols TLSv1.3\ntls-ciphers HIGH\n\
                 tls-ciphersuites TLS_AES_256_GCM_SHA384\n",
                "named in this file",
            ),
        ] {
            let said = of_13(name, text);
            assert!(said.starts_with(starts), "{text}: {said}");
        }
    }

    /// A setting with a name that this reader does not know can name them, so the
    /// file is not said to have none.
    #[test]
    fn a_setting_for_ciphers_that_is_not_known_is_named() {
        let said = |text: &str| {
            let found = scan("app.conf", text);
            protocols(&found)[0].properties["tls.cipherSuites.source"].clone()
        };
        let named = "line 2 has a setting for ciphers that is not read here: it can name the \
                     cipher suites";
        assert_eq!(
            said("tls_min_version = 1.2\nmy_cipherspec = \"AES128-SHA\"\n"),
            named
        );
        for other in [
            "prefer_my_ciphers = AES",
            "my_ciphers = off",
            "my_ciphers = \"\"",
            "# my_ciphers = AES128-SHA",
            "cipher = AES-256-GCM",
        ] {
            let said = said(&format!("tls_min_version = 1.2\n{other}\n"));
            assert!(
                said.starts_with("no setting for the cipher suites was"),
                "{other}"
            );
        }
        let both = "tls_min_version = 1.2\nmy_cipherspec = x\ntls_ciphers = AES128-SHA\n";
        assert_eq!(said(both), "named in this file");
        // A list of YAML stands below its name, as deep as the name or deeper.
        let said = |below: &str| {
            let text = format!("server:\n  tls_min_version: \"1.2\"\n  my_ciphers:\n{below}");
            let found = scan("app.yaml", &text);
            protocols(&found)[0].properties["tls.cipherSuites.source"].clone()
        };
        let named = named.replace("line 2", "line 3");
        for list in [
            "    - AES128-SHA\n    - DES-CBC3-SHA\n",
            "  - AES128-SHA\n",
            "    # the old ones\n\n    - \"AES128-SHA\"\n",
        ] {
            assert_eq!(said(list), named, "{list}");
        }
        for other in [
            "",
            "  other: 1\n",
            "hosts:\n  - a\n",
            "- a\n",
            "    # - AES128-SHA\n",
        ] {
            let said = said(other);
            assert!(
                said.starts_with("no setting for the cipher suites was"),
                "{other}"
            );
        }
    }

    /// TOML and many programs write the suites as a list of texts.
    #[test]
    fn a_list_of_suites_in_brackets_is_read_by_its_names() {
        for text in [
            "tls_ciphers = [\"ECDHE-RSA-AES128-GCM-SHA256\", \"DES-CBC3-SHA\"]\n",
            "ssl_ciphers = [\n  \"ECDHE-RSA-AES128-GCM-SHA256\",\n  'DES-CBC3-SHA',\n]\n",
            "tls_cipher_suites = [\n  'ECDHE-RSA-AES128-GCM-SHA256',\n  'DES-CBC3-SHA'\n]\n",
            // Several names on one line of a list that goes on
            "ssl_ciphers = [\n  \"ECDHE-RSA-AES128-GCM-SHA256\", \"DES-CBC3-SHA\",\n]\n",
            "tls_cipher_suites = [\n  \"ECDHE-RSA-AES128-GCM-SHA256\", \"DES-CBC3-SHA\"\n]\n",
            "ssl_ciphers = [\n  \"ECDHE-RSA-AES128-GCM-SHA256\",\n  \"DES-CBC3-SHA\", # \"RC4-SHA\"\n]\n",
        ] {
            let found = scan("x.toml", text);
            let entries = protocols(&found);
            assert_eq!(entries.len(), 1, "{text}");
            assert_eq!(protocol_of(entries[0]).cipher_suites.len(), 2, "{text}");
            let unknown = names(&found).iter().any(|name| name.contains("nknown"));
            assert!(!unknown, "{text}");
        }
        // A keyword of OpenSSL is no name of a suite.
        let found = scan("x.toml", "tls_ciphers = [\"HIGH\"]\n");
        assert!(protocol_of(protocols(&found)[0]).cipher_suites.is_empty());
        // The words of such a list are those of a cipher list.
        for text in [
            "ssl_ciphers = [\"HIGH\", \"eNULL\", \"!aNULL\"]\n",
            "ssl_ciphers = [\n  'HIGH',\n  'eNULL', '!aNULL',\n]\n",
        ] {
            let found = scan("x.toml", text);
            let entry = protocols(&found)[0];
            assert_eq!(entry.properties["tls.cipherList"], "HIGH:eNULL:!aNULL");
            assert_eq!(entry.properties["tls.cipherList.excluded"], "aNULL");
            let plain = scan("x.toml", "ssl_ciphers = \"HIGH:eNULL:!aNULL\"\n");
            assert_eq!(entry.properties, protocols(&plain)[0].properties);
        }
    }

    #[test]
    fn a_suite_that_needs_tls_1_2_is_not_named_for_the_versions_before_it() {
        let text = "ssl_protocols TLSv1 TLSv1.2;\nssl_ciphers ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-CHACHA20-POLY1305:AES128-SHA256:AES128-SHA;\n";
        let found = scan("nginx.conf", text);
        let suites = |version: &str| {
            let entry = protocols(&found)
                .into_iter()
                .find(|asset| asset.name.starts_with(version))
                .unwrap();
            protocol_of(entry).cipher_suites.len()
        };
        assert_eq!((suites("TLS 1.0"), suites("TLS 1.2")), (1, 4));
        // With nothing left for a version the entry says so.
        let text = "ssl_protocols TLSv1 TLSv1.2;\nssl_ciphers ECDHE-RSA-AES256-GCM-SHA384;\n";
        let found = scan("nginx.conf", text);
        let old = protocols(&found)
            .into_iter()
            .find(|asset| asset.name.starts_with("TLS 1.0"))
            .unwrap();
        assert!(old.properties["tls.cipherSuites.source"].starts_with("none of the 1 suites"));
        for (name, needs) in [
            ("TLS_RSA_WITH_AES_128_CBC_SHA256", true),
            ("ECDHE-ECDSA-AES128-CCM8", true),
            ("TLS_PSK_WITH_AES_128_CBC_SHA256", false),
            ("TLS_PSK_WITH_AES_128_GCM_SHA256", true),
            ("DES-CBC3-SHA", false),
        ] {
            assert_eq!(needs_tls12(name), needs, "{name}");
        }
    }

    #[test]
    fn the_name_of_a_block_holds_nothing_of_the_text_in_front_of_it() {
        for (name, text) in [
            ("a.go", "package a\nfunc f() { apiKey := \"FILLERTEXT\"; c := &tls.Config{MinVersion: tls.VersionTLS12}; _ = c }\n"),
            ("b.go", "package a\nvar c = with(\"FILLERTEXT\", &tls.Config{\n\tMinVersion: tls.VersionTLS12,\n})\n"),
            ("c.go", "package a\nvar c = with(`FILLERTEXT, &tls.Config{\n\tMinVersion: tls.VersionTLS12,\n})\n"),
        ] {
            let found = scan(name, text);
            assert!(!format!("{:?}", found.assets).contains("FILLERTEXT"), "{name}");
        }
        assert_eq!(block_name("listen \"a b\" {", false), "listen \"a b\"");
        assert_eq!(
            block_name("<VirtualHost *:443>", false),
            "VirtualHost *:443"
        );
        assert_eq!(
            block_name("x := \"y\"; c := &tls.Config{", true),
            "c := &tls.Config"
        );
        assert_eq!(
            block_name("f('y', &tls.Config{", true),
            "f('...', &tls.Config"
        );
    }

    #[test]
    fn versions_under_the_general_names_of_many_programs() {
        for (name, text, line) in [
            ("vault.hcl", "listener \"tcp\" {\n  tls_cert_file = \"x.crt\"\n  tls_min_version = \"tls10\"\n}\n", 3),
            ("telegraf.conf", "[[outputs.influxdb]]\n  tls_ca = \"/etc/ca.pem\"\n  tls_min_version = \"TLS10\"\n", 3),
            ("app.ini", "[server]\nprotocol = https\nmin_tls_version = \"TLS1.0\"\n", 3),
            ("main.tf", "resource \"azurerm_storage_account\" \"a\" {\n  min_tls_version = \"TLS1_0\"\n}\n", 2),
            ("lb.tf", "resource \"google_compute_ssl_policy\" \"a\" {\n  min_tls_version = \"TLS_1_0\"\n}\n", 2),
            ("azuredeploy.json", "{\n \"properties\": {\n  \"minimumTlsVersion\": \"TLS1_0\"\n }\n}\n", 3),
            ("main.bicep", "resource a 'Microsoft.Storage/storageAccounts@2023-01-01' = {\n  properties: {\n    minimumTlsVersion: 'TLS1_0'\n  }\n}\n", 3),
            ("gateway.yaml", "apiVersion: networking.istio.io/v1\nkind: Gateway\nspec:\n  servers:\n  - port:\n      number: 443\n      protocol: HTTPS\n    tls:\n      mode: SIMPLE\n      minProtocolVersion: TLSV1_0\n", 10),
        ] {
            let found = scan(name, text);
            let weak: Vec<Option<u32>> = protocols(&found)
                .iter()
                .filter(|asset| asset.properties.contains_key("protocol.weakVersion"))
                .flat_map(|asset| asset.occurrences.iter().map(|place| place.line))
                .collect();
            assert!(weak.contains(&Some(line)), "{name}: {weak:?} {:?}", names(&found));
        }
    }

    #[test]
    fn named_weak_suites_set_the_flags() {
        let found = scan(
            "ssl.conf",
            "SSLProtocol all -SSLv3\nSSLCipherSuite AES128-SHA:NULL-SHA:ADH-AES128-SHA:EXP-RC4-MD5:DES-CBC3-SHA\n",
        );
        let p = protocols(&found);
        // all = TLS 1.0 to 1.3
        assert_eq!(p.len(), 4);
        let v10 = p.iter().find(|a| a.name.starts_with("TLS 1.0")).unwrap();
        assert_eq!(v10.properties["tls.product"], "Apache httpd");
        // Apache httpd takes them out itself since 2.4.7.
        assert!(v10.properties["tls.permits.null.oldSoftware"].contains("TLS_RSA_WITH_NULL_SHA"));
        assert!(v10.properties["tls.permits.anonymous.oldSoftware"]
            .contains("TLS_DH_anon_WITH_AES_128_CBC_SHA"));
        assert!(v10.properties["tls.permits.export.oldSoftware"].contains("EXP-RC4-MD5"));
        assert!(!v10.properties["tls.versions.note"].contains("SSL 3.0"));
        let with = scan("ssl.conf", "SSLProtocol all\nSSLCipherSuite AES128-SHA\n");
        assert!(protocols(&with)[0].properties["tls.versions.note"].contains("SSL 3.0"));
        let algorithms = names(&found);
        assert!(algorithms.contains(&"3DES-168-CBC".to_string()));
        assert!(algorithms.contains(&"RC4-40".to_string()));
        // Static RSA key exchange is RSA encryption.
        assert!(algorithms.contains(&"RSA-PKCS1-1.5".to_string()));
        // The TLS 1.3 asset holds no TLS 1.2 suite.
        let v13 = p.iter().find(|a| a.name.starts_with("TLS 1.3")).unwrap();
        assert!(protocol_of(v13).cipher_suites.is_empty());
        assert!(!v13.properties.contains_key("tls.permits.null"));
    }

    /// The remark stands once, at the highest version, and only where the
    /// file gives the full list.
    #[test]
    fn settings_that_leave_out_tls_13_are_said_once() {
        let said = |name: &str, text: &str| {
            let mut inventory = crate::model::Inventory::new(1000);
            inventory.absorb(scan(name, text));
            inventory.finish();
            crate::assess::assess(&mut inventory);
            inventory
                .findings
                .iter()
                .filter(|finding| finding.rule == "quantum/tls13-left-out")
                .map(|finding| finding.message.clone())
                .collect::<Vec<String>>()
        };
        let at_most = |version: &str| {
            vec![format!(
                "These settings allow {version} at most. Only TLS 1.3 has a post-quantum key \
                 exchange."
            )]
        };
        for (name, text, want) in [
            (
                "nginx.conf",
                "server {\n listen 443 ssl;\n ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\n}\n",
                at_most("TLS 1.2"),
            ),
            (
                "httpd.conf",
                "<VirtualHost *:443>\nSSLProtocol all -TLSv1.3\n</VirtualHost>\n",
                at_most("TLS 1.2"),
            ),
            (
                "openssl.cnf",
                "[system_default_sect]\nMinProtocol = TLSv1\nMaxProtocol = TLSv1.1\n",
                at_most("TLS 1.1"),
            ),
            (
                "nginx.conf",
                "server {\n listen 443 ssl;\n ssl_protocols TLSv1.2 TLSv1.3;\n}\n",
                Vec::new(),
            ),
            (
                "openssl.cnf",
                "[system_default_sect]\nMinProtocol = TLSv1.2\n",
                Vec::new(),
            ),
            (
                "nginx.conf",
                "server {\n listen 443 ssl;\n ssl_ciphers HIGH;\n}\n",
                Vec::new(),
            ),
        ] {
            assert_eq!(said(name, text), want, "{text}");
        }
    }

    #[test]
    fn apache_virtual_hosts_are_separate_groups() {
        let found = scan(
            "httpd.conf",
            "<VirtualHost *:443>\nSSLProtocol -all +TLSv1.2\nSSLOpenSSLConfCmd Curves X25519:secp384r1\n</VirtualHost>\n\
             <VirtualHost *:8443>\nSSLProtocol -all +TLSv1.3\nSSLCipherSuite TLSv1.3 TLS_AES_256_GCM_SHA384\n</VirtualHost>\n",
        );
        let p = protocols(&found);
        assert_eq!(p.len(), 2);
        assert_eq!(p[0].properties["tls.context"], "VirtualHost *:443, line 1");
        assert_eq!(p[0].properties["tls.versions"], "TLS 1.2");
        assert_eq!(protocol_of(p[0]).related.len(), 2);
        assert_eq!(p[1].properties["tls.context"], "VirtualHost *:8443, line 5");
        assert_eq!(protocol_of(p[1]).cipher_suites.len(), 1);
        assert!(p[1].properties.contains_key("tls.keyExchange.default"));
    }

    #[test]
    fn haproxy_global_and_bind() {
        let found = scan(
            "haproxy.cfg",
            "global\n    ssl-default-bind-ciphersuites TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384\n    \
             ssl-default-bind-options ssl-min-ver TLSv1.2 no-tls-tickets\n    ssl-default-bind-curves X25519:P-256\n\n\
             frontend web\n    bind :443 ssl crt /etc/site.pem ciphers ECDHE-RSA-AES128-GCM-SHA256 no-tlsv10 force-tlsv12\n",
        );
        let p = protocols(&found);
        assert_eq!(p.len(), 3);
        let global: Vec<_> = p
            .iter()
            .filter(|a| a.properties["tls.context"].starts_with("global"))
            .collect();
        assert_eq!(global.len(), 2);
        assert_eq!(global[0].properties["tls.versions"], "TLS 1.2, TLS 1.3");
        assert_eq!(global[0].properties["tls.setting.no-tls-tickets"], "set");
        let front = p
            .iter()
            .find(|a| a.properties["tls.context"].starts_with("frontend web"))
            .unwrap();
        assert_eq!(front.properties["tls.versions"], "TLS 1.2");
        assert_eq!(protocol_of(front).cipher_suites.len(), 1);
    }

    /// The versions, the weak ones, and what is said of them, for the part of a
    /// file of HAProxy whose name starts with `part`.
    fn of_haproxy(text: &str, part: &str) -> (String, Vec<String>, String, String) {
        let found = scan("haproxy.cfg", text);
        let all: Vec<_> = protocols(&found)
            .into_iter()
            .filter(|a| a.properties["tls.context"].starts_with(part))
            .collect();
        let get = |a: &Asset, name: &str| a.properties.get(name).cloned().unwrap_or_default();
        let first = all.first().unwrap();
        (
            get(first, "tls.versions"),
            all.iter()
                .filter_map(|a| a.properties.get("protocol.weakVersion").cloned())
                .collect(),
            get(first, "tls.versions.note"),
            get(first, "tls.setting.notInEffect"),
        )
    }

    #[test]
    fn haproxy_starts_where_its_release_does_when_words_turn_versions_off() {
        let bind = "frontend a\n bind :443 ssl crt x.pem no-tlsv10\n";
        let (versions, weak, note, void) = of_haproxy(bind, "frontend");
        assert_eq!(versions, "TLS 1.2, TLS 1.3");
        assert!(weak.is_empty() && void.is_empty());
        assert_eq!(
            note,
            "also on, by release: SSL 3.0 with HAProxy 1.7 and earlier; TLS 1.1 with HAProxy 2.1 \
             and earlier. The file does not say which release reads it"
        );
        let global = "global\n ssl-default-bind-options no-sslv3 no-tlsv10 no-tlsv11\n";
        let (versions, weak, note, _) = of_haproxy(global, "global");
        assert_eq!((versions.as_str(), note.as_str()), ("TLS 1.2, TLS 1.3", ""));
        assert!(weak.is_empty());
        // Only the old releases start with this one.
        let old = "global\n ssl-default-bind-options no-sslv3 no-tlsv12 no-tlsv13\n";
        let (versions, weak, _, _) = of_haproxy(old, "global");
        assert_eq!(versions, "TLS 1.0, TLS 1.1");
        assert_eq!(weak, ["TLS 1.0 is enabled", "TLS 1.1 is enabled"]);
        // SSL 3.0 was off by itself before there was a word for TLS 1.3.
        let old = "global\n ssl-default-bind-options no-tlsv12 no-tlsv13\n";
        let (versions, weak, note, _) = of_haproxy(old, "global");
        assert_eq!((versions.as_str(), note.as_str()), ("TLS 1.0, TLS 1.1", ""));
        assert_eq!(weak, ["TLS 1.0 is enabled", "TLS 1.1 is enabled"]);
        // A connection to a server has no lowest version of its own.
        let server = "global\n ssl-default-server-options no-tlsv10\n";
        let (versions, weak, note, _) = of_haproxy(server, "global");
        assert_eq!(versions, "SSL 3.0, TLS 1.1, TLS 1.2, TLS 1.3");
        assert_eq!((weak.len(), note.as_str()), (2, ""));
        for off in [
            "# bind :443 ssl no-tlsv10",
            "bind :443 no-tlsv10",
            "bind :443 ssl no-tls",
        ] {
            let found = scan("haproxy.cfg", &format!("frontend a\n {off}\n"));
            assert!(protocols(&found).is_empty(), "{off}");
        }
    }

    #[test]
    fn haproxy_passes_over_no_words_beside_a_lowest_or_highest_version() {
        for words in [
            "ssl-min-ver TLSv1.0 no-tlsv10 no-tlsv11",
            "no-tlsv10 no-tlsv11 ssl-min-ver TLSv1.0",
        ] {
            for name in ["ssl-default-bind-options", "ssl-default-server-options"] {
                let (versions, weak, _, void) =
                    of_haproxy(&format!("global\n {name} {words}\n"), "global");
                assert_eq!(versions, "TLS 1.0, TLS 1.1, TLS 1.2, TLS 1.3");
                assert_eq!(weak, ["TLS 1.0 is enabled", "TLS 1.1 is enabled"]);
                assert!(void.starts_with("the words that turn off TLS 1.0, TLS 1.1: HAProxy"));
            }
        }
        // A word of `force-` sets both, and a later one sets one of them again.
        let text = "global\n ssl-default-bind-options force-tlsv12 no-tlsv12\n";
        assert_eq!(of_haproxy(text, "global").0, "TLS 1.2");
        let text = "global\n ssl-default-bind-options force-tlsv12 ssl-min-ver TLSv1.1\n";
        assert_eq!(of_haproxy(text, "global").0, "TLS 1.1, TLS 1.2");
        // What a line leaves open is what `global` says.
        let text = "global\n ssl-default-bind-options ssl-min-ver TLSv1.1\nfrontend a\n bind :1 ssl no-tlsv11\nfrontend b\n bind :2 ssl ssl-min-ver TLSv1.2\n";
        assert_eq!(
            of_haproxy(text, "frontend a").0,
            "TLS 1.1, TLS 1.2, TLS 1.3"
        );
        assert_eq!(of_haproxy(text, "frontend b").0, "TLS 1.2, TLS 1.3");
    }

    #[test]
    fn openssl_conjunctions_exclusions_and_tls13_settings_keep_their_scope() {
        let found = scan("openssl.cnf", "[system_default_sect]\nMinProtocol = TLSv1.2\nCipherString = ECDHE+aRSA+AESGCM:DHE+aRSA+CHACHA20:!DHE\nCiphersuites = TLS_AES_256_GCM_SHA384\n");
        let p = protocols(&found);
        assert_eq!(p.len(), 2);
        assert!(p
            .iter()
            .all(|a| a.properties["tls.product"] == "OpenSSL configuration"));
        let all = names(&found);
        assert!(all.iter().any(|s| s == "ECDHE"), "{all:?}");
        assert!(
            !all.iter()
                .any(|s| s.starts_with("RSA-") || s == "FFDHE" || s == "DHE"),
            "{all:?}"
        );
        // The signature and the cipher that the selector names.
        assert!(all.iter().any(|s| s == "RSA"), "{all:?}");
        assert!(all.iter().any(|s| s == "AES-GCM"), "{all:?}");
        // `openssl ciphers ECDHE+RSA+AESGCM` answers "no cipher match": `RSA`
        // is the key exchange too, and a suite has one.
        let nothing = scan(
            "openssl.cnf",
            "[system_default_sect]\nMinProtocol = TLSv1.2\nMaxProtocol = TLSv1.2\nCipherString = ECDHE+RSA+AESGCM:DHE+RSA+CHACHA20:kRSA+aRSA+AESCCM\n",
        );
        let p = protocols(&nothing);
        assert_eq!(p.len(), 1);
        assert_eq!(
            p[0].properties["tls.cipherList.selectNothing"],
            "ECDHE+RSA+AESGCM DHE+RSA+CHACHA20"
        );
        let all = names(&nothing);
        assert!(
            !all.iter()
                .any(|s| s.contains("DHE") || s.contains("ChaCha") || s.contains("GCM")),
            "{all:?}"
        );
        assert!(all.iter().any(|s| s.starts_with("RSA-PKCS1")), "{all:?}");
        assert!(all.iter().any(|s| s == "AES-CCM"), "{all:?}");
        let redis = scan("redis.conf", "tls-ciphersuites TLS_AES_256_GCM_SHA384\n");
        assert_eq!(protocols(&redis)[0].properties["tls.product"], "Redis");
        // OpenVPN has a setting of the same name: "Same as --tls-cipher but for
        // TLS 1.3 and up" (openvpn(8)).
        for (name, text, product) in [
            ("client.ovpn", "", "OpenVPN"),
            ("server.conf", "dev tun0\n", "OpenVPN"),
            ("server.conf", "remote-cert-tls client\n", "OpenVPN"),
            ("server.conf", "tls-version-min 1.3\n", "OpenVPN"),
            ("server.conf", "", "Redis"),
            ("server.conf", "# dev tun0\n", "Redis"),
            (
                "server.conf",
                "tls-port 6380\ntls-protocols TLSv1.3\n",
                "Redis",
            ),
        ] {
            let text = format!("{text}tls-ciphersuites TLS_AES_256_GCM_SHA384\n");
            let found = scan(name, &text);
            let entries = protocols(&found);
            let of = |entry: &Asset| entry.properties["tls.product"].clone();
            let products: Vec<String> = entries.iter().map(|entry| of(entry)).collect();
            assert_eq!(products, [product], "{name}: {text}");
            assert_eq!(
                entries[0].properties["tls.cipherSuites13"],
                "TLS_AES_256_GCM_SHA384"
            );
        }
    }

    #[test]
    fn openssl_dovecot_postfix_postgres_mysql_redis() {
        let openssl = scan(
            "openssl.cnf",
            "[system_default_sect]\nMinProtocol = TLSv1.2\nCipherString = DEFAULT:@SECLEVEL=2\nGroups = X25519MLKEM768:x25519\n",
        );
        let p = protocols(&openssl);
        assert_eq!(p.len(), 2);
        assert_eq!(p[0].properties["tls.product"], "OpenSSL configuration");
        assert_eq!(
            p[0].properties["tls.context"],
            "[system_default_sect], line 1"
        );
        let dovecot = scan(
            "10-ssl.conf",
            "ssl_min_protocol = TLSv1.2\nssl_cipher_list = HIGH:!aNULL\n",
        );
        assert_eq!(protocols(&dovecot)[0].properties["tls.product"], "Dovecot");
        let postfix = scan(
            "main.cf",
            "smtpd_tls_protocols = !SSLv2, !SSLv3\nsmtpd_tls_ciphers = export\n\
             smtpd_tls_mandatory_ciphers = null\nsmtpd_tls_mandatory_protocols = >=TLSv1.3\n",
        );
        let p = protocols(&postfix);
        // Everything not turned off: TLS 1.0 to 1.3. The settings for
        // mandatory TLS are for other connections.
        assert_eq!(p.len(), 5);
        assert_eq!(p[4].properties["tls.product"], POSTFIX_SRV_MUST);
        assert!(p[4].name.starts_with("TLS 1.3"));
        assert!(!p[0].properties.contains_key("tls.permits.null"));
        assert_eq!(
            p[0].properties["protocol.weakVersion"],
            "TLS 1.0 is enabled"
        );
        assert_eq!(
            p[0].properties["tls.versions.basis"],
            "every version this file does not turn off"
        );
        assert_eq!(
            p[0].properties["tls.permits.export"],
            "the cipher list has EXPORT"
        );
        let postgres = scan(
            "postgresql.conf",
            "ssl_min_protocol_version = 'TLSv1.2'\nssl_ciphers = 'HIGH:MEDIUM:+3DES:!aNULL'\n",
        );
        let p = protocols(&postgres);
        assert_eq!(p[0].properties["tls.product"], "PostgreSQL");
        assert_eq!(p[0].properties["tls.permits.weak"], "3DES");
        let mysql = scan("my.cnf", "[mysqld]\ntls_version=TLSv1.2,TLSv1.3\n");
        assert_eq!(protocols(&mysql).len(), 2);
        let redis = scan(
            "redis.conf",
            "tls-protocols \"TLSv1.2 TLSv1.3\"\ntls-ciphersuites TLS_CHACHA20_POLY1305_SHA256\n",
        );
        let p = protocols(&redis);
        assert_eq!(p.len(), 2);
        assert_eq!(protocol_of(p[1]).cipher_suites.len(), 1);
    }

    /// Several products give a setting the same name. The product is named
    /// where the name of the file, its folder or its other settings say which
    /// one it is, and nowhere else.
    #[test]
    fn a_name_that_several_products_use_names_none_of_them_by_itself() {
        let product = |name: &str, text: &str| {
            let found = scan(name, text);
            let mut names: Vec<String> = protocols(&found)
                .iter()
                .map(|a| a.properties["tls.product"].clone())
                .collect();
            names.dedup();
            names.join(", ")
        };
        for (name, text, expected) in [
            ("a.conf", "ssl_enable=YES\nssl_ciphers=HIGH\n", "vsftpd"),
            ("postgresql.conf", "ssl_ciphers = 'HIGH'\n", "PostgreSQL"),
            (
                "etc/postgresql/14/main/conf.d/tls.conf",
                "ssl_ciphers = 'HIGH'\n",
                "PostgreSQL",
            ),
            (
                "a.conf",
                "shared_buffers = 1GB\nssl_ciphers = 'HIGH'\n",
                "PostgreSQL",
            ),
            ("pgpool.conf", "ssl_ciphers = 'HIGH'\n", "Pgpool-II"),
            ("a.conf", "ssl_ciphers = HIGH\n", GENERIC),
            ("a.cfg", "ssl_use_adh=1\nssl_cipher_list=ALL:!MD5\n", "NRPE"),
            ("dovecot.conf", "ssl_cipher_list = HIGH\n", "Dovecot"),
            (
                "a.conf",
                "ssl_cert = </etc/a.pem\nssl_cipher_list = HIGH\n",
                "Dovecot",
            ),
            ("a.conf", "ssl_cipher_list = HIGH\n", GENERIC),
            ("a.conf", "ssl_protocols = !SSLv3\n", GENERIC),
            (
                "conf.d/a.cnf",
                "[mysqld]\nssl_cipher = HIGH\n",
                "MySQL or MariaDB",
            ),
            (
                "a.cnf",
                "[client]\nssl-ca = /a.pem\nssl-cipher = HIGH\n",
                "MySQL or MariaDB",
            ),
            ("a.conf", "tls_version = TLSv1.2\n", GENERIC),
            (
                "a.conf",
                "[a]\naccept = 443\nconnect = 80\nsslVersion = TLSv1\n",
                "stunnel",
            ),
            ("a.conf", "sslVersion = TLSv1\nciphers = HIGH\n", GENERIC),
            ("a.yml", "tls:\n  minVersion: VersionTLS12\n", "Traefik"),
            ("a.yml", "tls:\n  minVersion: TLSv1.2\n", GENERIC),
        ] {
            assert_eq!(product(name, text), expected, "{name}: {text}");
        }
    }

    #[test]
    fn caddy_envoy_traefik_and_go_flags() {
        let caddy = scan(
            "Caddyfile",
            "example.com {\n  tls {\n    protocols tls1.2 tls1.3\n    ciphers TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384\n    curves x25519mlkem768 x25519\n  }\n}\n",
        );
        let p = protocols(&caddy);
        assert_eq!(p.len(), 2);
        assert_eq!(p[0].properties["tls.product"], "Caddy");
        assert_eq!(protocol_of(p[0]).cipher_suites.len(), 1);
        let envoy = scan(
            "envoy.yaml",
            "common_tls_context:\n  tls_params:\n    tls_minimum_protocol_version: TLSv1_2\n    cipher_suites:\n    - \"[ECDHE-ECDSA-AES128-GCM-SHA256|ECDHE-ECDSA-CHACHA20-POLY1305]\"\n    - ECDHE-RSA-AES256-GCM-SHA384\n    ecdh_curves:\n    - X25519\n    - P-256\n",
        );
        let p = protocols(&envoy);
        assert_eq!(p.len(), 2);
        assert_eq!(p[0].properties["tls.product"], "Envoy");
        assert_eq!(protocol_of(p[0]).cipher_suites.len(), 3);
        let traefik = scan(
            "dynamic.yml",
            "tls:\n  options:\n    default:\n      minVersion: VersionTLS12\n      cipherSuites:\n        - TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384\n      curvePreferences:\n        - CurveP521\n        - X25519MLKEM768\n",
        );
        let p = protocols(&traefik);
        assert_eq!(p[0].properties["tls.product"], "Traefik");
        assert_eq!(protocol_of(p[0]).cipher_suites.len(), 1);
        let json = scan(
            "caddy.json",
            "{\n  \"tls_connection_policies\": [\n    {\n      \"protocol_min\": \"tls1.3\",\n      \"curves\": [\n        \"x25519\",\n        \"secp256r1\"\n      ]\n    }\n  ]\n}\n",
        );
        let p = protocols(&json);
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].properties["tls.product"], "Caddy");
        assert_eq!(protocol_of(p[0]).related.len(), 2);
        let flags = scan(
            "kube-apiserver.yaml",
            "    - --tls-min-version=VersionTLS12\n    - --tls-cipher-suites=TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,TLS_RSA_WITH_AES_128_CBC_SHA\n",
        );
        let p = protocols(&flags);
        assert_eq!(p[0].properties["tls.product"], "Go server");
        assert_eq!(protocol_of(p[0]).cipher_suites.len(), 2);
    }

    #[test]
    fn java_disabled_list() {
        let found = scan(
            "java.security",
            "jdk.tls.disabledAlgorithms=SSLv3, TLSv1.1, DES, \\\n    MD5withRSA, DH keySize < 1024, anon, NULL\n",
        );
        let p = protocols(&found);
        // TLS 1.0 is not in the list: it stays enabled.
        assert!(p.iter().any(|a| a.name.starts_with("TLS 1.0")));
        assert!(!p.iter().any(|a| a.name.starts_with("TLS 1.1")));
        assert_eq!(
            p[0].properties["java.tls.notDisabled"],
            "TLSv1, RC4, 3DES_EDE_CBC"
        );
    }

    #[test]
    fn lighttpd_and_generic_words_alone() {
        let found = scan(
            "lighttpd.conf",
            "ssl.openssl.ssl-conf-cmd = (\"MinProtocol\" => \"TLSv1.2\", \"CipherString\" => \"EECDH+AESGCM:!aNULL\")\nssl.use-sslv3 = \"enable\"\n",
        );
        let p = protocols(&found);
        assert!(p.iter().any(|a| a.name.starts_with("SSL 3.0")));
        assert!(names(&found).contains(&"ECDHE".to_string()));
        // A common word on its own is not a TLS setting.
        assert!(scan(
            "notes.conf",
            "curves = bezier\nbind 0.0.0.0\ngroups = wheel\nssl on\n"
        )
        .is_empty());
        assert!(scan(
            "data.json",
            "{\n\"curves\": [\"smooth\"],\n\"cipher_suites\": [\"none\"]\n}\n"
        )
        .is_empty());
    }

    #[test]
    fn stunnel_versions_ciphers_suites_and_curves_by_service() {
        let found = scan(
            "stunnel.conf",
            "; services\nsetuid = stunnel\n\n[https]\naccept = 443\nconnect = 127.0.0.1:8080\nsslVersionMin = TLSv1\n\
             sslVersionMax = TLSv1.2\nciphers = ECDHE-RSA-AES256-GCM-SHA384:DES-CBC3-SHA\ncurves = X25519:prime256v1\n\n\
             [imaps]\naccept = 993\nconnect = 143\nsslVersion = TLSv1.3\nciphersuites = TLS_AES_256_GCM_SHA384\n",
        );
        let p = protocols(&found);
        // The first service: TLS 1.0 to 1.2. The second: TLS 1.3.
        assert_eq!(p.len(), 4);
        assert!(p.iter().all(|a| a.properties["tls.product"] == "stunnel"));
        let old = p.iter().find(|a| a.name.starts_with("TLS 1.0")).unwrap();
        assert_eq!(old.properties["protocol.weakVersion"], "TLS 1.0 is enabled");
        assert_eq!(old.properties["tls.context"], "[https], line 4");
        // The cipher list and the curves of the service are read, and the
        // entry does not say that the file leaves them open.
        assert_eq!(
            old.properties["tls.cipherList"],
            "ECDHE-RSA-AES256-GCM-SHA384:DES-CBC3-SHA"
        );
        assert_eq!(
            old.properties["tls.cipherSuites.source"],
            "named in this file"
        );
        assert_eq!(old.properties["tls.groups"], "X25519:prime256v1");
        assert!(!old.properties.contains_key("tls.keyExchange.default"));
        let new = p.iter().find(|a| a.name.starts_with("TLS 1.3")).unwrap();
        assert_eq!(
            new.properties["tls.cipherSuites13"],
            "TLS_AES_256_GCM_SHA384"
        );
        assert_eq!(new.properties["tls.context"], "[imaps], line 12");
        let all = names(&found);
        assert!(all.iter().any(|n| n.starts_with("3DES")), "{all:?}");
        assert!(all.contains(&"AES-256-GCM".to_string()), "{all:?}");
        // The same short names in a file that is no configuration of
        // stunnel stay what they were: no setting on their own.
        assert!(scan("app.ini", "ciphers = fast\ncurves = bezier\n").is_empty());
    }

    #[test]
    fn openvpn_unknown_auth_is_kept_for_review() {
        let found = scan(
            "client.ovpn",
            "client\ndev tun\ndata-ciphers AES-256-CBC\nauth CUSTOM-HMAC\n",
        );
        let p = protocols(&found);
        assert_eq!(p[0].properties["openvpn.auth"], "CUSTOM-HMAC");
        assert_eq!(p[0].properties["openvpn.auth.notRecognised"], "CUSTOM-HMAC");
        assert!(rules(found).contains(&"review/not-identified"));
        assert!(scan("app.conf", "auth CUSTOM-HMAC\n").is_empty());
    }

    #[test]
    fn the_hash_of_a_tunnel_without_a_cipher_is_reported() {
        // "If an AEAD cipher mode (e.g. GCM) is chosen then the specified --auth
        // algorithm is ignored for the data channel [...] alg still specifies
        // the digest used for tls-auth" (openvpn(8)).
        for (lines, uses) in [
            ("cipher AES-256-GCM\n", false),
            ("data-ciphers AES-256-GCM:?CHACHA20-POLY1305\n", false),
            ("cipher AES-256-GCM\ntls-crypt tc.key\n", false),
            ("ncp-disable\ncipher AES-256-GCM\n", false),
            ("cipher AES-256-GCM\ntls-auth ta.key 1\n", true),
            // Another file can hold `tls-auth`; a comment takes none in.
            ("cipher AES-256-GCM\nconfig more.conf\n", true),
            ("cipher AES-256-GCM\n\tconfig \"more.conf\"\n", true),
            ("cipher AES-256-GCM\n#config more.conf\n", false),
            ("cipher AES-256-GCM\nconfig\n", false),
            ("cipher AES-256-GCM\n<tls-auth>\nx\n</tls-auth>\n", true),
            ("cipher AES-256-CBC\n", true),
            ("data-ciphers AES-256-GCM:AES-256-CBC\n", true),
            ("data-ciphers DEFAULT\n", true),
            ("", true),
        ] {
            let text = format!("client\ndev tun\n{lines}auth SHA1\n");
            let found = scan("a.ovpn", &text);
            let entry = &protocols(&found)[0].properties;
            assert_eq!(entry.contains_key("openvpn.auth"), uses, "{lines}");
            let hash = found.assets.iter().any(|a| a.name == "HMAC-SHA-1");
            assert_eq!(hash, uses, "{lines}");
            let left = entry.get("tls.setting.notInEffect");
            let said = left.is_some_and(|said| said.contains("(auth SHA1): the ciphers of"));
            assert_eq!(said, !uses, "{lines}: {left:?}");
        }
        let named = "client\ndev tun\nremote vpn.example.test 1194\nca ca.crt\nauth SHA1\n";
        let found = scan("client.ovpn", named);
        let p = protocols(&found);
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].properties["tls.product"], "OpenVPN");
        assert_eq!(p[0].properties["openvpn.auth"], "SHA1");
        assert!(p[0].properties["openvpn.dataCiphers"].starts_with("not set"));
        assert!(names(&found).contains(&"HMAC-SHA-1".to_string()));
        for (name, text) in [
            ("client.ovpn", named.replace("SHA1", "none")),
            (
                "etc/openvpn/office.conf",
                "dev\ttap0\nauth none\n".to_string(),
            ),
        ] {
            let found = scan(name, &text);
            assert_eq!(
                protocols(&found)[0].properties["openvpn.auth"],
                "none",
                "{name}"
            );
        }
        // The word in a file of another program, and one that is commented out.
        for (name, text) in [
            ("app.conf", "dev true\nauth none\n"),
            ("client.ovpn", "client\ndev tun\n# auth none\n"),
        ] {
            assert!(scan(name, text).is_empty(), "{name}");
        }
    }

    #[test]
    fn openvpn_control_and_data_channel() {
        let found = scan(
            "server.conf",
            "port 1194\nproto udp\ndev tun\ntls-version-min 1.2\ntls-cipher TLS-ECDHE-RSA-WITH-AES-256-GCM-SHA384\ntls-groups X25519MLKEM768:X25519\ndata-ciphers AES-256-GCM:AES-128-GCM:BF-CBC\nauth SHA1\n",
        );
        let p = protocols(&found);
        assert_eq!(p.len(), 2);
        assert_eq!(p[0].properties["tls.product"], "OpenVPN");
        assert_eq!(
            p[0].properties["openvpn.dataCiphers"],
            "AES-256-GCM:AES-128-GCM:BF-CBC"
        );
        assert_eq!(p[0].properties["openvpn.auth"], "SHA1");
        let all = names(&found);
        assert!(all.contains(&"Blowfish-CBC".to_string()), "{all:?}");
        assert!(all.contains(&"HMAC-SHA-1".to_string()));
        let r = rules(found);
        assert!(r.contains(&"quantum/classical-fallback"), "{r:?}");
        // An old configuration with one cipher line and nothing else.
        let old = scan(
            "client.ovpn",
            "client\nremote vpn.example.test 1194\ncipher BF-CBC\n",
        );
        let p = protocols(&old);
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].name, "TLS settings: OpenVPN, client.ovpn");
        let none = scan("x.ovpn", "cipher none\n");
        assert!(protocols(&none)[0]
            .properties
            .contains_key("protocol.noEncryption"));
        // The word in other files is not a cipher setting.
        assert!(scan("notes.conf", "cipher strong\nauth required\n").is_empty());
    }

    #[test]
    fn a_document_is_a_mention() {
        let found = scan("README.md", "    ssl_protocols TLSv1 TLSv1.2;\n");
        assert!(found.assets.iter().all(|a| a.basis == Basis::Mentioned));
        assert_eq!(protocols(&found).len(), 2);
    }

    fn rules(found: Found) -> Vec<&'static str> {
        let mut inv = crate::model::Inventory::new(100);
        inv.absorb(found);
        inv.finish();
        crate::assess::assess(&mut inv);
        inv.findings.iter().map(|f| f.rule).collect()
    }

    #[test]
    fn settings_that_encrypt_nothing_have_no_recording_to_decrypt() {
        const HARVEST: &str = "quantum/harvest-now-decrypt-later";
        let tls12 = |list: &str| format!("ssl_protocols TLSv1.2;\nssl_ecdh_curve X25519;\n{list}");
        let tls13 = |list: &str| {
            format!(
                "ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519;\n\
                 ssl_conf_command Ciphersuites {list};\n"
            )
        };
        let sha1 = "lifecycle/hash-function-ends";
        for (text, expected) in [
            (
                tls12("ssl_ciphers NULL-SHA;\n"),
                vec![sha1, "quantum/tls13-left-out", "weak/no-encryption"],
            ),
            // The certificate still signs.
            (
                tls12("ssl_ciphers NULL-SHA:ECDHE-RSA-NULL-SHA;\n"),
                vec![
                    sha1,
                    "quantum/signature",
                    "quantum/tls13-left-out",
                    "weak/no-encryption",
                ],
            ),
            (
                // AECDH-NULL-SHA is one of them.
                "ssl_protocols TLSv1.2;\nssl_ciphers eNULL;\n".to_string(),
                vec![
                    "quantum/tls13-left-out",
                    "weak/no-authentication",
                    "weak/no-encryption",
                ],
            ),
            (tls13("TLS_SHA256_SHA256"), vec!["weak/no-encryption"]),
            // Without a list of versions TLS 1.3 may be allowed, which never
            // uses the exchange of this suite.
            (
                "ssl_ciphers NULL-SHA;\n".to_string(),
                vec![sha1, "review/key-exchange-by-default", "weak/no-encryption"],
            ),
        ] {
            let mut found = rules(scan("a.conf", &text));
            found.sort_unstable();
            assert_eq!(found, expected, "{text}");
        }
        // Something can be encrypted, or that is not known.
        for text in [
            tls12("ssl_ciphers NULL-SHA:AES128-SHA;\n"),
            tls12("ssl_ciphers AES128-SHA:NULL-SHA;\n"),
            tls12("ssl_ciphers HIGH:NULL-SHA;\n"),
            tls12("ssl_ciphers HIGH:eNULL;\n"),
            tls12("ssl_ciphers NULL-SHA:FILLER-NOT-A-SUITE;\n"),
            tls13("TLS_SHA256_SHA256:TLS_AES_128_GCM_SHA256"),
            // No list of versions: TLS 1.3 may be allowed, with its own suites.
            "ssl_ecdh_curve X25519;\nssl_ciphers NULL-SHA;\n".to_string(),
        ] {
            let found = rules(scan("a.conf", &text));
            assert!(found.contains(&HARVEST), "{text}: {found:?}");
        }
        // The entry of TLS 1.3 has suites of its own, which encrypt.
        let both = scan(
            "a.conf",
            "ssl_protocols TLSv1.2 TLSv1.3;\nssl_ecdh_curve X25519;\nssl_ciphers NULL-SHA;\n",
        );
        let mut inv = crate::model::Inventory::new(100);
        inv.absorb(both);
        inv.finish();
        crate::assess::assess(&mut inv);
        let harvest: Vec<&str> = inv
            .findings
            .iter()
            .filter(|f| f.rule == HARVEST)
            .filter_map(|f| Some(inv.get(&f.asset)?.name.as_str()))
            .collect();
        assert_eq!(harvest, ["TLS 1.3 settings: nginx, a.conf"]);
        // Commented out: no list.
        let off = rules(scan("a.conf", &tls12("# ssl_ciphers NULL-SHA;\n")));
        assert!(off.contains(&HARVEST) && !off.contains(&"weak/no-encryption"));
    }

    /// Each answer is the one of `openssl ciphers` (3.0) at level 0.
    #[test]
    fn what_a_list_takes_out_is_gone_and_what_it_adds_again_is_there() {
        const NULL: &str = "TLS_ECDHE_RSA_WITH_NULL_SHA";
        const AES: &str = "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA";
        const HARVEST: &str = "quantum/harvest-now-decrypt-later";
        let (null, aes) = ("ECDHE-RSA-NULL-SHA", "ECDHE-RSA-AES128-SHA");
        for (list, suites, open, harvest) in [
            (format!("{aes}:{null}"), vec![AES, NULL], true, true),
            (format!("{aes}:{null}:-{null}"), vec![AES], false, true),
            (format!("{aes}:{null}:-eNULL"), vec![AES], false, true),
            (format!("{null}:-eNULL:{null}"), vec![NULL], true, false),
            (
                format!("{null}:!eNULL:{aes}:{null}"),
                vec![AES],
                false,
                true,
            ),
            // The one that encrypts is taken out.
            (format!("{aes}:{null}:!AES128"), vec![NULL], true, false),
            (format!("{aes}:{null}:-AES"), vec![NULL], true, false),
            (format!("{aes}:{null}:!{aes}"), vec![NULL], true, false),
            (format!("-AES:{aes}:{null}"), vec![AES, NULL], true, true),
            (
                format!("{aes}:{null}:!AES256:!AESGCM:!MD5"),
                vec![AES, NULL],
                true,
                true,
            ),
            (format!("eNULL:-eNULL:{aes}"), vec![AES], false, true),
            (
                format!("COMPLEMENTOFALL:-NULL:{aes}"),
                vec![AES],
                false,
                true,
            ),
            (format!("{aes}:-eNULL:eNULL"), vec![AES], true, true),
        ] {
            let text = format!("ssl_protocols TLSv1.2;\nssl_ciphers {list};\n");
            let found = scan("a.conf", &text);
            let entry = protocols(&found)[0];
            let AssetKind::Protocol(protocol) = &entry.kind else {
                panic!("a protocol");
            };
            let have: Vec<&str> = protocol
                .cipher_suites
                .iter()
                .filter_map(|suite| suite.name.as_deref())
                .collect();
            assert_eq!(have, suites, "{list}");
            assert_eq!(
                entry.properties.contains_key("tls.permits.null"),
                open,
                "{list}"
            );
            let rules = rules(found);
            assert_eq!(rules.contains(&"weak/no-encryption"), open, "{list}");
            assert_eq!(rules.contains(&HARVEST), harvest, "{list}");
        }
        // A suite of TLS 1.3 that does not encrypt says nothing of TLS 1.2.
        let both = scan(
            "a.conf",
            &format!(
                "ssl_protocols TLSv1.2 TLSv1.3;\nssl_ciphers {aes};\n\
                 ssl_conf_command Ciphersuites TLS_SHA384_SHA384;\n"
            ),
        );
        let open: Vec<&str> = protocols(&both)
            .into_iter()
            .filter(|entry| entry.properties.contains_key("tls.permits.null"))
            .map(|entry| entry.name.as_str())
            .collect();
        assert_eq!(open, ["TLS 1.3 settings: nginx, a.conf"]);
        // A class takes out what it has and nothing beside it.
        let all = "AES128-SHA:AES128-SHA256:AES128-GCM-SHA256:AES128-CCM8:AES128-CCM:AES256-SHA:\
                   NULL-MD5:ECDHE-RSA-CHACHA20-POLY1305:CAMELLIA128-SHA";
        for (word, gone) in [
            ("AES128", &[0, 1, 2, 3, 4][..]),
            ("AES", &[0, 1, 2, 3, 4, 5]),
            ("AES256", &[5]),
            ("AESGCM", &[2]),
            ("AESCCM", &[3, 4]),
            ("AESCCM8", &[3]),
            ("CHACHA20", &[7]),
            ("CAMELLIA", &[8]),
            ("CAMELLIA256", &[]),
            ("MD5", &[6]),
            ("SHA1", &[0, 5, 8]),
        ] {
            for sign in ['!', '-'] {
                let mut ciphers = Ciphers::default();
                ciphers.read_string(1, &format!("{all}:{sign}{word}"));
                ciphers.settle();
                let left: Vec<&str> = ciphers.suites.iter().map(|s| s.written.as_str()).collect();
                let names = all.split(':').enumerate();
                let expected: Vec<&str> = names
                    .filter(|(n, _)| !gone.contains(n))
                    .map(|(_, name)| name)
                    .collect();
                assert_eq!(left, expected, "{sign}{word}");
            }
        }
    }

    #[test]
    fn the_key_exchange_decides_the_quantum_finding() {
        // Classical groups only: a recorded session can be decrypted later.
        let r = rules(scan(
            "a.conf",
            "ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519:prime256v1;\n",
        ));
        assert_eq!(r, vec!["quantum/harvest-now-decrypt-later"]);
        // A hybrid with a classical group beside it.
        let r = rules(scan(
            "a.conf",
            "ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:X25519;\n",
        ));
        assert_eq!(r, vec!["quantum/classical-fallback"]);
        // The hybrid alone.
        let r = rules(scan(
            "a.conf",
            "ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768;\n",
        ));
        assert_eq!(r, vec!["quantum/post-quantum"]);
        // No groups in the file: the TLS library decides.
        let r = rules(scan("a.conf", "ssl_protocols TLSv1.3;\n"));
        assert_eq!(r, vec!["review/key-exchange-by-default"]);
        // TLS 1.2 with keywords only: no post-quantum key exchange exists.
        // The list of versions leaves out TLS 1.3, which is said beside it.
        let r = rules(scan(
            "a.conf",
            "ssl_protocols TLSv1.2;\nssl_ciphers HIGH:!aNULL;\n",
        ));
        assert_eq!(
            r,
            vec![
                "quantum/no-post-quantum-in-protocol-version",
                "quantum/tls13-left-out"
            ]
        );
        // TLS 1.2 with a named ECDHE suite.
        let r = rules(scan(
            "a.conf",
            "ssl_protocols TLSv1.2;\nssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384;\n",
        ));
        // The key exchange, and the signature that authenticates it.
        assert_eq!(
            r,
            vec![
                "quantum/harvest-now-decrypt-later",
                "quantum/tls13-left-out",
                "quantum/signature"
            ]
        );
    }

    #[test]
    fn what_a_cipher_list_permits_becomes_findings() {
        let r = rules(scan(
            "a.conf",
            "ssl_protocols TLSv1;\nssl_ciphers ALL:eNULL:EXPORT:RC4;\n",
        ));
        for rule in [
            "weak/protocol-version",
            "weak/no-encryption",
            "weak/export-cipher",
            "weak/no-authentication",
            "weak/cipher-list-selector",
        ] {
            assert!(r.contains(&rule), "{rule} is missing from {r:?}");
        }
        let r = rules(scan(
            "java.security",
            "jdk.tls.disabledAlgorithms=SSLv3, TLSv1, TLSv1.1\n",
        ));
        assert!(r.contains(&"weak/java-disabled-algorithms"), "{r:?}");
        assert!(!r.contains(&"weak/protocol-version"), "{r:?}");
    }

    /// Keys of 40 and of 56 bits weigh the same, by the name of a suite and by
    /// the word for all of them. RFC 4346, appendix A.5: the suites with
    /// `EXPORT_WITH_RC4_40` and `EXPORT_WITH_DES40`.
    #[test]
    fn export_suites_weigh_as_much_as_their_keys() {
        use crate::model::Severity::Critical;
        for (list, expected) in [
            ("EXP-RC4-MD5:AES128-SHA", vec![Critical, Critical]),
            ("EXP1024-RC4-SHA:AES128-SHA", vec![Critical, Critical]),
            // The word alone names no cipher, so there is no size to judge.
            ("AES128-SHA:EXPORT", vec![Critical]),
            ("AES128-SHA:!EXPORT", vec![]),
            ("EXP-RC4-MD5:!EXP-RC4-MD5:AES128-SHA", vec![]),
            ("RC4-MD5:AES128-SHA", vec![]),
        ] {
            let text = format!("ssl_protocols TLSv1.2;\nssl_ciphers {list};\n");
            let mut inv = crate::model::Inventory::new(100);
            inv.absorb(scan("a.conf", &text));
            inv.finish();
            crate::assess::assess(&mut inv);
            let of = |rule: &&crate::model::Finding| {
                matches!(rule.rule, "weak/export-cipher" | "weak/key-size")
            };
            let found: Vec<_> = inv.findings.iter().filter(of).map(|f| f.severity).collect();
            assert_eq!(found, expected, "{list}");
        }
    }

    #[test]
    fn binary_and_unrelated_text_give_nothing() {
        assert!(scan("a.bin", "\u{0}\u{1}ssl_protocols TLSv1;").is_empty());
        assert!(scan("a.conf", "worker_processes 4;\n").is_empty());
        assert!(scan("a.conf", "# ssl_protocols TLSv1;\n").is_empty());
    }

    #[test]
    fn an_anonymous_suite_that_does_not_encrypt_is_said_twice_as_in_a_document() {
        // Name in the cipher list, then what it permits: no encryption, no
        // authentication of the server (and which suite says so).
        let rows: [(&str, Option<&str>, Option<&str>); 6] = [
            (
                "AECDH-NULL-SHA",
                Some("TLS_ECDH_anon_WITH_NULL_SHA"),
                Some("TLS_ECDH_anon_WITH_NULL_SHA"),
            ),
            (
                "TLS_NULL_WITH_NULL_NULL",
                Some("TLS_NULL_WITH_NULL_NULL"),
                Some("TLS_NULL_WITH_NULL_NULL"),
            ),
            // Unchanged: an anonymous suite that encrypts, a NULL suite that
            // authenticates the server.
            (
                "ADH-AES128-SHA",
                None,
                Some("TLS_DH_anon_WITH_AES_128_CBC_SHA"),
            ),
            ("NULL-SHA", Some("TLS_RSA_WITH_NULL_SHA"), None),
            // Hostile: the anonymous NULL suite after a NULL suite that
            // authenticates, and beside a word that kills it: "openssl
            // ciphers -v HIGH:!aNULL:AECDH-NULL-SHA" does not list it.
            (
                "NULL-SHA:AECDH-NULL-SHA",
                Some("TLS_RSA_WITH_NULL_SHA"),
                Some("TLS_ECDH_anon_WITH_NULL_SHA"),
            ),
            ("HIGH:!aNULL:AECDH-NULL-SHA", None, None),
        ];
        for (list, null, anonymous) in rows {
            let found = scan(
                "nginx.conf",
                &format!("ssl_protocols TLSv1.2;\nssl_ciphers {list};\n"),
            );
            let p = protocols(&found);
            let v12 = p.iter().find(|a| a.name.starts_with("TLS 1.2")).unwrap();
            let said = |key: &str| v12.properties.get(key).cloned();
            assert_eq!(
                said("tls.permits.null"),
                null.map(|n| format!("names the suite {n}")),
                "{list}"
            );
            assert_eq!(
                said("tls.permits.anonymous"),
                anonymous.map(|n| format!("names the suite {n}")),
                "{list}"
            );
        }
    }

    #[test]
    fn a_name_the_suite_reader_does_not_read_is_said_in_a_file_with_what_its_words_give() {
        let found = scan(
            "nginx.conf",
            "server {\n  ssl_ciphers TLS_RSA_WITH_AES_128_CBC_SHA_FOO:RSA-AES128-SHA:\
             TLS_ECDH_anon_WITH_NULL:DES-MD5:HIGH;\n}\n",
        );
        let all = protocols(&found);
        let protocol = all.first().unwrap();
        let suites = &protocol_of(protocol).cipher_suites;
        let spec_of = |reference: &String| {
            found
                .assets
                .iter()
                .find(|a| &a.bom_ref == reference)
                .and_then(|a| match &a.kind {
                    AssetKind::Algorithm(algorithm) => Some(algorithm.spec.clone()),
                    _ => None,
                })
        };
        let specs = |name: &str| -> Vec<AlgorithmSpec> {
            suites
                .iter()
                .find(|s| s.name.as_deref() == Some(name))
                .map(|s| s.algorithms.iter().filter_map(spec_of).collect())
                .unwrap_or_default()
        };
        // Each name is a suite of the list, none a selector: the reader asks
        // the one suite reader, as a document does.
        assert_eq!(
            protocol
                .properties
                .get("tls.cipherList.selectors")
                .map(String::as_str),
            Some("HIGH")
        );
        // Read in full: the word RSA in the place of the key exchange.
        let rsa: Vec<String> = specs("RSA-AES128-SHA")
            .iter()
            .map(AlgorithmSpec::name)
            .collect();
        assert!(rsa.contains(&"AES-128-CBC".to_string()), "{rsa:?}");
        assert!(rsa.contains(&"HMAC-SHA-1".to_string()), "{rsa:?}");
        assert_eq!(
            tls_names::suite("RSA-AES128-SHA").is_some(),
            matches!(
                tls_names::suite_name("RSA-AES128-SHA"),
                Some(tls_names::SuiteName::Read(..))
            )
        );
        // Not read: one entry that is no one algorithm, with what its runs of
        // neighbours give (also a name written the OpenSSL way that is no
        // suite at all), never passed over.
        for name in [
            "TLS_RSA_WITH_AES_128_CBC_SHA_FOO",
            "TLS_ECDH_anon_WITH_NULL",
            "DES-MD5",
        ] {
            let got = specs(name);
            assert_eq!(got.len(), 1, "{name}");
            let entry = got.first().unwrap();
            assert_eq!(entry.family, crate::model::Family::Unknown, "{name}");
            assert!(entry.pieces.is_some(), "{name}");
        }
        // What the words of a name that is not read say in their place.
        for key in ["tls.permits.anonymous", "tls.permits.null"] {
            assert_eq!(
                protocol.properties.get(key).map(String::as_str),
                Some("names the suite TLS_ECDH_anon_WITH_NULL"),
                "{key}"
            );
        }
    }

    #[test]
    fn the_signature_schemes_of_a_system_wide_openssl_policy_are_read() {
        // As Fedora writes them: a name behind `?` may be unknown to the
        // library that reads the file.
        let found = scan(
            "opensslcnf.txt",
            "MinProtocol = TLSv1.2\nSignatureAlgorithms = ?mldsa44:?mldsa65:?mldsa87:ECDSA+SHA256:?no-such\n",
        );
        let names: Vec<&str> = found.assets.iter().map(|a| a.name.as_str()).collect();
        for name in ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] {
            assert!(names.contains(&name), "{names:?}");
        }
        let settings = found
            .assets
            .iter()
            .find(|a| a.name.starts_with("TLS"))
            .unwrap();
        assert_eq!(
            settings.properties["tls.signatureSchemes.notRecognised"],
            "no-such"
        );
    }

    #[test]
    fn the_scopes_of_a_crypto_policy_are_no_openvpn_settings() {
        let found = scan(
            "current.pol",
            "cipher = AES-256-GCM\ncipher@gnutls = AES-256-GCM AES-256-CCM\nmac@krb5 = HMAC-SHA1\n",
        );
        assert!(found.assets.is_empty(), "{:?}", found.assets);
        // The setting itself still is one.
        assert!(!scan("a.ovpn", "client\ncipher AES-256-GCM\nauth SHA256\n")
            .assets
            .is_empty());
    }

    #[test]
    fn a_list_in_program_code_gives_its_names_without_their_path() {
        let found = scan(
            "test.rs",
            "let hello = Hello {\n    cipher_suites: vec![CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA, CipherSuite::TLS_AES_128_GCM_SHA256],\n};\n",
        );
        for asset in &found.assets {
            assert!(
                !asset
                    .properties
                    .contains_key("tls.cipherSuites.notRecognised"),
                "{:?}",
                asset.properties
            );
        }
        assert!(found.assets.iter().any(|a| a.name == "AES-128-CBC"));
    }

    #[test]
    fn a_sentence_about_a_cipher_is_no_openvpn_setting() {
        for text in [
            "cipher before outputting it. If none of these options is\ngiven\n",
            "Cipher Enable Flags: None\nSSL\n",
            "cipher AES-256-CBC is what the older ones use\n",
        ] {
            assert!(scan("manual.1", text).assets.is_empty(), "{text}");
        }
        for (text, ciphers) in [
            ("client\ncipher none\n", "none"),
            ("client\ncipher \"AES-256-CBC\"\n", "AES-256-CBC"),
            ("client\ncipher AES-256-CBC # old\n", "AES-256-CBC"),
            (
                "client\ndata-ciphers AES-256-GCM:AES-128-GCM\n",
                "AES-256-GCM:AES-128-GCM",
            ),
        ] {
            let found = scan("a.ovpn", text);
            let settings = found.assets.iter().find(|a| a.name.contains("OpenVPN"));
            assert_eq!(
                settings.unwrap().properties["openvpn.dataCiphers"],
                ciphers,
                "{text}"
            );
        }
    }

    #[test]
    fn the_configuration_in_a_go_program_is_not_called_traefik() {
        let text = "conf := &tls.Config{\n\tMinVersion: tls.VersionTLS12,\n\tCurvePreferences: []tls.CurveID{tls.X25519},\n}\n";
        assert_eq!(Version::parse("tls.VersionTLS12"), Some(Version::Tls12));
        assert_eq!(Version::parse("a b.VersionTLS12"), None);
        assert_eq!(Version::parse(".VersionTLS12"), None);
        // The fields of a program of Go, also where it stands in another file.
        for file in ["server.go", "server.go.tmpl", "main.py", "config-map.yml"] {
            let found = scan(file, text);
            assert_eq!(products(&found).len(), 1, "{file}");
            assert_eq!(products(&found)[0].0, GO_CODE, "{file}");
        }
        // Traefik has the same names, and no package in front of a value.
        for text in [
            "tls:\n  options:\n    default:\n      minVersion: VersionTLS12\n      cipherSuites:\n        - TLS_RSA_WITH_3DES_EDE_CBC_SHA\n",
            "[tls.options]\n  [tls.options.default]\n    minVersion = \"VersionTLS12\"\n    cipherSuites = [\"TLS_RSA_WITH_3DES_EDE_CBC_SHA\"]\n",
        ] {
            let found = scan("dynamic.yml", text);
            assert_eq!(products(&found).len(), 1, "{text}");
            assert_eq!(products(&found)[0].0, TRAEFIK, "{text}");
            assert!(rules(found).contains(&"weak/triple-des"), "{text}");
        }
    }

    /// A line in a block of the configuration of a Go program, one behind it,
    /// and one beside a configuration that stands in a block of something else.
    #[test]
    fn the_blocks_around_a_line_say_whether_it_is_of_a_go_program() {
        let text =
            "conf := &tls.Config{\n\tGetConfigForClient: func(h) {\n\t\tx := other{\n\t\t}\n\
                    \t\tMinVersion: tls.VersionTLS11,\n\t},\n\tMinVersion: tls.VersionTLS12,\n}\n\
                    other {\n\tminVersion: VersionTLS13\n}\nserver {\n\tc := &tls.Config{\n\
                    \t\tMinVersion: tls.VersionTLS10,\n\t}\n\tminVersion: VersionTLS12\n}\n";
        let found = scan("main.py", text);
        let products = products(&found);
        let of_line: BTreeSet<(u32, &str)> = products
            .iter()
            .map(|(product, _, line)| (*line, product.as_str()))
            .collect();
        let want = [
            (5, GO_CODE),
            (7, GO_CODE),
            (10, TRAEFIK),
            (14, GO_CODE),
            (16, TRAEFIK),
        ];
        assert_eq!(of_line, BTreeSet::from(want));
    }

    /// What is kept about the open blocks is what a walk over them gives.
    #[test]
    fn the_open_blocks_know_a_configuration_of_go() {
        let mut blocks = Blocks::default();
        // An order that comes back to every depth, with each kind of block.
        for step in 0..5_000u32 {
            match (step * step + step / 7) % 11 {
                0..=5 => blocks.push((step, "server".to_string())),
                6 => blocks.push((step, "c := &tls.Config".to_string())),
                7..=9 => blocks.pop(),
                _ if step % 5 == 0 => blocks.clear(),
                _ => {}
            }
            let walked = blocks
                .open
                .iter()
                .any(|(_, name)| name.contains("tls.Config"));
            assert_eq!(blocks.of_go(), walked, "step {step}");
            assert_eq!(blocks.is_empty(), blocks.last().is_none());
        }
    }

    /// The versions, the context and the line of every entry of settings.
    fn entries(found: &Found) -> Vec<(String, String, u32)> {
        protocols(found)
            .iter()
            .map(|a| {
                let of = |key: &str| a.properties.get(key).cloned().unwrap_or_default();
                (
                    of("tls.versions"),
                    of("tls.context"),
                    a.occurrences[0].line.unwrap(),
                )
            })
            .collect()
    }

    #[test]
    fn every_field_of_a_tls_config_is_read_wherever_it_stands() {
        let rest = "CipherSuites: []uint16{tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}, CurvePreferences: []tls.CurveID{tls.X25519}";
        for text in [
            format!("package a\n\nvar c = &tls.Config{{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12, {rest}}}\n"),
            format!("package a\n\nvar c = &http.Server{{TLSConfig: &tls.Config{{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12, {rest}}}}}\n"),
            format!("package a\n\nvar c = &tls.Config{{MinVersion: tls.VersionTLS12, // now\n\tMaxVersion: tls.VersionTLS12, {rest}, ServerName: \"a}}{{,\"}}\n"),
            format!("package a\n\nvar c = []tls.Config{{{{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12, {rest}}}}}\n"),
            format!("package a\n\nvar c = &tls.Config{{\n\tServerName: `a\"}}`, Time: func() time.Time {{ return now(a, '}}') }}, MinVersion: tls.VersionTLS12,\n\tMaxVersion: tls.VersionTLS12, {rest}}}\n"),
        ] {
            let found = scan("server.go", &text);
            let all = entries(&found);
            assert_eq!(all.len(), 1, "{text}: {all:?}");
            assert_eq!(all[0].0, "TLS 1.2", "{text}");
            assert!(names(&found).contains(&"3DES-168-CBC".to_string()), "{text}");
            assert!(names(&found).contains(&"AES-128-GCM".to_string()), "{text}");
            assert!(protocols(&found)[0].name.contains("Go program"), "{text}");
            assert!(!found.partly_read, "{text}");
        }
        // Each keeps its line and its own values: two on one line, and one
        // in a function inside another.
        let text = "a, b := &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS10}, &tls.Config{MinVersion: tls.VersionTLS13}\n\nc := &tls.Config{\n\tMinVersion: tls.VersionTLS12, GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {\n\t\treturn &tls.Config{MinVersion: tls.VersionTLS11, MaxVersion: tls.VersionTLS11}, nil\n\t}, MaxVersion: tls.VersionTLS12,\n}\n";
        let mut all: Vec<(String, u32)> = entries(&scan("server.go", text))
            .into_iter()
            .map(|(versions, _, line)| (versions, line))
            .collect();
        all.sort();
        let want = [
            ("TLS 1.0", 1),
            ("TLS 1.1", 5),
            ("TLS 1.2", 4),
            ("TLS 1.3", 1),
        ];
        assert_eq!(
            all,
            want.map(|(versions, line)| (versions.to_string(), line))
        );
    }

    #[test]
    fn a_tls_config_in_a_comment_or_a_string_is_none_and_one_without_an_end_loses_nothing() {
        for text in [
            "// c := &tls.Config{MinVersion: tls.VersionTLS10}\n",
            "x := 1 // &tls.Config{MinVersion: tls.VersionTLS10}\n",
            "s := \"&tls.Config{MinVersion: tls.VersionTLS10}\"\n",
            "/* &tls.Config{MinVersion: tls.VersionTLS10} */ x := 1\n",
            "c := &tls.Config{ServerName: \"MinVersion: tls.VersionTLS10, \"} // MinVersion: tls.VersionTLS10\n",
        ] {
            let found = scan("server.go", text);
            assert!(protocols(&found).is_empty(), "{text}");
        }
        let text = "c := &tls.Config{\n\tMinVersion: tls.VersionTLS10,\n\tServerName: \"a\",\n";
        assert!(protocols(&scan("server.go", text))[0]
            .name
            .starts_with("TLS 1.0"));
        // A great many without an end: said, and in bounded time.
        let text = format!(
            "c := &tls.Config{{MinVersion: tls.VersionTLS10}}\n{}",
            "&tls.Config{(\n".repeat(20_000)
        );
        let found = scan("server.go", &text);
        assert!(protocols(&found)[0].name.starts_with("TLS 1.0") && found.partly_read);
        // So are the names of the package, a great many on one line.
        let names = "a \"crypto/tls\" ".repeat(200_000);
        let text = format!("c := &tls.Config{{MinVersion: tls.VersionTLS10}}\n{names}\n");
        assert!(protocols(&scan("server.go", &text))[0]
            .name
            .starts_with("TLS 1.0"));
    }

    #[test]
    fn a_site_whose_name_looks_like_a_program_of_go_is_none() {
        let site = "server {\n    ssl_protocols TLSv1.1; # It's old\n}\n";
        for name in ["www.example.go.jp", "example.go.kr", "a.go.conf"] {
            let found = scan(name, site);
            let want = (NGINX.to_string(), "TLS 1.1".to_string(), 2);
            assert_eq!(products(&found), [want], "{name}");
            assert!(found.assets.iter().all(|a| a.basis == Basis::Read));
        }
        for (name, of_go) in [
            ("server.go", true),
            ("SERVER.GO", true),
            ("cmd/server.go.tmpl", true),
            ("server.go.j2", true),
            ("server.tmpl", false),
            ("go.tmpl", false),
            ("go", false),
            ("a.go/server.tmpl", false),
        ] {
            assert_eq!(is_program_of_go(name), of_go, "{name}");
        }
    }

    /// The product, the versions and the line of every entry of settings.
    fn products(found: &Found) -> Vec<(String, String, u32)> {
        let mut all: Vec<(String, String, u32)> = protocols(found)
            .iter()
            .map(|a| {
                (
                    a.properties["tls.product"].clone(),
                    a.properties["tls.versions"].clone(),
                    a.occurrences[0].line.unwrap(),
                )
            })
            .collect();
        all.sort();
        all.dedup();
        all
    }

    #[test]
    fn a_comment_or_a_raw_string_over_several_lines_is_no_code_of_go() {
        let old = "\treturn &tls.Config{\n\t\tMinVersion: tls.VersionTLS10,\n\t\tCipherSuites: []uint16{tls.TLS_RSA_WITH_RC4_128_SHA},\n\t}\n";
        let real = "var a = &tls.Config{\n\tMinVersion: tls.VersionTLS12,\n\tMaxVersion: tls.VersionTLS12,\n}\n";
        for text in [
            format!("package a\n\n/*\n{old}*/\n"),
            format!("package a\n\n/* It's old: {old}*/\n"),
            format!("package a\n\nconst text = `\n{old}`\n"),
            format!("package a\n\nconst text = `{old}` + \"`\"\n"),
            // The fields without the name of the type around them.
            "package a\n\n/*\nMinVersion: tls.VersionTLS10,\nCipherSuites: []uint16{tls.TLS_RSA_WITH_RC4_128_SHA},\nminVersion: tls.VersionTLS10,\n*/\n".to_string(),
            // A comment that does not end goes to the end of the file.
            format!("package a\n\n/* The end is missing\n{old}"),
            format!("package a\r\n\r\n/*\r\n{}*/\r\n", old.replace('\n', "\r\n")),
        ] {
            let found = scan("server.go", &text);
            assert!(found.assets.is_empty(), "{text}: {:?}", names(&found));
            // Only where the end is missing something may be hidden.
            let hides = text.contains("missing");
            assert_eq!(found.partly_read, hides, "{text}");
            // The same with a real one behind it or in front of it: only that.
            let line = u32::try_from(text.lines().count()).unwrap() + 2;
            let found = scan("server.go", &format!("{text}{real}"));
            assert_eq!(found.partly_read, hides, "{text}");
            if hides {
                assert!(found.assets.is_empty(), "{text}");
            } else {
                let want = (GO_CODE.to_string(), "TLS 1.2".to_string(), line);
                assert_eq!(products(&found), [want], "{text}");
                assert!(names(&found).is_empty(), "{text}: {:?}", names(&found));
            }
            let found = scan("server.go", &format!("{real}{text}"));
            let want = (GO_CODE.to_string(), "TLS 1.2".to_string(), 2);
            assert_eq!(products(&found), [want], "{text}");
        }
        // Fields that are commented out beside those that count.
        let text = "package a\n\nvar a = &tls.Config{\n\t/*\n\t\tMinVersion: tls.VersionTLS10,\n\t*/\n\tMinVersion: tls.VersionTLS12,\n\tMaxVersion: tls.VersionTLS12, /* MaxVersion: tls.VersionTLS13,\n\tCipherSuites: []uint16{tls.TLS_RSA_WITH_RC4_128_SHA}, */\n\t/* here */ CurvePreferences: []tls.CurveID{tls.CurveP384},\n}\n";
        let found = scan("server.go", text);
        assert_eq!(
            products(&found),
            [(GO_CODE.to_string(), "TLS 1.2".to_string(), 7)]
        );
        assert_eq!(names(&found), ["ECDHE-P-384"]);
        // Marks in texts and in single characters begin nothing.
        let text = format!("package a\n\nconst (\n\tb = \"/*\"\n\tc = '`'\n\td = '\\''\n\te = \"*/\"\n\tf = `C:\\dir\\`\n)\n\n// It's one with a ` and a /* in it\n{real}");
        assert_eq!(
            products(&scan("server.go", &text)),
            [(GO_CODE.to_string(), "TLS 1.2".to_string(), 13)]
        );
        // The same in the example of a document, with nginx beside it too.
        for front in [
            "Don't use `the old one`:\n\n",
            "```nginx\nssl_protocols TLSv1.3;\n```\n",
        ] {
            let text = format!("{front}```go\n/*\n{old}*/\n{real}```\n\nIt's `done`.\n");
            let found = scan("README.md", &text);
            let of_go: Vec<_> = products(&found)
                .into_iter()
                .filter(|(product, ..)| product == GO_CODE)
                .collect();
            let line = u32::try_from(front.lines().count()).unwrap() + 9;
            assert_eq!(
                of_go,
                [(GO_CODE.to_string(), "TLS 1.2".to_string(), line)],
                "{text}"
            );
        }
    }

    #[test]
    fn the_settings_of_other_programs_in_a_text_of_go_are_told_from_its_own() {
        let text = "package a\n\nconst conf = `\nserver {\n    ssl_protocols TLSv1.1 TLSv1.2;\n    ssl_ciphers DES-CBC3-SHA;\n}\n`\n\nfunc f() *tls.Config {\n\treturn &tls.Config{\n\t\tMinVersion: tls.VersionTLS10,\n\t\tMaxVersion: tls.VersionTLS10,\n\t}\n}\n\n/*\nssl_protocols TLSv1.3;\nssl_ciphers HIGH;\n*/\n\nconst httpd = `SSLProtocol TLSv1.2\nSSLCipherSuite HIGH\n`\n\nfunc g() string {\n\treturn `\ntls:\n  options:\n    default:\n      minVersion: VersionTLS11\n`\n}\n";
        let found = scan("server.go", text);
        let want = [
            (APACHE, "TLS 1.2", 22),
            (GO_CODE, "TLS 1.0", 12),
            (TRAEFIK, "TLS 1.1, TLS 1.2, TLS 1.3", 31),
            (NGINX, "TLS 1.1, TLS 1.2", 5),
            (NGINX, "TLS 1.3", 18),
        ];
        assert_eq!(
            products(&found),
            want.map(|(product, versions, line)| (product.to_string(), versions.to_string(), line))
        );
        assert!(!found.partly_read);
        for asset in protocols(&found) {
            let own = asset.properties["tls.product"] == GO_CODE;
            assert_eq!(is_of_the_code(asset), own, "{}", asset.name);
        }
        let contexts: Vec<String> = entries(&found)
            .into_iter()
            .filter(|(versions, ..)| versions == "TLS 1.2" || versions == "TLS 1.3")
            .map(|(_, context, _)| context)
            .collect();
        assert_eq!(
            contexts,
            [
                "a comment in the program, line 17",
                "a text in the program, line 22"
            ]
        );
        // A bracket too many in one text ends no block of another.
        let text = "package a\n\nconst a = `\n}\n}\n`\nconst b = `\nserver {\nssl_protocols TLSv1.3;\n`\nvar c = &tls.Config{MinVersion: tls.VersionTLS13}\n";
        let all = entries(&scan("server.go", text));
        let mut contexts: Vec<&str> = all.iter().map(|(_, context, _)| context.as_str()).collect();
        contexts.sort_unstable();
        assert_eq!(contexts, ["server, line 8", "var c = &tls.Config, line 11"]);
    }

    #[test]
    fn each_text_of_a_go_program_is_read_as_a_file_of_its_own() {
        let text = "package a\n\nvar c = &tls.Config{\n\tMinVersion: tls.VersionTLS12,\n\tCipherSuites: []uint16{tls.TLS_RSA_WITH_RC4_128_SHA},\n}\n\nconst traefik = `\ntls:\n  options:\n    default:\n      minVersion: VersionTLS12\n    old:\n      minVersion: VersionTLS10\n      maxVersion: VersionTLS11\n`\n\nconst postgres = `\nssl_min_protocol_version = 'TLSv1.1'\nssl_ciphers = 'DES-CBC3-SHA'\n`\n\nconst openvpn = `\ntls-version-min 1.2\ndata-ciphers BF-CBC\n`\n";
        let want = [
            (GO_CODE, "TLS 1.2, TLS 1.3", 4),
            (OPENVPN, "TLS 1.2, TLS 1.3", 24),
            (POSTGRES, "TLS 1.1, TLS 1.2, TLS 1.3", 19),
            (TRAEFIK, "TLS 1.0, TLS 1.1", 14),
            (TRAEFIK, "TLS 1.2, TLS 1.3", 12),
        ]
        .map(|(product, versions, line)| (product.to_string(), versions.to_string(), line));
        // The template of a program is one too.
        for name in ["server.go", "server.go.tmpl"] {
            let found = scan(name, text);
            assert_eq!(products(&found), want, "{name}");
            assert!(!found.partly_read, "{name}");
            let of = |product: &str| -> Vec<&str> {
                let all = found.assets.iter();
                all.filter(|a| matches!(a.kind, AssetKind::Algorithm(_)))
                    .filter(|a| a.occurrences[0].symbol.as_deref() == Some(product))
                    .map(|a| a.name.as_str())
                    .collect()
            };
            assert!(of(GO_CODE).contains(&"RC4-128"), "{name}");
            assert!(of(POSTGRES).contains(&"3DES-168-CBC"), "{name}");
            assert!(of(OPENVPN).contains(&"Blowfish-CBC"), "{name}");
            assert!(of(TRAEFIK).is_empty(), "{name}");
            for asset in protocols(&found) {
                let own = asset.properties["tls.product"] == GO_CODE;
                assert_eq!(is_of_the_code(asset), own, "{name}: {}", asset.name);
            }
        }
        // The suites alone name the program as well.
        let text = "package a\n\nvar c = &tls.Config{\n\tCipherSuites: []uint16{tls.TLS_RSA_WITH_RC4_128_SHA},\n}\n";
        let found = scan("server.go", text);
        assert_eq!(products(&found)[0].0, GO_CODE);
        assert_eq!((products(&found).len(), products(&found)[0].2), (1, 4));
        // The settings of another program in a text that does not end are
        // read, and the file is said to be cut off.
        for text in [
            "package a\n\nconst site = `\nserver {\n    ssl_protocols TLSv1.1;\n",
            "package a\n\n/*\nserver {\n    ssl_protocols TLSv1.1;\n",
        ] {
            let found = scan("server.go", text);
            let want = (NGINX.to_string(), "TLS 1.1".to_string(), 5);
            assert_eq!(products(&found), [want], "{text}");
            assert!(found.partly_read, "{text}");
        }
        // Words in one that does not end hide nothing that is known.
        let text = "package a\n\nvar c = &tls.Config{MinVersion: tls.VersionTLS13}\n\n/* The end\nis missing\n";
        let found = scan("server.go", text);
        assert_eq!(products(&found).len(), 1);
        assert!(!found.partly_read);
    }

    #[test]
    fn a_setting_on_one_line_in_a_text_of_go_without_an_end_is_said() {
        let old = "cfg := &tls.Config{MinVersion: tls.VersionTLS10}";
        let real =
            "var a = &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}\n";
        let only = [(GO_CODE.to_string(), "TLS 1.2".to_string(), 2)];
        for hidden in [
            format!("/*\n{old}\n"),
            format!("const text = `\n{old}\n"),
            // On the line of the mark, with and without an end of the line.
            format!("/* {old}\n"),
            format!("/* {old}"),
            format!("const text = `{old}"),
            format!("/*\r\n{old}\r\n"),
            // Over many lines, and among other words.
            format!(
                "/* It's\n\n{}the \"old\" one: {old}\n\nand more\n",
                "words\n".repeat(50)
            ),
            "/*\ncfg := &tls.Config{\n\tMinVersion: tls.VersionTLS10,\n}\n".to_string(),
            // Marks of strings in a comment, and of comments in a string.
            format!("/* not `the old one {old}\n"),
            format!("/* not \"the old one {old}\n"),
            format!("const text = `/* */ // {old}\n"),
            // The other fields, and one that is set on its own.
            "/*\nc := &tls.Config{CipherSuites: []uint16{tls.TLS_RSA_WITH_RC4_128_SHA}}\n"
                .to_string(),
            "/*\nc := &tls.Config{ServerName: \"a\", InsecureSkipVerify: true}\n".to_string(),
            "/*\ncfg.MinVersion = tls.VersionTLS10\n".to_string(),
            "/*\nc := &ctls.Config{MinVersion: ctls.VersionTLS10}\n".to_string(),
            "/*\ncfg.MinVersion, cfg.x = tls.VersionTLS10, 1\n".to_string(),
            "/* t.TLSClientConfig.InsecureSkipVerify = true".to_string(),
        ] {
            let found = scan("server.go", &format!("package a\n{hidden}"));
            assert!(found.assets.is_empty(), "{hidden}: {:?}", names(&found));
            assert!(found.partly_read, "{hidden}");
            // What stands in front of it counts as before.
            let found = scan("server.go", &format!("package a\n{real}{hidden}"));
            assert_eq!(products(&found), only, "{hidden}");
            assert!(found.partly_read, "{hidden}");
        }
        for whole in [
            // With its end nothing is hidden, and nothing is said.
            format!("/*\n{old}\n*/\n"),
            format!("/* {old} */"),
            format!("const text = `\n{old}\n`\n"),
            format!("const text = `{old}`"),
            format!("// {old}"),
            // Marks in strings and in comments open nothing.
            format!("const b = \"/*\" // {old}\n"),
            format!("const b = `/*` // {old}\n"),
            format!("// one ` and one /* and {old}\n"),
            format!("/* one ` in it */ // {old}\n"),
            // Without an end, and without a setting in it.
            "/* The end is missing".to_string(),
            "/*\nThe tls.Config has a MinVersion, see tls.VersionTLS10\n".to_string(),
            "/*\nif c.MinVersion == tls.VersionTLS10 {\n".to_string(),
            "/*\nnewMinVersion := tls.VersionTLS10\n".to_string(),
            "/*\nuse(c.MinVersion, c.x == tls.VersionTLS10)\n".to_string(),
            "/*\ny, MinVersion, x := 2, tls.VersionTLS10, 1\n".to_string(),
            // A field of this name in a program that knows no `crypto/tls`.
            "/*\nr := &Release{MinVersion: 3}\n".to_string(),
            "const text = `\nhello\n".to_string(),
        ] {
            let found = scan("server.go", &format!("package a\n{real}{whole}"));
            assert_eq!(products(&found), only, "{whole}");
            assert!(!found.partly_read, "{whole}");
        }
        // The package under another name, and versions and suites as numbers.
        for (import, setting) in [
            (
                "import t \"crypto/tls\"",
                "c := &t.Config{MinVersion: t.VersionTLS10}",
            ),
            ("import t \"crypto/tls\"", "c.MinVersion = t.VersionTLS10"),
            (
                "import . \"crypto/tls\"",
                "c := &Config{MaxVersion: VersionTLS10}",
            ),
            ("import \"crypto/tls\"", "c.MinVersion = 0x0301"),
            ("import \"crypto/tls\"", "c.CipherSuites = []uint16{0x0005}"),
        ] {
            for (open, close) in [("/*", "*/"), ("const text = `", "`")] {
                let text = format!("package a\n{import}\n{open}\n{setting}");
                let found = scan("server.go", &text);
                assert!(found.assets.is_empty(), "{text}: {:?}", names(&found));
                assert!(found.partly_read, "{text}");
                let found = scan("server.go", &format!("{text}\n{close}\n"));
                assert!(found.assets.is_empty(), "{text}: {:?}", names(&found));
                assert!(!found.partly_read, "{text}");
            }
        }
        // Behind one that is closed the code goes on, on the same line too.
        let found = scan("server.go", &format!("/*\n{old} */ {real}"));
        assert_eq!(products(&found), only);
        assert!(!found.partly_read);
        // The settings of another program on the last line.
        let found = scan("server.go", "package a\n/* ssl_protocols TLSv1.1;");
        let want = (NGINX.to_string(), "TLS 1.1".to_string(), 2);
        assert_eq!(products(&found), [want]);
        assert!(found.partly_read);
        // An example in a document that ends before its comment does.
        let example = |end: &str| format!("Text\n\n```go\n/*\n{old}\n{end}```\n\nMore\n");
        assert!(scan("README.md", &example("")).partly_read);
        assert!(!scan("README.md", &example("*/\n")).partly_read);
    }

    #[test]
    fn a_config_under_another_name_of_the_package_is_left_to_the_reader_of_calls() {
        for import in [
            "import ctls \"crypto/tls\"",
            "import (\n\t\"fmt\"\n\tctls \"crypto/tls\"\n)",
            "import (\"fmt\"; ctls \"crypto/tls\")",
        ] {
            let text = format!("package a\n{import}\nvar c = &ctls.Config{{\n\tMinVersion: ctls.VersionTLS10,\n\tCipherSuites: []uint16{{ctls.TLS_RSA_WITH_RC4_128_SHA}},\n}}\n");
            assert!(scan("a.go", &text).assets.is_empty(), "{import}");
        }
        // The fields of another type, and of a package that is no `crypto/tls`.
        for import in [
            "import \"crypto/tls\"",
            "import . \"crypto/tls\"",
            "// import ctls \"crypto/tls\"\nimport tls \"crypto/tls\"",
        ] {
            let text = format!("package a\n{import}\nvar c = &ctls.Config{{\n\tMinVersion: tls.VersionTLS13,\n}}\n");
            let found = scan("a.go", &text);
            assert_eq!(products(&found).len(), 1, "{import}");
            assert_eq!(products(&found)[0].0, GO_CODE, "{import}");
        }
    }

    #[test]
    fn a_text_in_an_example_of_a_document_shows_no_config_of_go() {
        let text = "```go\n/*\n\treturn &tls.Config{MinVersion: tls.VersionTLS10}\n\tMaxVersion: tls.VersionTLS11,\n*/\nconst site = `\nserver {\n    ssl_protocols TLSv1.1;\n}\n`\nvar a = &tls.Config{\n\tMinVersion: tls.VersionTLS13,\n}\n```\n";
        let want = [(GO_CODE, "TLS 1.3", 12), (NGINX, "TLS 1.1", 8)];
        let found = scan("README.md", text);
        assert_eq!(
            products(&found),
            want.map(|(product, versions, line)| (product.to_string(), versions.to_string(), line))
        );
        assert!(!found.partly_read);
    }

    #[test]
    fn the_examples_of_a_document_are_read_and_its_sentences_are_not() {
        let block =
            "server {\n    ssl_protocols TLSv1.2 TLSv1.3;\n    ssl_ciphers DES-CBC3-SHA;\n}\n";
        let text = format!("# How to\n\nPut this in the file; it isn't long:\n\n```nginx\n{block}```\n\nThen reload; it's done, 'as said\n");
        for name in ["README.md", "README", "how-to.txt"] {
            let found = scan(name, &text);
            assert!(!found.partly_read, "{name}");
            let all = entries(&found);
            assert_eq!(all.len(), 2, "{name}");
            for (versions, context, line) in all {
                assert_eq!(
                    (versions.as_str(), context.as_str(), line),
                    ("TLS 1.2, TLS 1.3", "server, line 6", 7),
                    "{name}"
                );
            }
            assert!(rules(found).contains(&"weak/triple-des"), "{name}");
        }
        // A setting on the first line of an example, and an example behind an
        // empty line, without a fence.
        for text in [
            "Old:\n\n```\nssl_protocols TLSv1;\nssl_ciphers HIGH;\n```\n",
            "Old:\n\n    ssl_protocols TLSv1;\n    ssl_ciphers HIGH;\n\nDon't use it any more\n",
            "Old:\n~~~~\nssl_protocols TLSv1;\nssl_ciphers HIGH;\n~~~~\n",
        ] {
            let found = scan("notes.md", text);
            assert_eq!(entries(&found)[0].0, "TLS 1.0", "{text}");
            assert!(!found.partly_read, "{text}");
        }
        // Each example is read as what it is: Apache httpd beside nginx, and
        // a program in Go.
        let text = format!("```nginx\n{block}```\n\n```apache\nSSLProtocol TLSv1\n```\n\n```go\nc := &tls.Config{{MinVersion: tls.VersionTLS11}}\n```\n");
        let found = scan("README.md", &text);
        let products: BTreeSet<&str> = protocols(&found)
            .iter()
            .map(|a| a.properties["tls.product"].as_str())
            .collect();
        assert_eq!(products, BTreeSet::from([APACHE, GO_CODE, NGINX]));
        // The block of one example does not go on in the next.
        let found = scan(
            "README.md",
            "```\nserver {\n ssl_protocols TLSv1;\n```\n\n```\nssl_protocols TLSv1.3;\n```\n",
        );
        let all = entries(&found);
        assert_eq!(
            (all[0].1.as_str(), all[1].1.as_str()),
            ("server, line 2", "")
        );
    }

    #[test]
    fn a_setting_that_does_not_end_is_said_in_a_document_too() {
        for text in [
            "```\nssl_protocols TLSv1;\nssl_ciphers \"HIGH:DES-CBC3-SHA;\n```\n\nAnd more.\n",
            "```\nssl_protocols TLSv1;\nssl_ciphers HIGH\n```\n",
            "Say 'no.\nssl_protocols TLSv1;\nssl_ciphers HIGH;\n",
        ] {
            assert!(scan("notes.md", text).partly_read, "{text}");
        }
        // A configuration kept as a text file, with an empty line in a value.
        let found = scan(
            "site.txt",
            "ssl_protocols TLSv1.2;\nssl_ciphers 'AES128-SHA:\n\nDES-CBC3-SHA';\n",
        );
        assert!(!found.partly_read);
        assert!(rules(found).contains(&"weak/triple-des"));
    }

    #[test]
    fn a_list_longer_than_what_is_shown_is_read_to_its_end() {
        let suites = [
            "ECDHE-RSA-AES256-GCM-SHA384",
            "ECDHE-ECDSA-AES128-GCM-SHA256",
            "AES256-SHA256",
        ]
        .repeat(30);
        let list = format!("{}:DES-CBC3-SHA", suites.join(":"));
        assert!(list.len() > MAX_FACT);
        for (name, text) in [
            (
                "nginx.conf",
                format!("server {{ ssl_protocols TLSv1.2; ssl_ciphers {list}; }}"),
            ),
            (
                "ssl.conf",
                format!("SSLProtocol TLSv1.2\nSSLCipherSuite {list}\n"),
            ),
            (
                "openssl.cnf",
                format!("MinProtocol = TLSv1.2\nCipherString = {list}\n"),
            ),
        ] {
            let found = scan(name, &text);
            assert!(rules(found).contains(&"weak/triple-des"), "{name}");
            let found = scan(name, &text);
            for asset in protocols(&found) {
                for (key, value) in &asset.properties {
                    assert!(!key.ends_with("notRecognised"), "{name}: {key} {value}");
                    assert!(value.chars().count() < MAX_FACT + 60, "{name}: {key}");
                }
            }
        }
    }

    #[test]
    fn the_tls_configuration_of_a_go_program_is_read() {
        let text = "\
conf := &tls.Config{
	MinVersion: tls.VersionTLS11,
	CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.CurveP256},
	CipherSuites: []uint16{
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, // for new clients
		tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,
	},
	NextProtos: []string{\"h2\"},
}
";
        let found = scan("server.go", text);
        let names: Vec<&str> = found.assets.iter().map(|a| a.name.as_str()).collect();
        for name in [
            "AES-128-GCM",
            "3DES-168-CBC",
            "X25519MLKEM768",
            "ECDHE-P-256",
        ] {
            assert!(names.contains(&name), "{name}: {names:?}");
        }
        let settings: Vec<&Asset> = found
            .assets
            .iter()
            .filter(|a| a.name.contains("Go program"))
            .collect();
        assert_eq!(settings.len(), 3, "{names:?}");
        for asset in settings {
            assert_eq!(asset.basis, Basis::Mentioned);
            assert_eq!(
                asset.properties["tls.versions"],
                "TLS 1.1, TLS 1.2, TLS 1.3"
            );
            for (name, value) in &asset.properties {
                assert!(!name.ends_with("notRecognised"), "{name}: {value}");
            }
        }
        // The same list in Rust, over several lines.
        let found = scan(
            "hello.rs",
            "let hello = Hello {\n    cipher_suites: vec![\n        CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA,\n        CipherSuite::TLS_AES_128_GCM_SHA256,\n    ],\n    other: vec![1, 2],\n};\n",
        );
        let names: Vec<&str> = found.assets.iter().map(|a| a.name.as_str()).collect();
        assert!(names.contains(&"AES-128-CBC"), "{names:?}");
        assert!(names.contains(&"AES-128-GCM"), "{names:?}");
    }

    #[test]
    fn the_segment_of_cfb_in_a_cipher_of_openvpn() {
        for (name, want) in [
            ("AES-256-CFB", "AES-256-CFB"),
            ("AES-256-CFB8", "AES-256-CFB8"),
            ("AES-128-CFB1", "AES-128-CFB1"),
            ("DES-EDE3-CFB8", "3DES-168-CFB8"),
        ] {
            let read = data_cipher(name).map(|spec| spec.name());
            assert_eq!(read.as_deref(), Some(want), "{name}");
        }
    }
}

#[cfg(test)]
#[path = "tlsconf/stunnel_tests.rs"]
mod stunnel_tests;
