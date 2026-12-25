//! The versions, cipher suites and groups of TLS that the code of a program
//! sets: `SSL_CTX_set_min_proto_version(ctx, TLS1_VERSION)`,
//! `socket.setEnabledProtocols(...)`, `minVersion: 'TLSv1'`,
//! `curl --tlsv1.0`.
//!
//! The settings of one object in one function stand together, as those of one
//! block of a configuration file do, and the reader of those files reports
//! them ([`Policy`]). Only what the code names is said: a version that comes
//! from a variable is chosen at run time, and one that the code switches off
//! is not one that it uses. DTLS is left out.
//!
//! The names of functions, options and constants are those of the manuals and
//! headers of the libraries, read in December 2026: the pages of OpenSSL 3.5
//! (`SSL_CTX_new`, `SSL_CTX_set_min_proto_version`, `SSL_CTX_set_options`,
//! `SSL_CTX_set_cipher_list`, `SSL_CTX_set1_curves`, `SSL_CTX_set1_sigalgs`,
//! `SSL_CONF_cmd`, openssl-s_client), `curl/curl.h` and curl(1), wget(1),
//! "Priority strings" of GnuTLS, `mbedtls/ssl.h` of 3.6 and 2.28,
//! `wolfssl/ssl.h` of 5.7, `SCHANNEL_CRED` and "Option flags" of WinHTTP,
//! `SecProtocolTypes.h` and the documentation of Security and Foundation of
//! Apple, the standard names of Java 21 and its JSSE guide,
//! `SSLConnectionSocketFactory` of Apache, `SslContextBuilder` of Netty,
//! `TlsVersion` of OkHttp, `crypto/tls` of Go, `node:tls`, the PHP manual
//! (context options for SSL, the constants of curl and of streams),
//! `OpenSSL::SSL::SSLContext` and `Net::HTTP` of Ruby, the crates openssl,
//! native-tls, rustls and reqwest, `IO::Socket::SSL` and `Net::SSLeay` of
//! Perl, and `SecurityProtocolType` of .NET.

use std::collections::HashMap;
use std::ops::Range;
use std::sync::LazyLock;

use regex::bytes::Regex;

use super::go_config;
use super::{Code, Kind, Language};
use crate::knowledge::tls_names;
use crate::readers::services::directory;
use crate::readers::tlsconf::{Policy, Version};

/// What a setting says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Says {
    /// The lowest version that is allowed
    Least,
    /// The highest one
    Most,
    /// The versions, one by one
    Versions,
    /// One version and no other: `TLSv1_method()`
    Only,
    /// A version beside which others can be on: `getInstance("TLSv1")`
    Also,
    /// Versions that are switched off: `SSL_OP_NO_SSLv3`
    Off,
    /// Versions that are switched off, by their own names
    Disabled,
    /// The lowest version, with the highest beside it (curl)
    Curl,
    /// Versions as `SSLv23:!SSLv3` (Perl) or `ALL,-SSLv3` (OpenSSL)
    Words,
    /// A cipher list of OpenSSL
    List,
    /// The suites of TLS 1.3, in one text
    Suites13,
    /// Suites by their names
    Suites,
    Groups,
    Schemes,
    /// A priority text of GnuTLS
    Priority,
}

impl Says {
    fn of_versions(self) -> bool {
        matches!(
            self,
            Self::Least
                | Self::Most
                | Self::Versions
                | Self::Only
                | Self::Also
                | Self::Curl
                | Self::Words
        )
    }
}

/// The argument that stands for all arguments of a call.
const ALL: usize = usize::MAX;

/// A call: its name, the argument with the value, what it says, and whether
/// the name alone shows that it is about TLS.
type Call = (&'static str, usize, Says, bool);

/// The calls of the libraries of C, also by programs in other languages.
static OF_C: &[Call] = &[
    // OpenSSL and those with its interface
    ("SSL_CTX_set_min_proto_version", 1, Says::Least, true),
    ("SSL_set_min_proto_version", 1, Says::Least, true),
    ("SSL_CTX_set_max_proto_version", 1, Says::Most, true),
    ("SSL_set_max_proto_version", 1, Says::Most, true),
    ("SSL_CTX_set_options", 1, Says::Off, false),
    ("SSL_set_options", 1, Says::Off, false),
    ("SSL_CTX_set_cipher_list", 1, Says::List, true),
    ("SSL_set_cipher_list", 1, Says::List, true),
    ("SSL_CTX_set_ciphersuites", 1, Says::Suites13, true),
    ("SSL_set_ciphersuites", 1, Says::Suites13, true),
    ("SSL_CTX_set1_groups_list", 1, Says::Groups, true),
    ("SSL_set1_groups_list", 1, Says::Groups, true),
    ("SSL_CTX_set1_curves_list", 1, Says::Groups, true),
    ("SSL_set1_curves_list", 1, Says::Groups, true),
    ("SSL_CTX_set1_sigalgs_list", 1, Says::Schemes, true),
    ("SSL_set1_sigalgs_list", 1, Says::Schemes, true),
    // wolfSSL
    ("wolfSSL_CTX_SetMinVersion", 1, Says::Least, true),
    ("wolfSSL_SetMinVersion", 1, Says::Least, true),
    ("wolfSSL_CTX_set_cipher_list", 1, Says::List, true),
    ("wolfSSL_set_cipher_list", 1, Says::List, true),
    ("wolfSSL_CTX_set1_groups_list", 1, Says::Groups, true),
    ("wolfSSL_set1_groups_list", 1, Says::Groups, true),
    ("wolfSSL_CTX_UseSupportedCurve", 1, Says::Groups, true),
    ("wolfSSL_UseSupportedCurve", 1, Says::Groups, true),
    ("wolfSSL_UseKeyShare", 1, Says::Groups, true),
    // Mbed TLS, 3 and 2
    ("mbedtls_ssl_conf_min_tls_version", 1, Says::Least, true),
    ("mbedtls_ssl_conf_max_tls_version", 1, Says::Most, true),
    ("mbedtls_ssl_conf_min_version", 2, Says::Least, true),
    ("mbedtls_ssl_conf_max_version", 2, Says::Most, true),
    ("mbedtls_ssl_conf_ciphersuites", 1, Says::Suites, true),
    ("mbedtls_ssl_conf_groups", 1, Says::Groups, true),
    ("mbedtls_ssl_conf_curves", 1, Says::Groups, true),
    ("mbedtls_ssl_conf_sig_algs", 1, Says::Schemes, true),
    // GnuTLS
    ("gnutls_priority_set_direct", 1, Says::Priority, true),
    ("gnutls_priority_init", 1, Says::Priority, true),
    ("gnutls_priority_init2", 1, Says::Priority, true),
    (
        "gnutls_set_default_priority_append",
        1,
        Says::Priority,
        true,
    ),
    // Apple
    ("SSLSetProtocolVersionMin", 1, Says::Least, true),
    ("SSLSetProtocolVersionMax", 1, Says::Most, true),
    (
        "sec_protocol_options_set_min_tls_protocol_version",
        1,
        Says::Least,
        true,
    ),
    (
        "sec_protocol_options_set_max_tls_protocol_version",
        1,
        Says::Most,
        true,
    ),
    (
        "sec_protocol_options_set_tls_min_version",
        1,
        Says::Least,
        true,
    ),
    (
        "sec_protocol_options_set_tls_max_version",
        1,
        Says::Most,
        true,
    ),
    (
        "sec_protocol_options_append_tls_ciphersuite",
        1,
        Says::Suites,
        true,
    ),
];

static OF_JAVA: &[Call] = &[
    ("setEnabledProtocols", 0, Says::Versions, true),
    ("setEnabledCipherSuites", 0, Says::Suites, true),
    // `SSLParameters`
    ("setProtocols", 0, Says::Versions, false),
    ("setCipherSuites", 0, Says::Suites, false),
    ("setNamedGroups", 0, Says::Groups, false),
    ("setSignatureSchemes", 0, Says::Schemes, false),
    ("SSLParameters", 0, Says::Suites, false),
    ("SSLParameters", 1, Says::Versions, false),
    // Apache
    ("SSLConnectionSocketFactory", 1, Says::Versions, false),
    ("SSLConnectionSocketFactory", 2, Says::Suites, false),
    // OkHttp and Netty
    ("tlsVersions", ALL, Says::Versions, true),
    ("cipherSuites", ALL, Says::Suites, false),
    ("protocols", ALL, Says::Versions, false),
    ("ciphers", 0, Says::Suites, false),
    // dcm4che, the connections of medical devices: `Connection` in
    // <https://github.com/dcm4che/dcm4che/tree/master/dcm4che-net>
    ("setTlsProtocols", ALL, Says::Versions, true),
    // Jetty 12.0.16, `SslContextFactory`
    ("setIncludeProtocols", ALL, Says::Versions, false),
    ("setExcludeProtocols", ALL, Says::Disabled, false),
    ("setIncludeCipherSuites", ALL, Says::Suites, false),
    // Apache HttpComponents 5.3.1, `SSLContextBuilder`; the client of RabbitMQ
    // 5.22.0, `ConnectionFactory`: the name for `SSLContext.getInstance`
    ("setProtocol", 0, Says::Also, false),
    ("useSslProtocol", 0, Says::Also, false),
    ("setTlsCipherSuites", ALL, Says::Suites, true),
];

static OF_RUST: &[Call] = &[
    // openssl
    ("set_min_proto_version", 0, Says::Least, true),
    ("set_max_proto_version", 0, Says::Most, true),
    ("set_options", 0, Says::Off, false),
    ("set_cipher_list", 0, Says::List, true),
    ("set_ciphersuites", 0, Says::Suites13, true),
    ("set_groups_list", 0, Says::Groups, true),
    ("set_sigalgs_list", 0, Says::Schemes, true),
    // native-tls
    ("min_protocol_version", 0, Says::Least, false),
    ("max_protocol_version", 0, Says::Most, false),
    // rustls
    ("with_protocol_versions", 0, Says::Versions, true),
    ("builder_with_protocol_versions", 0, Says::Versions, true),
    // reqwest
    ("min_tls_version", 0, Says::Least, true),
    ("tls_version_min", 0, Says::Least, true),
    ("max_tls_version", 0, Says::Most, true),
    ("tls_version_max", 0, Says::Most, true),
];

static OF_PHP: &[Call] = &[("stream_socket_enable_crypto", 2, Says::Versions, true)];

/// The options that one argument names and the next one sets: of curl, and
/// one of WinHTTP.
static OPTIONS: &[(&str, Says)] = &[
    ("CURLOPT_SSLVERSION", Says::Curl),
    ("CURLOPT_PROXY_SSLVERSION", Says::Curl),
    ("CURLOPT_SSL_CIPHER_LIST", Says::List),
    ("CURLOPT_PROXY_SSL_CIPHER_LIST", Says::List),
    ("CURLOPT_TLS13_CIPHERS", Says::Suites13),
    ("CURLOPT_PROXY_TLS13_CIPHERS", Says::Suites13),
    ("CURLOPT_SSL_EC_CURVES", Says::Groups),
    ("CURLOPT_SSL_SIGNATURE_ALGORITHMS", Says::Schemes),
    ("WINHTTP_OPTION_SECURE_PROTOCOLS", Says::Versions),
];

/// The commands of `SSL_CONF_cmd`, for files and for command lines.
static COMMANDS: &[(&str, Says)] = &[
    ("minprotocol", Says::Least),
    ("min_protocol", Says::Least),
    ("maxprotocol", Says::Most),
    ("max_protocol", Says::Most),
    ("protocol", Says::Words),
    ("cipherstring", Says::List),
    ("cipher", Says::List),
    ("ciphersuites", Says::Suites13),
    ("groups", Says::Groups),
    ("curves", Says::Groups),
    ("signaturealgorithms", Says::Schemes),
    ("sigalgs", Says::Schemes),
];

/// The properties of the JVM.
static PROPERTIES: &[(&str, Says)] = &[
    ("https.protocols", Says::Versions),
    ("https.cipherSuites", Says::Suites),
    ("jdk.tls.client.protocols", Says::Versions),
    ("jdk.tls.server.protocols", Says::Versions),
    ("jdk.tls.client.cipherSuites", Says::Suites),
    ("jdk.tls.server.cipherSuites", Says::Suites),
    ("jdk.tls.namedGroups", Says::Groups),
    ("jdk.tls.client.SignatureSchemes", Says::Schemes),
    ("jdk.tls.server.SignatureSchemes", Says::Schemes),
];

/// The settings that a name takes: `ctx.min_version = `, `minVersion: `,
/// `SSL_version => `.
fn member(language: Language, name: &str) -> Option<(Says, bool)> {
    let options = || {
        OPTIONS
            .iter()
            .find(|(option, _)| *option == name)
            .map(|(_, says)| (*says, true))
    };
    match language {
        Language::JavaScript => Some(match name {
            "minVersion" | "DEFAULT_MIN_VERSION" => (Says::Least, false),
            "maxVersion" | "DEFAULT_MAX_VERSION" => (Says::Most, false),
            "secureProtocol" => (Says::Only, true),
            "secureOptions" => (Says::Off, false),
            "ciphers" | "DEFAULT_CIPHERS" => (Says::List, false),
            "ecdhCurve" | "DEFAULT_ECDH_CURVE" => (Says::Groups, false),
            "sigalgs" => (Says::Schemes, false),
            "cipherSuites" | "ciphersuites" => (Says::Suites, false),
            "curves" => (Says::Groups, false),
            _ => return None,
        }),
        Language::Ruby => Some(match name {
            "ssl_version" => (Says::Only, true),
            "min_version" => (Says::Least, false),
            "max_version" => (Says::Most, false),
            "options" => (Says::Off, false),
            "ciphers" | "ssl_ciphers" => (Says::List, false),
            "ciphersuites" => (Says::Suites13, false),
            "ecdh_curves" => (Says::Groups, true),
            _ => return None,
        }),
        Language::Php => Some(match name {
            "crypto_method" => (Says::Versions, true),
            "min_proto_version" => (Says::Least, true),
            "max_proto_version" => (Says::Most, true),
            "ciphers" => (Says::List, false),
            _ => return options(),
        }),
        Language::Perl => Some(match name {
            "SSL_version" => (Says::Words, true),
            "SSL_cipher_list" => (Says::List, true),
            "SSL_ciphersuites" => (Says::Suites13, true),
            "SSL_ecdh_curve" => (Says::Groups, true),
            _ => return options(),
        }),
        Language::Go => Some(match name {
            "MinVersion" => (Says::Least, false),
            "MaxVersion" => (Says::Most, false),
            "CipherSuites" => (Says::Suites, false),
            "CurvePreferences" => (Says::Groups, false),
            _ => return None,
        }),
        Language::Java => Some(match name {
            "enabledProtocols" => (Says::Versions, true),
            "enabledCipherSuites" => (Says::Suites, true),
            "protocols" => (Says::Versions, false),
            "cipherSuites" => (Says::Suites, false),
            _ => return None,
        }),
        Language::Swift | Language::C => Some(match name {
            "tlsMinimumSupportedProtocolVersion"
            | "tlsMinimumSupportedProtocol"
            | "TLSMinimumSupportedProtocolVersion"
            | "TLSMinimumSupportedProtocol" => (Says::Least, true),
            "tlsMaximumSupportedProtocolVersion"
            | "tlsMaximumSupportedProtocol"
            | "TLSMaximumSupportedProtocolVersion"
            | "TLSMaximumSupportedProtocol" => (Says::Most, true),
            "grbitEnabledProtocols" => (Says::Versions, true),
            "grbitDisabledProtocols" => (Says::Disabled, false),
            _ => return None,
        }),
        Language::Rust => Some(match name {
            "cipher_suites" => (Says::Suites, false),
            "kx_groups" => (Says::Groups, false),
            _ => return None,
        }),
        // `SecurityProtocol` is read with the other names of .NET.
        Language::PowerShell if name.eq_ignore_ascii_case("SslProtocol") => {
            Some((Says::Versions, false))
        }
        _ => None,
    }
}

/// The calls of a language by their name.
static CALLS: LazyLock<HashMap<Language, HashMap<&'static str, Vec<Call>>>> = LazyLock::new(|| {
    Language::ALL
        .iter()
        .filter(|language| is_read(**language))
        .map(|language| {
            let own = match language {
                Language::Java => OF_JAVA,
                Language::Rust => OF_RUST,
                Language::Php => OF_PHP,
                _ => &[],
            };
            let of_c = if language.calls_c() { OF_C } else { &[] };
            let mut calls: HashMap<&'static str, Vec<Call>> = HashMap::new();
            for call in own.iter().chain(of_c) {
                calls.entry(call.0).or_default().push(*call);
            }
            (*language, calls)
        })
        .collect()
});

/// The languages whose settings of TLS are read here. Those of Go in a
/// `tls.Config{...}` with values that are written out have a reader of their
/// own (see `go_config.rs`).
fn is_read(language: Language) -> bool {
    matches!(
        language,
        Language::C
            | Language::Java
            | Language::Go
            | Language::Rust
            | Language::JavaScript
            | Language::Php
            | Language::Perl
            | Language::Ruby
            | Language::Shell
            | Language::PowerShell
            | Language::Swift
    )
}

/// Whether the general names of settings in a program (`minVersion`) are read
/// here, and not by the reader of configuration files.
pub(crate) fn reads_general_names(ending: &str) -> bool {
    Language::of_ending(ending).is_some_and(|language| language == Language::JavaScript)
}

/// The words of which every setting that is read here has one.
static WORDS: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?i-u)proto_?col|proto_version|sslversion|ssl_?version|tls_?version|minversion|maxversion|min_version|max_version|_method|cipher|curves|ecdh_?curve|curvepreferences|kx_groups|namedgroups|sig_?algs|signatureschemes|signature_?algorithms|groups_list|conf_groups|conf_cmd|enable_crypto|supportedcurve|usekeyshare|setminversion|secureoptions|no_ssl|no_tls|priority|sslcontext|sslparameters|sslconnectionsocketfactory|--proxy-tls|--tls|--ssl|-tls1|-ssl[23]|\bcurl\b.*\s-[123]\b",
    )
    .ok()
});

/// Whether a file can hold a setting of TLS.
pub(super) fn mentions(language: Language, data: &[u8]) -> bool {
    is_read(language) && WORDS.as_ref().is_some_and(|words| words.is_match(data))
}

/// The programs whose options are read.
pub(super) fn is_command(name: &str) -> bool {
    matches!(name, "curl" | "wget" | "openssl")
}

/// The most settings taken from one file.
const MOST_SETTINGS: usize = 5_000;

/// The most tokens of one value that are looked at.
const MOST_OF_VALUE: usize = 2_000;

/// How many steps from a name to its value are taken.
const MOST_STEPS: u32 = 3;

/// So many macros of C are followed for one value.
const MOST_MACROS: usize = 64;

/// The words for a value that comes from a variable.
const AT_RUN_TIME: &str = "chosen at run time";

/// What a word says of a version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Named {
    Version(Version),
    /// The versions that the library has, whichever these are
    Library,
    /// Nothing for TLS: a version of DTLS, the word for the first message in
    /// the form of SSL 2.0
    Aside,
}

/// The version that a word names, in the spelling of any of the libraries:
/// `TLS1_2_VERSION`, `TLSv1_client_method`, `SP_PROT_SSL3_CLIENT`,
/// `kTLSProtocol11`, `VersionTLS10`, `SSL_3_0`.
fn version_of(word: &str) -> Option<Named> {
    let lower = word.to_ascii_lowercase();
    let lower = lower.strip_prefix("mbedtls_").unwrap_or(&lower);
    if lower.contains("dtls") || lower == "sslv2hello" {
        return Some(Named::Aside);
    }
    if matches!(
        lower,
        "tls"
            | "ssl"
            | "default"
            | "auto"
            | "pfs"
            | "curl_sslversion_default"
            | "curl_sslversion_max_default"
            | "curl_sslversion_max_none"
            | "stream_crypto_method_any_client"
            | "stream_crypto_method_any_server"
            | "tls_any_version"
            | "systemdefault"
            | "tlsprotocolmaxsupported"
            | "ktlsprotocolmaxsupported"
            | "sslprotocolall"
            | "ksslprotocolall"
            | "ksslprotocolunknown"
            | "sslprotocolunknown"
            | "ssl_version_unknown"
    ) {
        return Some(Named::Library);
    }
    let mut name = lower;
    let mut has_ending = false;
    for ending in ["_method", "_client", "_server", "_version", "only"] {
        if let Some(rest) = name.strip_suffix(ending) {
            name = rest;
            has_ending = true;
        }
    }
    let at = name.rfind("ssl").max(name.rfind("tls"))?;
    let ssl = name.get(at..)?.starts_with("ssl");
    let rest = name.get(at + 3..)?;
    if rest.is_empty() && has_ending {
        return Some(Named::Library);
    }
    let rest = rest.strip_prefix("protocol").unwrap_or(rest);
    let rest = rest.trim_start_matches(['_', '-', ' ']);
    let rest = rest.strip_prefix('v').unwrap_or(rest).replace('_', ".");
    Some(Named::Version(match (ssl, rest.as_str()) {
        (true, "23") => return Some(Named::Library),
        (true, "2" | "2.0" | "20") => Version::Ssl2,
        (true, "3" | "3.0" | "30") => Version::Ssl3,
        (false, "1" | "1.0" | "10") => Version::Tls10,
        (false, "1.1" | "11") => Version::Tls11,
        (false, "1.2" | "12") => Version::Tls12,
        (false, "1.3" | "13") => Version::Tls13,
        _ => return None,
    }))
}

/// The version that an option switches off: `SSL_OP_NO_TLSv1_1`,
/// `SslOptions::NO_SSLV3`, `-no_tls1`.
fn switched_off(word: &str) -> Option<Version> {
    let lower = word.to_ascii_lowercase();
    let (_, version) = lower.rsplit_once("no_")?;
    if !version.starts_with("ssl") && !version.starts_with("tls") {
        return None;
    }
    match version_of(version)? {
        Named::Version(version) => Some(version),
        _ => None,
    }
}

/// The version of a number: as the protocol itself writes it, as a flag of
/// Windows, or as a number of curl.
fn version_of_number(says: Says, language: Language, number: u32) -> Option<Named> {
    let version = match (says, language, number) {
        (_, _, 0) => return Some(Named::Library),
        (Says::Curl, _, 1 | 4) => Version::Tls10,
        (Says::Curl, _, 2) => Version::Ssl2,
        (Says::Curl, _, 3) => Version::Ssl3,
        (Says::Curl, _, 5) => Version::Tls11,
        (Says::Curl, _, 6) => Version::Tls12,
        (Says::Curl, _, 7) => Version::Tls13,
        (Says::Least | Says::Most, _, 0x0300) => Version::Ssl3,
        (Says::Least | Says::Most, _, 0x0301) => Version::Tls10,
        (Says::Least | Says::Most, _, 0x0302) => Version::Tls11,
        (Says::Least | Says::Most, _, 0x0303) => Version::Tls12,
        (Says::Least | Says::Most, _, 0x0304) => Version::Tls13,
        _ => return None,
    };
    Some(Named::Version(version))
}

/// The flags of `SecurityProtocolType` of .NET in one number.
fn versions_of_flags(number: u32) -> Option<Vec<Version>> {
    let mut rest = number;
    let mut versions = Vec::new();
    for (flags, version) in [
        (48, Version::Ssl3),
        (192, Version::Tls10),
        (768, Version::Tls11),
        (3_072, Version::Tls12),
        (12_288, Version::Tls13),
    ] {
        if rest & flags != 0 {
            versions.push(version);
            rest &= !flags;
        }
    }
    (rest == 0).then_some(versions)
}

/// What a value says.
#[derive(Debug, Default)]
struct Told {
    /// How many macros of C were followed for it
    macros: usize,
    versions: Vec<Version>,
    off: Vec<Version>,
    most: Option<Version>,
    /// It names the choice of the library
    library: bool,
    /// Texts and names of a list, each with its line
    names: Vec<(u32, String)>,
    /// A comma or a call that joins stands between them
    listed: bool,
    /// The file does not settle a part of it
    open: bool,
    /// It is one of several values: `old ? "TLSv1" : "TLSv1.2"`
    choice: bool,
    /// It adds to what was set before
    adds: bool,
}

impl Told {
    fn version(&mut self, named: Named) {
        match named {
            Named::Version(version) => {
                if !self.versions.contains(&version) {
                    self.versions.push(version);
                }
            }
            Named::Library => self.library = true,
            Named::Aside => {}
        }
    }
}

/// One setting of an object.
struct Setting {
    line: u32,
    says: Says,
    told: Told,
}

/// The settings of one object in one function.
#[derive(Default)]
struct Place {
    settings: Vec<Setting>,
}

/// Where a name of the file gets a value.
#[derive(Clone, Copy)]
struct Given {
    at: usize,
    adds: bool,
}

/// What the walk over a file knows.
struct Walk<'a> {
    /// The bodies of the functions, by their start, each with the one around
    /// it
    functions: Vec<(Range<usize>, Option<usize>)>,
    values: HashMap<&'a str, Vec<Given>>,
    places: Vec<Place>,
    /// The last place of each object in each function
    of_object: HashMap<(usize, String), usize>,
    settings: usize,
    /// The fields of a `tls.Config` of Go that are read here: where the name of
    /// each begins, and where its config does
    of_go: HashMap<usize, usize>,
}

impl Walk<'_> {
    /// The function that a token stands in: its place in the list, counted
    /// from 1.
    fn function(&self, at: usize) -> usize {
        let mut next = self
            .functions
            .partition_point(|(body, _)| body.start <= at)
            .checked_sub(1);
        while let Some(function) = next.and_then(|n| Some((n, self.functions.get(n)?))) {
            let (n, (body, around)) = function;
            if body.end >= at {
                return n + 1;
            }
            next = *around;
        }
        0
    }

    fn add(&mut self, function: usize, object: String, setting: Setting) {
        self.settings += 1;
        let key = (function, object);
        // A version that is set a second time belongs to another run of the
        // code, or to another object of the same name.
        let place = self.of_object.get(&key).copied().filter(|place| {
            self.places.get(*place).is_some_and(|place| {
                !setting.says.of_versions()
                    || !place.settings.iter().any(|have| have.says == setting.says)
            })
        });
        let place = place.unwrap_or_else(|| {
            self.places.push(Place::default());
            self.of_object.insert(key, self.places.len() - 1);
            self.places.len() - 1
        });
        if let Some(place) = self.places.get_mut(place) {
            place.settings.push(setting);
        }
    }
}

/// Whether a text is a list of ciphers, or can be one: nothing else is ever
/// shown, for what stands in a program can be a secret.
fn is_cipher_list(text: &str) -> bool {
    const WORDS: &[&str] = &[
        "HIGH",
        "MEDIUM",
        "LOW",
        "EXP",
        "EXPORT",
        "EXPORT40",
        "EXPORT56",
        "DEFAULT",
        "ALL",
        "COMPLEMENTOFDEFAULT",
        "COMPLEMENTOFALL",
        "aNULL",
        "eNULL",
        "NULL",
        "RC4",
        "RC2",
        "DES",
        "3DES",
        "MD5",
        "SHA",
        "SHA1",
        "SHA256",
        "SHA384",
        "AES",
        "AES128",
        "AES256",
        "AESGCM",
        "AESCCM",
        "CHACHA20",
        "CAMELLIA",
        "ARIA",
        "SEED",
        "IDEA",
        "ECDHE",
        "EECDH",
        "kECDHE",
        "kEECDH",
        "DHE",
        "EDH",
        "kDHE",
        "kEDH",
        "ADH",
        "AECDH",
        "RSA",
        "kRSA",
        "aRSA",
        "ECDSA",
        "aECDSA",
        "DSS",
        "aDSS",
        "PSK",
        "kPSK",
        "SRP",
        "kSRP",
        "GOST94",
        "aGOST",
        "kGOST",
        "SSLv3",
        "TLSv1",
        "TLSv1.0",
        "TLSv1.2",
        "SUITEB128",
        "SUITEB192",
        "PROFILE",
        "FIPS",
    ];
    let letters = |c: char| c.is_ascii_alphanumeric() || "_+-!@=:., /".contains(c);
    if text.is_empty() || !text.chars().all(letters) {
        return false;
    }
    let mut known = 0;
    let mut other = 0;
    for part in text.split([':', ',', ' ']).filter(|part| !part.is_empty()) {
        let part = part.trim_start_matches(['!', '-', '+']);
        let is_known = part.starts_with("@STRENGTH")
            || part.starts_with("@SECLEVEL")
            || part.split('+').all(|word| WORDS.contains(&word))
            || matches!(
                tls_names::suite_name(part),
                Some(tls_names::SuiteName::Read(..))
            );
        if is_known {
            known += 1;
        } else {
            other += 1;
        }
    }
    known > 0 && known >= other
}

/// The name of a suite as the registry writes it, out of a constant.
fn suite_of(word: &str) -> Option<String> {
    let name = word.strip_prefix("MBEDTLS_").unwrap_or(word);
    let name = name.strip_prefix("tls_ciphersuite_").unwrap_or(name);
    let is_name = |name: &str| {
        name.bytes()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || matches!(c, b'_' | b'-'))
            && matches!(
                tls_names::suite_name(name),
                Some(tls_names::SuiteName::Read(..))
            )
    };
    if name.contains(['_', '-']) && is_name(name) {
        return Some(name.to_string());
    }
    // `.ECDHE_RSA_WITH_AES_128_GCM_SHA256` of Apple, `TLS13_AES_128_GCM_SHA256`
    // of rustls.
    let bare = name
        .strip_prefix("TLS13_")
        .or_else(|| name.strip_prefix("TLS1_3_"))
        .unwrap_or(name);
    let whole = format!("TLS_{bare}");
    (bare.contains('_') && is_name(&whole)).then_some(whole)
}

/// The name of a group, out of a constant.
fn group_of(word: &str) -> Option<String> {
    let mut name = word.trim_start_matches(['?', '*']);
    for label in [
        "MBEDTLS_SSL_IANA_TLS_GROUP_",
        "MBEDTLS_ECP_DP_",
        "WOLFSSL_ECC_",
        "WOLFSSL_",
        "Curve",
    ] {
        name = name.strip_prefix(label).unwrap_or(name);
    }
    let brainpool = name
        .strip_prefix("BP")
        .and_then(|rest| rest.strip_suffix("R1"))
        .map(|size| format!("brainpoolP{size}r1"));
    let name = brainpool.unwrap_or_else(|| name.to_string());
    tls_names::group(&name).map(|_| name)
}

/// The name of a scheme of signatures, out of a constant.
fn scheme_of(word: &str) -> Option<String> {
    let name = match word.strip_prefix("MBEDTLS_TLS1_3_SIG_") {
        Some(name) => name.to_ascii_lowercase(),
        None => word.to_string(),
    };
    tls_names::signature_scheme(&name).map(|_| name)
}

/// The words of a value that say nothing by themselves.
fn is_wrapper(word: &str) -> bool {
    matches!(
        word,
        "new"
            | "String"
            | "Some"
            | "arrayOf"
            | "Array"
            | "arrayListOf"
            | "listOf"
            | "List"
            | "Seq"
            | "Set"
            | "setOf"
            | "of"
            | "asList"
            | "vec"
            | "to_vec"
            | "into"
            | "to_string"
            | "as"
            | "long"
            | "int"
            | "unsigned"
            | "ulong"
            | "DWORD"
            | "static_cast"
            | "uint16"
            | "uint16_t"
            | "uint32_t"
            | "uint64_t"
            | "uint64"
            | "const"
            | "CurveID"
            | "TEXT"
            | "CFSTR"
            | "join"
            | "implode"
            | "freeze"
            | "bor"
            | "toArray"
            | "tls_ciphersuite_t"
            | "qw"
    )
}

/// The words for no value at all.
fn is_nothing(word: &str) -> bool {
    matches!(
        word,
        "None" | "nil" | "null" | "undefined" | "NULL" | "nullptr" | "undef" | "$null" | "false"
    )
}

impl<'a> Code<'a> {
    /// The settings of TLS in this file, each group ready to be reported.
    pub(super) fn tls(&mut self, name: &str) -> Vec<Policy> {
        if self.other_bracket.is_empty() {
            self.match_brackets();
            self.collect();
        }
        let mut walk = Walk {
            functions: self.bodies(),
            values: self.given_to_tls(),
            places: Vec::new(),
            of_object: HashMap::new(),
            settings: 0,
            of_go: if self.language == Language::Go {
                go_config::configs_by_name(self.data)
            } else {
                HashMap::new()
            },
        };
        let mut open = Vec::new();
        for at in 0..self.tokens.len() {
            if walk.settings >= MOST_SETTINGS {
                self.stopped = true;
                break;
            }
            match self.kind(at) {
                Some(Kind::Sign) => match self.bytes(at) {
                    b"(" | b"[" | b"{" if self.closes(at).is_some() => open.push(at),
                    b")" | b"]" | b"}" if self.opens(at) == open.last().copied() => {
                        open.pop();
                    }
                    _ => {}
                },
                Some(Kind::Word) => {
                    if self.language == Language::Shell {
                        continue;
                    }
                    if self.is_sign(at + 1, "(") {
                        self.call_of_a_library(at, &mut walk);
                    } else {
                        self.member_of_tls(at, open.last().copied(), &mut walk);
                    }
                }
                Some(Kind::Text) if self.language != Language::Shell => {
                    self.member_of_tls(at, open.last().copied(), &mut walk);
                }
                _ => {}
            }
        }
        if self.language == Language::Shell {
            for command in std::mem::take(&mut self.tls_commands) {
                self.command_of_tls(&command, &mut walk);
            }
        }
        let product = product(self.language, name);
        walk.places
            .iter()
            .filter_map(|place| policy(place, product))
            .collect()
    }

    /// Keep a command whose options are read here.
    pub(super) fn keep_for_tls(&mut self, at: usize, words: Vec<usize>) {
        let name = self.text(at);
        if is_command(name.rsplit('/').next().unwrap_or(name)) {
            let mut command = vec![at];
            command.extend(words);
            self.tls_commands.push(command);
        }
    }

    /// The bodies of the functions of the file.
    pub(super) fn bodies(&self) -> Vec<(Range<usize>, Option<usize>)> {
        let mut bodies: Vec<(Range<usize>, Option<usize>)> = Vec::new();
        if self.language == Language::Ruby {
            // `def` begins one, and the next one ends it.
            for at in (0..self.tokens.len()).filter(|at| self.word(*at) == Some("def")) {
                if let Some((last, _)) = bodies.last_mut() {
                    last.end = at;
                }
                bodies.push((at..self.tokens.len(), None));
            }
            return bodies;
        }
        let mut around: Vec<usize> = Vec::new();
        for at in 0..self.tokens.len() {
            if !self.is_sign(at, "{") {
                continue;
            }
            let Some(close) = self.closes(at) else {
                continue;
            };
            while around
                .last()
                .and_then(|n| bodies.get(*n))
                .is_some_and(|(body, _)| body.end < at)
            {
                around.pop();
            }
            if self.is_body(at) {
                bodies.push((at..close, around.last().copied()));
                around.push(bodies.len() - 1);
            }
        }
        bodies
    }

    /// Whether a bracket opens the body of a function: brackets stand before
    /// it, and no word of a condition or a loop.
    fn is_body(&self, open: usize) -> bool {
        let mut brackets = false;
        let mut at = open;
        for _ in 0..40 {
            let Some(before) = self.before(at) else {
                break;
            };
            at = before;
            match self.kind(at) {
                Some(Kind::Sign) => match self.text(at) {
                    ")" => {
                        brackets = true;
                        at = self.opens(at).unwrap_or(at);
                    }
                    ";" | "{" | "}" => break,
                    _ => {}
                },
                Some(Kind::Word) => match self.text(at) {
                    "fn" | "func" | "function" | "fun" | "def" | "sub" => return true,
                    "if" | "for" | "while" | "switch" | "match" | "catch" | "else" | "loop"
                    | "elseif" | "elsif" | "unless" | "until" | "foreach" | "synchronized"
                    | "when" | "guard" | "with" | "class" | "struct" | "interface" | "enum"
                    | "impl" | "extension" | "namespace" => return false,
                    _ => {}
                },
                _ => {}
            }
        }
        brackets
    }

    /// The names of the file with the places where they get a value.
    fn given_to_tls(&self) -> HashMap<&'a str, Vec<Given>> {
        let mut values: HashMap<&'a str, Vec<Given>> = HashMap::new();
        for at in 1..self.tokens.len() {
            if !self.is_sign(at, "=")
                || self.is_sign(at + 1, "=")
                || self.is_sign(at + 1, ">")
                || self.is_sign(at + 1, "~")
            {
                continue;
            }
            let mut name = at - 1;
            let mut adds = false;
            if self.kind(name) == Some(Kind::Sign) {
                match self.text(name) {
                    "+" | "|" | "." => {
                        adds = true;
                        name = name.saturating_sub(1);
                    }
                    ":" => name = name.saturating_sub(1),
                    // `String p[] = `
                    "]" => name = self.opens(name).unwrap_or(0).saturating_sub(1),
                    _ => continue,
                }
            }
            // A type behind the name: `let p: [String] = `, `val p: Array<..>`.
            if self.kind(name) != Some(Kind::Word) || self.is_type_behind_name(name) {
                match self.typed_name(name) {
                    Some(typed) => name = typed,
                    None if self.kind(name) != Some(Kind::Word) => continue,
                    None => {}
                }
            }
            let Some(word) = self.word(name) else {
                continue;
            };
            let places = values.entry(word).or_default();
            if places.len() < 16 {
                places.push(Given { at: at + 1, adds });
            }
        }
        values
    }

    fn is_type_behind_name(&self, last: usize) -> bool {
        self.before(last)
            .is_some_and(|before| self.is_sign(before, ":") || self.is_sign(before, "."))
            && matches!(
                self.language,
                Language::Java | Language::JavaScript | Language::Rust | Language::Swift
            )
    }

    /// The end of the value that starts at a place: a comma, the end of the
    /// statement or of the bracket around it.
    pub(super) fn end_of_tls_value(&self, from: usize) -> usize {
        let most = self.tokens.len().min(from.saturating_add(MOST_OF_VALUE));
        let mut at = from;
        while at < most {
            match self.kind(at) {
                Some(Kind::Sign) => match self.text(at) {
                    "(" | "[" | "{" => {
                        at = self.closes(at).map_or(at + 1, |close| close + 1);
                        continue;
                    }
                    "," | ";" | ")" | "]" | "}" => return at,
                    _ => {}
                },
                Some(Kind::LineEnd) => {
                    // `[Net.SecurityProtocolType]::Tls12 -bor` goes on.
                    let goes_on = at == from
                        || at.checked_sub(1).is_some_and(|last| {
                            self.kind(last) == Some(Kind::Sign)
                                && !matches!(self.text(last), ")" | "]" | "}")
                                || self.word(last).is_some_and(|word| word == "bor")
                        });
                    if !goes_on {
                        return at;
                    }
                }
                Some(Kind::Word) if at > from && self.begins_a_line(at) => return at,
                _ => {}
            }
            at += 1;
        }
        most
    }

    /// Whether a word begins a statement of its own on a new line, in the
    /// languages that need no sign at its end and have no token for it.
    fn begins_a_line(&self, at: usize) -> bool {
        matches!(self.language, Language::JavaScript | Language::Java)
            && at.checked_sub(1).is_some_and(|last| {
                self.line(last) < self.line(at)
                    && (self.kind(last) != Some(Kind::Sign)
                        || matches!(self.text(last), ")" | "]" | "}"))
                    && self.word(last).is_none_or(|word| {
                        !matches!(word, "return" | "new" | "else" | "if" | "in" | "of")
                    })
            })
    }

    /// The text of an expression, as the name of an object.
    fn written(&self, part: Range<usize>) -> String {
        let end = part.end.min(part.start.saturating_add(12));
        (part.start..end)
            .filter(|at| !(self.is_sign(*at, "&") || self.is_sign(*at, "*")))
            .map(|at| self.text(at))
            .collect()
    }

    /// The name that the statement around a place gives its value to.
    fn receiver_of_call(&self, at: usize) -> Option<String> {
        let mut at = at;
        for _ in 0..60 {
            let last = at.checked_sub(1)?;
            if self.kind(last) == Some(Kind::LineEnd) {
                return None;
            }
            if self.kind(last) == Some(Kind::Sign) {
                match self.text(last) {
                    ";" | "{" | "}" => return None,
                    "=" => {
                        let name = last.checked_sub(1).filter(|at| self.word(*at).is_some())?;
                        let (_, start) = self.path(name);
                        return Some(self.written(start..name + 1));
                    }
                    ")" | "]" => {
                        at = self.opens(last)?;
                        continue;
                    }
                    _ => {}
                }
            }
            at = last;
        }
        None
    }

    /// The object that a method is called on, over a chain of calls.
    fn object_of_method(&self, method: usize) -> String {
        let mut at = method;
        let mut called = false;
        for _ in 0..200 {
            let Some(before) = self.joined(at).and_then(|joint| self.before(joint)) else {
                break;
            };
            match self.kind(before) {
                Some(Kind::Word) => at = before,
                Some(Kind::Sign) => {
                    // `f(x)?.g()` of Rust and Kotlin
                    let close = if self.is_sign(before, "?") || self.is_sign(before, "!") {
                        before.saturating_sub(1)
                    } else {
                        before
                    };
                    let Some(open) = self.opens(close) else {
                        break;
                    };
                    called = true;
                    match self.before(open) {
                        Some(name) if self.kind(name) == Some(Kind::Word) => at = name,
                        _ => {
                            at = open;
                            break;
                        }
                    }
                }
                _ => break,
            }
        }
        if at == method {
            return self.receiver_of_call(method).unwrap_or_default();
        }
        if !called {
            let (parts, _) = self.path(method);
            let owner = parts.get(..parts.len().saturating_sub(1));
            return owner.unwrap_or_default().join(".");
        }
        // `builder.min(..).max(..)` goes on with an object that has a name.
        if self.is_joint(at + 1) && self.is_variable(at) {
            return self.text(at).to_string();
        }
        self.receiver_of_call(at).unwrap_or_else(|| format!("{at}"))
    }

    /// Whether a word is the name of a variable and not of a type or a module.
    fn is_variable(&self, at: usize) -> bool {
        let first = self.text(at).chars().next().unwrap_or('A');
        (first.is_lowercase() || matches!(first, '$' | '@' | '_')) && !self.is_sign(at + 1, ":")
    }

    fn call_of_a_library(&mut self, at: usize, walk: &mut Walk<'a>) {
        let word = self.text(at);
        // `Net::SSLeay::CTX_set_min_proto_version` of Perl
        let of_perl;
        let mut name = word;
        if self.language == Language::Perl {
            let (parts, _) = self.path(at);
            if parts.contains(&"SSLeay") {
                of_perl = format!("SSL_{word}");
                name = &of_perl;
            }
        }
        let rows = CALLS.get(&self.language).and_then(|calls| calls.get(name));
        let method = self.language.calls_c().then(|| method_of_c(name)).flatten();
        let special = matches!(
            (self.language, name),
            (Language::Java, "getInstance" | "setProperty")
                | (Language::Ruby, "new")
                | (
                    _,
                    "SSL_CONF_cmd"
                        | "curl_easy_setopt"
                        | "curl_setopt"
                        | "setopt"
                        | "WinHttpSetOption"
                        | "stream_context_set_option"
                )
        );
        if rows.is_none() && method.is_none() && !special {
            return;
        }
        let function = walk.function(at);
        let (parts, start) = self.path(at);
        // The method of an object is called, not declared.
        let declared =
            !self.is_joint_before(at) && self.is_declared(start, at, u32::from(function > 0));
        if declared
            || (parts.len() == 1 && self.own.contains(&self.folded(word)))
            || self.is_class_of_its_own(&parts)
        {
            return;
        }
        let parts: Vec<String> = parts.iter().map(|part| (*part).to_string()).collect();
        let owner = parts
            .len()
            .checked_sub(2)
            .and_then(|n| parts.get(n))
            .map_or("", String::as_str);
        let arguments = self.arguments(at);
        if let Some(version) = method {
            // `ctx = SSL_CTX_new(TLSv1_method())`. `TLS_method()` names no
            // version.
            if !matches!(version, Named::Version(_)) {
                return;
            }
            let mut told = Told::default();
            told.version(version);
            let object = self
                .receiver_of_call(start)
                .or_else(|| self.object_beside(start))
                .unwrap_or_default();
            walk.add(
                function,
                object,
                Setting {
                    line: self.line(at),
                    says: Says::Only,
                    told,
                },
            );
            return;
        }
        if special {
            let (object, says, value) = match name {
                "getInstance" if owner == "SSLContext" => {
                    let object = self
                        .receiver_of_call(start)
                        .unwrap_or_else(|| format!("{at}"));
                    (object, Says::Also, arguments.first().cloned())
                }
                "setProperty" if matches!(owner, "System" | "Security") => {
                    let Some(property) = arguments
                        .first()
                        .filter(|part| part.len() == 1)
                        .and_then(|part| self.plain_text(part.start))
                    else {
                        return;
                    };
                    let Some((_, says)) = PROPERTIES.iter().find(|(name, _)| *name == property)
                    else {
                        return;
                    };
                    let side = property.rsplit_once('.').map_or("", |(side, _)| side);
                    (side.to_string(), *says, arguments.get(1).cloned())
                }
                // `OpenSSL::SSL::SSLContext.new(:TLSv1)`
                "new" if owner == "SSLContext" => {
                    let object = self
                        .receiver_of_call(start)
                        .unwrap_or_else(|| format!("{at}"));
                    (object, Says::Only, arguments.first().cloned())
                }
                "SSL_CONF_cmd" => {
                    let command = arguments
                        .get(1)
                        .filter(|part| part.len() == 1)
                        .and_then(|part| self.plain_text(part.start))
                        .map(|name| name.trim_start_matches('-').to_ascii_lowercase());
                    let Some((_, says)) = COMMANDS
                        .iter()
                        .find(|(name, _)| Some(*name) == command.as_deref())
                    else {
                        return;
                    };
                    let object = arguments.first().cloned().map(|part| self.written(part));
                    (object.unwrap_or_default(), *says, arguments.get(2).cloned())
                }
                "stream_context_set_option" => {
                    let option = arguments
                        .get(2)
                        .filter(|part| part.len() == 1)
                        .and_then(|part| self.plain_text(part.start));
                    let Some((says, _)) = option.and_then(|name| member(self.language, name))
                    else {
                        return;
                    };
                    let object = arguments.first().cloned().map(|part| self.written(part));
                    (object.unwrap_or_default(), says, arguments.get(3).cloned())
                }
                _ => {
                    // The option stands in one argument, its value in the
                    // next one.
                    let found = arguments.iter().enumerate().find_map(|(n, part)| {
                        let word = self.word(part.start).filter(|_| part.len() == 1)?;
                        let (_, says) = OPTIONS.iter().find(|(name, _)| *name == word)?;
                        Some((n, *says))
                    });
                    let Some((n, says)) = found else {
                        return;
                    };
                    let object = if n == 0 {
                        self.object_of_method(at)
                    } else {
                        arguments
                            .first()
                            .cloned()
                            .map(|part| self.written(part))
                            .unwrap_or_default()
                    };
                    (object, says, arguments.get(n + 1).cloned())
                }
            };
            if let Some(value) = value {
                self.take_tls(walk, function, object, says, true, at, value);
            }
            return;
        }
        for (_, argument, says, sure) in rows.into_iter().flatten().copied() {
            let value = if argument == ALL {
                match (arguments.first(), arguments.last()) {
                    (Some(first), Some(last)) => Some(first.start..last.end),
                    _ => None,
                }
            } else {
                arguments.get(argument).cloned()
            };
            let Some(value) = value else {
                continue;
            };
            let of_c = OF_C.iter().any(|(known, ..)| *known == name);
            let object = if of_c {
                arguments
                    .first()
                    .cloned()
                    .map(|part| self.written(part))
                    .unwrap_or_default()
            } else {
                self.object_of_method(at)
            };
            self.take_tls(walk, function, object, says, sure, at, value);
        }
    }

    /// The first argument of the call around a place, when that is a name:
    /// `SSL_CTX_set_ssl_version(ctx, TLSv1_method())`.
    fn object_beside(&self, at: usize) -> Option<String> {
        let open = (at.saturating_sub(40)..at)
            .rev()
            .find(|open| self.is_sign(*open, "(") && self.closes(*open) > Some(at))?;
        let first = self
            .parts(open + 1, self.closes(open)?)
            .into_iter()
            .next()?;
        (!first.contains(&at)).then(|| self.written(first))
    }

    /// `ctx.min_version = :TLS1`, `minVersion: 'TLSv1'`,
    /// `'crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_0_CLIENT`.
    fn member_of_tls(&mut self, at: usize, open: Option<usize>, walk: &mut Walk<'a>) {
        let text = match self.kind(at) {
            Some(Kind::Word) => self.text(at),
            _ => match self.plain_text(at) {
                Some(text) => text,
                None => return,
            },
        };
        let name = text.trim_start_matches(['$', '-']);
        let Some((says, sure)) = member(self.language, name) else {
            return;
        };
        let joint = at + 1;
        let assigns = |at: usize| {
            self.is_sign(at, "=") && !self.is_sign(at + 1, "=") && !self.is_sign(at + 1, "~")
        };
        let (value, assigned, adds) = if self.is_sign(joint, "=") && self.is_sign(joint + 1, ">") {
            (joint + 2, false, false)
        } else if assigns(joint) {
            (joint + 1, true, false)
        } else if (self.is_sign(joint, "|") || self.is_sign(joint, "+")) && assigns(joint + 1) {
            (joint + 2, true, true)
        } else if self.is_sign(joint, ":")
            // `ssl_version: :TLSv1` of Ruby, and not `ssl_version::X`.
            && !(self.is_sign(joint + 1, ":") && self.follows_closely(joint + 1))
            && !matches!(
                self.language,
                Language::C | Language::Java | Language::PowerShell
            )
        {
            (joint + 1, false, false)
        } else if self.language == Language::PowerShell
            && name.eq_ignore_ascii_case("SslProtocol")
            && at
                .checked_sub(1)
                .is_some_and(|before| self.is_sign(before, "-"))
        {
            // `Invoke-WebRequest -SslProtocol Tls12`
            (joint, false, false)
        } else {
            return;
        };
        if self.kind(at) == Some(Kind::Text) && assigned {
            return;
        }
        let end = self.end_of_tls_value(value);
        if end <= value {
            return;
        }
        let config = self
            .tokens
            .get(at)
            .and_then(|token| walk.of_go.get(&token.start()));
        let renamed = self.language == Language::Go && !assigned && self.is_renamed_config(open);
        // A field of a config of TLS is one of TLS, whatever its value is.
        let sure = sure || renamed || config.is_some();
        let object = if let Some(config) = config {
            format!("config {config}")
        } else if assigned && self.is_joint_before(at) {
            let (parts, _) = self.path(at);
            parts
                .get(..parts.len().saturating_sub(1))
                .unwrap_or_default()
                .join(".")
        } else if assigned {
            // A variable with this name, or an argument: `f(protocols = ...)`.
            let inside = open.filter(|open| self.is_sign(*open, "("));
            match inside {
                Some(open) => format!("{open}"),
                None if sure && self.language != Language::Java => String::new(),
                None => return,
            }
        } else {
            open.map_or_else(String::new, |open| format!("{open}"))
        };
        // A `tls.Config{...}` whose values are written out has its own reader.
        if self.language == Language::Go && !assigned && !renamed && config.is_none() {
            return;
        }
        let function = walk.function(at);
        if adds {
            walk_add(self, walk, function, object, says, sure, at, value..end);
            return;
        }
        self.take_tls(walk, function, object, says, sure, at, value..end);
    }

    /// `t.Config{` with `import t "crypto/tls"`.
    fn is_renamed_config(&self, open: Option<usize>) -> bool {
        let Some(name) = open.and_then(|open| self.before(open)) else {
            return false;
        };
        let (parts, _) = self.path(name);
        match parts.as_slice() {
            [package, "Config"] => {
                *package != "tls"
                    && self
                        .imports
                        .get(*package)
                        .is_some_and(|import| import == "crypto/tls")
            }
            _ => false,
        }
    }

    /// Read a value and keep it with the settings of its object.
    #[allow(clippy::too_many_arguments)]
    fn take_tls(
        &self,
        walk: &mut Walk<'a>,
        function: usize,
        object: String,
        says: Says,
        sure: bool,
        at: usize,
        value: Range<usize>,
    ) {
        let mut told = Told::default();
        self.read_value(says, value, 0, walk, &mut told);
        if let Some(told) = settled(says, sure, told) {
            walk.add(
                function,
                object,
                Setting {
                    line: self.line(at),
                    says,
                    told,
                },
            );
        }
    }

    /// What an expression says.
    fn read_value(
        &self,
        says: Says,
        part: Range<usize>,
        steps: u32,
        walk: &Walk<'a>,
        told: &mut Told,
    ) {
        let end = part.end.min(part.start.saturating_add(MOST_OF_VALUE));
        let of_versions = says.of_versions() || matches!(says, Says::Off | Says::Disabled);
        let mut at = part.start;
        while at < end {
            let here = at;
            at += 1;
            match self.kind(here) {
                Some(Kind::Text) => match self.plain_text(here) {
                    Some(text) if of_versions => self.versions_in_text(says, text, told),
                    Some(text) => {
                        if told.names.len() < MOST_OF_VALUE {
                            told.names.push((self.line(here), text.to_string()));
                        }
                    }
                    None => told.open = true,
                },
                Some(Kind::Number) => {
                    let number = super::number(self.text(here));
                    let named =
                        number.and_then(|number| version_of_number(says, self.language, number));
                    if self.language == Language::PowerShell && of_versions {
                        match number.and_then(versions_of_flags) {
                            Some(versions) => told.versions.extend(versions),
                            None => told.open = true,
                        }
                    } else if let (Some(named), true) = (named, of_versions) {
                        told.version(named);
                    } else if of_versions || self.language == Language::Go {
                        // `[]uint16{0x0005}`: the names of suites are known,
                        // and not their numbers.
                        told.open = true;
                    }
                }
                Some(Kind::Sign) => match self.text(here) {
                    // `tls.VersionTLS12 - 1`, `<-versions`
                    sign if self.language == Language::Go
                        && !matches!(sign, "(" | ")" | "[" | "]" | "{" | "}" | "," | ".") =>
                    {
                        told.open = true;
                    }
                    "," => told.listed = true,
                    "?" if !matches!(self.language, Language::Rust | Language::Java)
                        || self.is_choice(here, end) =>
                    {
                        told.choice = true;
                    }
                    // `ANY_CLIENT & ~(SSLv3_CLIENT | TLSv1_0_CLIENT)`: these
                    // two are switched off.
                    "~" if matches!(says, Says::Versions | Says::Words) && steps < MOST_STEPS => {
                        let (part, behind) = self.behind_a_tilde(at, end);
                        at = behind.max(at);
                        let mut out = Told::default();
                        self.read_value(says, part, steps + 1, walk, &mut out);
                        told.open |= out.open || out.library || out.choice || !out.off.is_empty();
                        told.off.extend(out.versions);
                        told.versions.retain(|version| !told.off.contains(version));
                    }
                    "~" => {
                        // `~SSL_OP_NO_SSLv3` takes an option back.
                        told.open = true;
                    }
                    _ => {}
                },
                Some(Kind::Word) => {
                    let word = self.text(here);
                    // The first part of a name says nothing: `tls.`,
                    // `SslVersion::`.
                    if self.is_joint(here + 1) {
                        // `[Net.ServicePointManager]::SecurityProtocol -bor`
                        continue;
                    }
                    if self.language == Language::Go {
                        at = self.word_of_go(says, here, end, steps, walk, told);
                        continue;
                    }
                    if is_wrapper(word) || self.is_sign(here, "[") {
                        told.listed |= matches!(word, "join" | "implode" | "qw");
                        continue;
                    }
                    if is_nothing(word) {
                        told.library = true;
                        continue;
                    }
                    if matches!(word, "if" | "else" | "unless" | "when" | "match" | "case") {
                        told.choice = true;
                        continue;
                    }
                    if self.word_of_value(says, word, here, told) {
                        continue;
                    }
                    if self.language == Language::PowerShell
                        && word.eq_ignore_ascii_case("SecurityProtocol")
                    {
                        told.adds = true;
                        continue;
                    }
                    let called = self.is_sign(here + 1, "(");
                    if called || steps >= MOST_STEPS {
                        told.open = true;
                        if called {
                            at = self.closes(here + 1).map_or(at, |close| close + 1);
                        }
                        continue;
                    }
                    match self.places_of(word, here, walk) {
                        Some(places) => {
                            for given in places {
                                let end = self.end_of_tls_value(given.at);
                                self.read_value(says, given.at..end, steps + 1, walk, told);
                            }
                        }
                        // `#define OLD_TLS TLS1_1_VERSION`
                        None => match self.behind_a_macro(here..here + 1) {
                            Some(value) if !value.is_empty() && told.macros < MOST_MACROS => {
                                told.macros += 1;
                                self.read_value(says, value, steps + 1, walk, told);
                            }
                            _ => told.open = true,
                        },
                    }
                }
                _ => {}
            }
        }
    }

    /// What a word in a value of Go says. Returns where the value goes on.
    fn word_of_go(
        &self,
        says: Says,
        here: usize,
        end: usize,
        steps: u32,
        walk: &Walk<'a>,
        told: &mut Told,
    ) -> usize {
        let word = self.text(here);
        let next = here + 1;
        let opens = |sign: &str| self.is_sign(next, sign);
        // `uint16(name)`, `[]tls.CurveID{...}`, `append(suites, name)`
        if (opens("(") || opens("{"))
            && matches!(
                word,
                "uint16" | "uint32" | "uint64" | "uint" | "int" | "CurveID" | "append"
            )
        {
            return next;
        }
        if word == "nil" {
            told.library = true;
            return next;
        }
        let is_constant = match says {
            Says::Least | Says::Most => go_config::is_version(word),
            Says::Suites => word.starts_with("TLS_"),
            _ => word.starts_with(|first: char| first.is_ascii_uppercase()),
        };
        if is_constant && self.word_of_value(says, word, here, told) {
            return next;
        }
        if opens("(") || opens("[") || opens("{") {
            // What a function gives back, or one of several values.
            told.open = true;
            return self.closes(next).map_or(next, |close| close + 1);
        }
        if matches!(word, "func" | "map" | "struct" | "interface" | "range") {
            told.open = true;
            return end;
        }
        match self.declared_once(here).filter(|_| steps < MOST_STEPS) {
            Some(value) => {
                let end = self.end_of_tls_value(value);
                self.read_value(says, value..end, steps + 1, walk, told);
            }
            None => told.open = true,
        }
        next
    }

    /// Whether a `?` belongs to a choice of two values, and is not the sign
    /// for a value that may be missing.
    fn is_choice(&self, at: usize, end: usize) -> bool {
        self.language == Language::Java
            && !self.is_sign(at + 1, ".")
            && !self.is_sign(at + 1, ":")
            && (at..end).any(|at| self.is_sign(at, ":"))
    }

    /// A name that says something by itself. `false` for one that does not.
    fn word_of_value(&self, says: Says, word: &str, at: usize, told: &mut Told) -> bool {
        let line = self.line(at);
        match says {
            Says::Off => {
                if let Some(version) = switched_off(word) {
                    told.off.push(version);
                    return true;
                }
                // The other options of the library say nothing of versions.
                let lower = word.to_ascii_lowercase();
                lower.starts_with("ssl_op_") || lower.starts_with("op_") || {
                    self.language == Language::Rust
                        && word.chars().all(|c| c.is_ascii_uppercase() || c == '_')
                }
            }
            Says::Suites | Says::List | Says::Suites13 => match suite_of(word) {
                Some(suite) => {
                    told.names.push((line, suite));
                    told.listed = true;
                    true
                }
                None => false,
            },
            Says::Groups => match group_of(word) {
                Some(group) => {
                    told.names.push((line, group));
                    told.listed = true;
                    true
                }
                None => false,
            },
            Says::Schemes => match scheme_of(word) {
                Some(scheme) => {
                    told.names.push((line, scheme));
                    told.listed = true;
                    true
                }
                None => false,
            },
            Says::Priority => false,
            _ => {
                if self.language == Language::PowerShell && word.eq_ignore_ascii_case("tls") {
                    told.version(Named::Version(Version::Tls10));
                    return true;
                }
                if let Some(minor) = word.strip_prefix("MBEDTLS_SSL_MINOR_VERSION_") {
                    let version = match minor {
                        "0" => Version::Ssl3,
                        "1" => Version::Tls10,
                        "2" => Version::Tls11,
                        "3" => Version::Tls12,
                        "4" => Version::Tls13,
                        _ => return false,
                    };
                    told.version(Named::Version(version));
                    return true;
                }
                let lower = word.to_ascii_lowercase();
                match version_of(word) {
                    Some(Named::Version(version)) if lower.contains("version_max_") => {
                        told.most = Some(version);
                        true
                    }
                    Some(named) => {
                        told.version(named);
                        true
                    }
                    None => false,
                }
            }
        }
    }

    /// The versions in a text: `"TLSv1,TLSv1.1"`, `'SSLv23:!SSLv3'`,
    /// `'TLSv1_method'`.
    fn versions_in_text(&self, says: Says, text: &str, told: &mut Told) {
        for word in text.split([',', ' ', ':', '|', ';']) {
            let word = word.trim();
            if word.is_empty() {
                continue;
            }
            let (off, name) = match word.strip_prefix(['!', '-']) {
                Some(name) => (true, name),
                None => (says == Says::Disabled, word.trim_start_matches('+')),
            };
            if says == Says::Words && name.eq_ignore_ascii_case("all") {
                told.library = true;
                continue;
            }
            let named = if self.language == Language::PowerShell && name.eq_ignore_ascii_case("tls")
            {
                Some(Named::Version(Version::Tls10))
            } else {
                version_of(name)
            };
            match (named, off) {
                (Some(Named::Version(version)), true) => told.off.push(version),
                (Some(_), true) => told.open = true,
                (Some(named), false) => told.version(named),
                (None, _) => told.open = true,
            }
        }
    }

    /// Where a name gets its value, as seen from a place: in the same
    /// function, or once in the file outside of the functions.
    fn places_of(&self, name: &str, at: usize, walk: &Walk<'a>) -> Option<Vec<Given>> {
        let given = walk.values.get(name)?;
        let function = walk.function(at);
        let of = |function: usize| -> Vec<Given> {
            given
                .iter()
                .filter(|given| walk.function(given.at) == function)
                .copied()
                .collect()
        };
        let mut places = of(function);
        if places.is_empty() && function > 0 {
            places = of(0);
        }
        let firsts = places.iter().filter(|given| !given.adds).count();
        (firsts == 1).then_some(places)
    }

    /// The options of `curl`, `wget`, `openssl s_client` and
    /// `openssl s_server`.
    fn command_of_tls(&self, command: &[usize], walk: &mut Walk<'a>) {
        let Some((first, words)) = command.split_first() else {
            return;
        };
        let name = self.text(*first);
        let name = name.rsplit('/').next().unwrap_or(name);
        let kind = words.first().map_or("", |at| self.text(*at));
        if name == "openssl" && !matches!(kind, "s_client" | "s_server" | "s_time") {
            return;
        }
        let mut n = 0;
        while let Some(at) = words.get(n).copied() {
            n += 1;
            let word = self.text(at);
            let (option, behind) = match word.split_once('=') {
                Some((option, value)) if option.starts_with("--") => (option, Some(value)),
                _ => (word, None),
            };
            let version = |says: Says, version: Version| {
                let mut told = Told::default();
                told.version(Named::Version(version));
                (says, told)
            };
            let fixed = match (name, option) {
                ("curl", "-1" | "--tlsv1" | "--tlsv1.0" | "--proxy-tlsv1") => {
                    Some(version(Says::Least, Version::Tls10))
                }
                ("curl", "--tlsv1.1") => Some(version(Says::Least, Version::Tls11)),
                ("curl", "--tlsv1.2") => Some(version(Says::Least, Version::Tls12)),
                ("curl", "--tlsv1.3") => Some(version(Says::Least, Version::Tls13)),
                ("curl", "-2" | "--sslv2") => Some(version(Says::Only, Version::Ssl2)),
                ("curl", "-3" | "--sslv3") => Some(version(Says::Only, Version::Ssl3)),
                ("openssl", "-ssl2") => Some(version(Says::Only, Version::Ssl2)),
                ("openssl", "-ssl3") => Some(version(Says::Only, Version::Ssl3)),
                ("openssl", "-tls1") => Some(version(Says::Only, Version::Tls10)),
                ("openssl", "-tls1_1") => Some(version(Says::Only, Version::Tls11)),
                ("openssl", "-tls1_2") => Some(version(Says::Only, Version::Tls12)),
                ("openssl", "-tls1_3") => Some(version(Says::Only, Version::Tls13)),
                ("openssl", option) if option.starts_with("-no_") => {
                    switched_off(option).map(|version| {
                        let told = Told {
                            off: vec![version],
                            ..Told::default()
                        };
                        (Says::Off, told)
                    })
                }
                _ => None,
            };
            let object = format!("{first}");
            if let Some((says, told)) = fixed {
                walk.add(
                    0,
                    object,
                    Setting {
                        line: self.line(at),
                        says,
                        told,
                    },
                );
                continue;
            }
            let says = match (name, option) {
                ("curl", "--tls-max") => Says::Most,
                ("curl", "--ciphers" | "--proxy-ciphers") => Says::List,
                ("curl", "--tls13-ciphers" | "--proxy-tls13-ciphers") => Says::Suites13,
                ("curl", "--curves") => Says::Groups,
                ("curl", "--sigalgs") => Says::Schemes,
                ("wget", "--secure-protocol") => Says::Only,
                ("wget", "--ciphers") => Says::List,
                ("openssl", "-cipher") => Says::List,
                ("openssl", "-ciphersuites") => Says::Suites13,
                ("openssl", "-groups" | "-curves") => Says::Groups,
                ("openssl", "-sigalgs") => Says::Schemes,
                ("openssl", "-min_protocol") => Says::Least,
                ("openssl", "-max_protocol") => Says::Most,
                _ => continue,
            };
            let mut told = Told::default();
            let mut says = says;
            let value = match behind {
                Some(value) => Some(value),
                None => {
                    let value = words.get(n).copied();
                    n += 1;
                    value.map(|at| match self.plain_text(at) {
                        Some(text) => text,
                        None => self.text(at),
                    })
                }
            };
            let Some(value) = value.map(|value| value.trim_matches(['"', '\''])) else {
                continue;
            };
            if value.contains(['$', '`']) {
                told.open = true;
            } else if says == Says::Only && value.contains(':') {
                says = Says::Priority;
                told.names.push((self.line(at), value.to_string()));
            } else if says == Says::Most && name == "curl" {
                // `--tls-max 1.2`
                match Version::parse(value) {
                    Some(version) => told.version(Named::Version(version)),
                    None => told.library = true,
                }
            } else if says.of_versions() {
                self.versions_in_text(says, value, &mut told);
            } else {
                told.names.push((self.line(at), value.to_string()));
            }
            if let Some(told) = settled(says, true, told) {
                walk.add(
                    0,
                    object,
                    Setting {
                        line: self.line(at),
                        says,
                        told,
                    },
                );
            }
        }
    }
}

/// `ctx.options |= OP_NO_SSLv3` goes on with the settings that are there.
#[allow(clippy::too_many_arguments)]
fn walk_add<'a>(
    code: &Code<'a>,
    walk: &mut Walk<'a>,
    function: usize,
    object: String,
    says: Says,
    sure: bool,
    at: usize,
    value: Range<usize>,
) {
    let mut told = Told {
        adds: true,
        ..Told::default()
    };
    code.read_value(says, value, 0, walk, &mut told);
    if let Some(told) = settled(says, sure, told) {
        walk.add(
            function,
            object,
            Setting {
                line: code.line(at),
                says,
                told,
            },
        );
    }
}

/// `TLSv1_1_server_method()`, `wolfSSLv3_client_method()`: a method for one
/// version, or for those of the library.
fn method_of_c(name: &str) -> Option<Named> {
    let bare = name.strip_prefix("wolf").unwrap_or(name);
    if !bare.ends_with("_method") || !(bare.starts_with("SSLv") || bare.starts_with("TLS")) {
        return None;
    }
    version_of(bare)
}

/// Keep of a value what it says for sure. `None` when it says nothing, or
/// when nothing in it shows that it is about TLS.
fn settled(says: Says, sure: bool, mut told: Told) -> Option<Told> {
    let known = match says {
        Says::Least | Says::Most | Says::Only | Says::Also | Says::Curl => {
            // One value: which of several it is, the file does not say.
            if told.choice || told.versions.len() > 1 {
                told.open = true;
            }
            if told.open {
                told.versions.clear();
                told.most = None;
            }
            !told.versions.is_empty() || told.most.is_some()
        }
        Says::Versions | Says::Words => {
            if told.choice {
                told.open = true;
                told.versions.clear();
                told.off.clear();
            }
            !told.versions.is_empty() || !told.off.is_empty()
        }
        Says::Off | Says::Disabled => {
            if says == Says::Disabled {
                let versions = std::mem::take(&mut told.versions);
                told.off.extend(versions);
            }
            // What it switches off beside these is not said.
            told.open = false;
            !told.off.is_empty() && !told.choice
        }
        Says::Suites => {
            // A text with several names, as a property holds them.
            let names = std::mem::take(&mut told.names);
            for (line, text) in names {
                for name in text.split([',', ':', ' ']).filter(|name| !name.is_empty()) {
                    match suite_of(name) {
                        Some(suite) => told.names.push((line, suite)),
                        None => told.open = true,
                    }
                }
            }
            !told.names.is_empty()
        }
        Says::Groups | Says::Schemes => {
            let names = std::mem::take(&mut told.names);
            for (line, text) in names {
                for name in text.split([',', ':', '/', ' ']) {
                    let known = match says {
                        Says::Groups => group_of(name),
                        _ => scheme_of(name),
                    };
                    match known {
                        Some(known) => told.names.push((line, known)),
                        None if name.is_empty() => {}
                        None if name.eq_ignore_ascii_case("auto") => told.library = true,
                        None => told.open = true,
                    }
                }
            }
            !told.names.is_empty()
        }
        Says::List | Says::Suites13 | Says::Priority => {
            let line = told.names.first().map_or(0, |(line, _)| *line);
            let texts: Vec<&str> = told
                .names
                .iter()
                .map(|(_, text)| text.as_str())
                .filter(|text| !told.listed || !text.trim_matches([':', ',', ' ']).is_empty())
                .collect();
            let whole = texts.join(if told.listed { ":" } else { "" });
            let is_list = match says {
                Says::Priority => is_priority(&whole),
                _ => is_cipher_list(&whole),
            };
            if told.choice || (!is_list && !whole.is_empty()) {
                told.open = true;
            }
            told.names.clear();
            if is_list && !told.choice {
                told.names.push((line, whole));
            }
            !told.names.is_empty()
        }
    };
    if known {
        return Some(told);
    }
    (sure && told.open).then_some(told)
}

/// Whether a text is a priority text of GnuTLS, and can be shown.
fn is_priority(text: &str) -> bool {
    text.chars()
        .all(|c| c.is_ascii_alphanumeric() || "_+-!@%=:., ".contains(c))
        && directory::is_priority(text)
}

/// What the program is called in a report.
fn product(language: Language, name: &str) -> &'static str {
    let ending = name
        .rsplit_once('.')
        .map_or(String::new(), |(_, ending)| ending.to_ascii_lowercase());
    match (language, ending.as_str()) {
        (Language::C, "m" | "mm") => "Objective-C program",
        (Language::C, "cc" | "cpp" | "cxx" | "c++" | "hh" | "hpp" | "hxx" | "h++") => "C++ program",
        (Language::C, _) => "C program",
        (Language::Java, "kt" | "kts") => "Kotlin program",
        (Language::Java, "scala" | "sc") => "Scala program",
        (Language::Java, "groovy" | "gvy" | "gradle") => "Groovy program",
        (Language::Java, _) => "Java program",
        (Language::Go, _) => "Go program",
        (Language::Rust, _) => "Rust program",
        (Language::JavaScript, _) => "JavaScript program",
        (Language::Php, _) => "PHP program",
        (Language::Perl, _) => "Perl program",
        (Language::Ruby, _) => "Ruby program",
        (Language::Swift, _) => "Swift program",
        (Language::Shell, _) => "shell script",
        (Language::PowerShell, _) => "PowerShell script",
        _ => "program",
    }
}

/// The settings of one object as the reader of configuration files holds
/// them.
fn policy(place: &Place, product: &'static str) -> Option<Policy> {
    let line = place.settings.iter().map(|setting| setting.line).min()?;
    let mut policy = Policy::of_program(product, line);
    let mut open = false;
    let mut settles = false;
    let mut most = None;
    let mut off: Vec<Version> = Vec::new();
    for setting in &place.settings {
        let told = &setting.told;
        let line = setting.line;
        if setting.says.of_versions() && told.open {
            open |= told.versions.is_empty() || setting.says == Says::Versions;
        }
        off.extend(&told.off);
        match setting.says {
            Says::Least | Says::Curl => {
                for version in &told.versions {
                    // curl knows no "or later" for the two oldest.
                    if setting.says == Says::Curl && *version < Version::Tls10 {
                        policy.version(*version);
                    } else {
                        policy.at_least(*version);
                    }
                    settles = true;
                }
                most = most.or(told.most);
            }
            Says::Most => most = told.versions.first().copied().or(most),
            Says::Versions | Says::Only | Says::Words => {
                for version in &told.versions {
                    if told.adds {
                        policy.also(*version);
                    } else {
                        policy.version(*version);
                        settles = true;
                    }
                }
            }
            Says::Also => {
                for version in &told.versions {
                    policy.also(*version);
                    policy.note(
                        "tls.versions.note",
                        "the version that the program asks for: the library can allow others beside it",
                    );
                }
            }
            Says::Off | Says::Disabled => {}
            Says::List => {
                for (line, list) in &told.names {
                    policy.cipher_list(*line, list);
                }
                if told.names.is_empty() {
                    policy.note("tls.cipherList", AT_RUN_TIME);
                }
            }
            Says::Suites13 => {
                for (line, list) in &told.names {
                    policy.suites13(*line, list);
                }
                if told.names.is_empty() {
                    policy.note("tls.cipherSuites13", AT_RUN_TIME);
                }
            }
            Says::Suites => {
                for (line, name) in &told.names {
                    policy.suite(*line, name);
                }
                if told.open {
                    policy.note("tls.cipherSuites.note", PARTLY);
                }
            }
            Says::Groups => {
                for (line, name) in &told.names {
                    policy.groups(*line, name);
                }
                if told.open {
                    policy.note("tls.groups.note", PARTLY);
                }
            }
            Says::Schemes => {
                for (line, name) in &told.names {
                    policy.signature_schemes(*line, name);
                }
                if told.open {
                    policy.note("tls.signatureSchemes.note", PARTLY);
                }
            }
            Says::Priority => {
                for (_, text) in &told.names {
                    directory::priority(&mut policy, line, text);
                }
                if told.names.is_empty() {
                    policy.note("tls.priority", AT_RUN_TIME);
                }
            }
        }
    }
    if let Some(most) = most {
        policy.at_most(most);
        if !settles {
            // The highest version is one that is allowed.
            policy.also(most);
        }
    }
    off.sort_unstable();
    off.dedup();
    if !off.is_empty() {
        if settles {
            for version in &off {
                policy.without(*version);
            }
        }
        let names: Vec<&str> = off.iter().map(|version| version.label()).collect();
        policy.note("tls.versions.off", names.join(", "));
    }
    if open {
        policy.note("tls.versions", AT_RUN_TIME);
    }
    Some(policy)
}

/// What is said of a list of which a part is not settled.
const PARTLY: &str = "a part of the list is chosen at run time or has a name that is not known";

#[cfg(test)]
mod tests {
    use crate::fsio::FileView;
    use crate::limits::Limits;
    use crate::model::{AssetKind, Found};
    use crate::readers::Ctx;

    /// What the reader of programs and the one of configuration files find.
    fn scan(name: &str, text: &str) -> Found {
        let limits = Limits::default();
        let mut view = FileView::from_bytes(name, text.as_bytes().to_vec(), &limits);
        let cx = Ctx {
            limits: &limits,
            now_unix: 1_700_000_000,
        };
        let mut out = Found::new();
        crate::readers::code::read(&mut view, &cx, &mut out).unwrap();
        crate::readers::tlsconf::read(&mut view, &cx, &mut out).unwrap();
        out
    }

    /// The settings of a program: the name of each entry without the file,
    /// with its line and the versions.
    fn of(name: &str, text: &str) -> Vec<String> {
        let found = scan(name, text);
        found
            .assets
            .iter()
            .filter(|asset| matches!(asset.kind, AssetKind::Protocol(_)))
            .map(|asset| {
                let (what, _) = asset.name.split_once(" settings: ").unwrap();
                format!("{what}@{}", asset.occurrences[0].line.unwrap())
            })
            .collect()
    }

    fn property(name: &str, text: &str, property: &str) -> Vec<String> {
        scan(name, text)
            .assets
            .iter()
            .filter(|asset| matches!(asset.kind, AssetKind::Protocol(_)))
            .filter_map(|asset| asset.properties.get(property).cloned())
            .collect()
    }

    fn algorithms(name: &str, text: &str) -> Vec<String> {
        let mut names: Vec<String> = scan(name, text)
            .assets
            .iter()
            .filter(|asset| matches!(asset.kind, AssetKind::Algorithm(_)))
            .map(|asset| asset.name.clone())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn a_macro_of_c_in_a_call_of_tls() {
        let versions = |macros: &str, argument: &str| {
            let text = format!(
                "#include <openssl/ssl.h>\n{macros}\nvoid f(SSL_CTX *ctx) {{ \
                 SSL_CTX_set_min_proto_version(ctx, {argument}); }}\n"
            );
            property("a.c", &text, "tls.versions")
        };
        let plain = versions("", "TLS1_1_VERSION");
        assert_eq!(plain, ["TLS 1.1, TLS 1.2, TLS 1.3"; 3]);
        for macros in [
            "#define OLD TLS1_1_VERSION",
            "#define OLD (TLS1_1_VERSION)",
            "#  define OLD \\\n  TLS1_1_VERSION",
            "#define OLD OLDER\n#define OLDER TLS1_1_VERSION",
            "#ifndef OLD\n#define OLD TLS1_1_VERSION /* for TLS1_VERSION */\n#endif",
            "#undef OLD\n#define OLD TLS1_1_VERSION",
            "// #define OLD TLS1_VERSION\n#define OLD TLS1_1_VERSION",
            "#define OLD 0x0302",
        ] {
            assert_eq!(versions(macros, "OLD"), plain, "{macros}");
        }
        for macros in [
            "",
            "// #define OLD TLS1_1_VERSION",
            "const char *s = \"#define OLD TLS1_1_VERSION\";",
            "#ifdef A\n#define OLD TLS1_1_VERSION\n#else\n#define OLD TLS1_VERSION\n#endif",
            "#define OLD TLS1_1_VERSION\n#undef OLD\n#define OLD TLS1_VERSION",
            "#define OLD TLS1_1_VERSION\n#undef OLD",
            "#define OLD(x) TLS1_1_VERSION",
            "#define OLD",
            "#define OLD OLD",
            "#define OLD OLDER\n#define OLDER OLD",
        ] {
            assert_eq!(versions(macros, "OLD"), ["chosen at run time"], "{macros}");
        }
        // The definition of another function counts as well, and one that is
        // taken back behind the call.
        let inside = "void g(void) {\n#define OLD TLS1_1_VERSION\n}";
        assert_eq!(versions(inside, "OLD"), plain);
        let later = "#define OLD TLS1_1_VERSION\nvoid f(SSL_CTX *c) { \
                     SSL_CTX_set_min_proto_version(c, OLD); }\n#undef OLD\n";
        assert_eq!(property("a.c", later, "tls.versions"), plain);
    }

    #[test]
    fn macros_in_macros_are_followed_within_a_limit() {
        let mut text = "#define A0 TLS1_VERSION\n".to_string();
        for n in 1..6 {
            let value = format!("A{} ", n - 1).repeat(60);
            text.push_str(&format!("#define A{n} {value}\n"));
        }
        text.push_str("void f(SSL_CTX *ctx) {\n");
        for _ in 0..300 {
            text.push_str("SSL_CTX_set_min_proto_version(ctx, A3);\n");
            text.push_str("CryptGenKey(p, CALG_RSA_KEYX, A3, &k);\n");
        }
        text.push_str("}\n");
        let start = crate::worktime::used();
        scan("a.c", &text);
        assert!(crate::worktime::used() - start < std::time::Duration::from_secs(4));
    }

    #[test]
    fn lists_behind_a_macro_of_c() {
        for (macros, call, plain) in [
            (
                "#define SUITES \"DES-CBC3-SHA:RC4-SHA\"",
                "SSL_CTX_set_cipher_list(ctx, SUITES);",
                "SSL_CTX_set_cipher_list(ctx, \"DES-CBC3-SHA:RC4-SHA\");",
            ),
            (
                "#define SUITES \"DES-CBC3-SHA\" \\\n  \":RC4-SHA\"",
                "SSL_CTX_set_cipher_list(ctx, SUITES);",
                "SSL_CTX_set_cipher_list(ctx, \"DES-CBC3-SHA:RC4-SHA\");",
            ),
            (
                "#define GROUPS \"P-256:X25519\"",
                "SSL_CTX_set1_groups_list(ctx, GROUPS);",
                "SSL_CTX_set1_groups_list(ctx, \"P-256:X25519\");",
            ),
        ] {
            let text =
                |macros: &str, call: &str| format!("{macros}\nvoid f(SSL_CTX *ctx) {{ {call} }}\n");
            let want = algorithms("a.c", &text("", plain));
            assert!(want.len() > 1, "{want:?}");
            assert_eq!(algorithms("a.c", &text(macros, call)), want, "{macros}");
            let twice = format!("{macros}\n#undef SUITES\n#undef GROUPS\n{macros}");
            assert!(algorithms("a.c", &text(&twice, call)).is_empty());
        }
    }

    fn c(body: &str) -> Vec<String> {
        of("f.c", &format!("void f(void) {{\n{body}\n}}\n"))
    }

    #[test]
    fn every_name_of_the_tables_passes_the_quick_look() {
        let calls = [super::OF_C, super::OF_JAVA, super::OF_RUST, super::OF_PHP];
        let names = calls
            .iter()
            .flat_map(|calls| calls.iter())
            // Only an option that switches a version off says something.
            .filter(|(_, _, says, _)| *says != super::Says::Off)
            // A general name, which counts beside one of the others.
            .filter(|(name, ..)| *name != "ciphers")
            .map(|(name, ..)| (*name).to_string());
        let more = [super::OPTIONS, super::COMMANDS, super::PROPERTIES];
        let more = more
            .iter()
            .flat_map(|names| names.iter())
            .map(|(name, _)| format!("SSL_CONF_cmd(c, \"{name}\")"));
        for name in names.chain(more) {
            assert!(
                super::mentions(super::Language::C, name.as_bytes()),
                "{name}"
            );
        }
        for name in super::PROPERTIES.iter().chain(super::OPTIONS) {
            assert!(
                super::mentions(super::Language::Java, name.0.as_bytes()),
                "{name:?}"
            );
        }
    }

    #[test]
    fn versions_in_c() {
        for (text, want) in [
            ("SSL_CTX *ctx = SSL_CTX_new(SSLv3_client_method());", vec!["SSL 3.0@2"]),
            ("ctx = SSL_CTX_new(TLSv1_method());", vec!["TLS 1.0@2"]),
            ("ctx = SSL_CTX_new(TLSv1_1_server_method());", vec!["TLS 1.1@2"]),
            ("ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method());", vec!["TLS 1.2@2"]),
            ("SSL_CTX_set_max_proto_version(ctx, TLS1_VERSION);", vec!["TLS 1.0@2"]),
            (
                "SSL_CTX_set_min_proto_version(ctx, TLS1_1_VERSION);",
                vec!["TLS 1.1@2", "TLS 1.2@2", "TLS 1.3@2"],
            ),
            (
                "SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);\nSSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION);",
                vec!["TLS 1.2@2"],
            ),
            (
                "SSL_CTX_set_min_proto_version(ctx, 0x0303);\nSSL_CTX_set_options(ctx, SSL_OP_ALL | SSL_OP_NO_TLSv1_2);",
                vec!["TLS 1.3@2"],
            ),
            ("wolfSSL_CTX_SetMinVersion(ctx, WOLFSSL_TLSV1_3);", vec!["TLS 1.3@2"]),
            ("mbedtls_ssl_conf_min_tls_version(&conf, MBEDTLS_SSL_VERSION_TLS1_3);", vec!["TLS 1.3@2"]),
            (
                "mbedtls_ssl_conf_min_version(&conf, MBEDTLS_SSL_MAJOR_VERSION_3, MBEDTLS_SSL_MINOR_VERSION_0);\nmbedtls_ssl_conf_max_version(&conf, MBEDTLS_SSL_MAJOR_VERSION_3, MBEDTLS_SSL_MINOR_VERSION_1);",
                vec!["SSL 3.0@2", "TLS 1.0@2"],
            ),
            ("cred.grbitEnabledProtocols = SP_PROT_TLS1_CLIENT | SP_PROT_SSL3_CLIENT;", vec!["SSL 3.0@2", "TLS 1.0@2"]),
            ("curl_easy_setopt(curl, CURLOPT_SSLVERSION, CURL_SSLVERSION_SSLv3);", vec!["SSL 3.0@2"]),
            (
                "curl_easy_setopt(curl, CURLOPT_SSLVERSION, (long)(CURL_SSLVERSION_TLSv1_1 | CURL_SSLVERSION_MAX_TLSv1_2));",
                vec!["TLS 1.1@2", "TLS 1.2@2"],
            ),
            ("SSL_CONF_cmd(cctx, \"MinProtocol\", \"TLSv1.3\");", vec!["TLS 1.3@2"]),
            (
                "DWORD flags = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_1;\nWinHttpSetOption(h, WINHTTP_OPTION_SECURE_PROTOCOLS, &flags, sizeof(flags));",
                vec!["TLS 1.0@3", "TLS 1.1@3"],
            ),
            // One place for each object: the settings of two do not mix.
            (
                "a = SSL_CTX_new(TLSv1_method());\nb = SSL_CTX_new(TLSv1_2_method());\nSSL_CTX_set_cipher_list(b, \"AES128-SHA\");",
                vec!["TLS 1.0@2", "TLS 1.2@3"],
            ),
            // No version is named.
            ("ctx = SSL_CTX_new(TLS_method());", vec![]),
            ("ctx = SSL_CTX_new(SSLv23_client_method());", vec![]),
            ("SSL_CTX_set_min_proto_version(ctx, 0);", vec![]),
            ("ctx = SSL_CTX_new(DTLSv1_method());", vec![]),
            ("SSL_CTX_set_options(ctx, SSL_OP_ALL);", vec![]),
            // The library's own names, and names of the program.
            ("my_set_min_proto_version(ctx, TLS1_VERSION);", vec![]),
            ("log(\"SSLv3_method\"); /* SSLv3_method() */", vec![]),
        ] {
            assert_eq!(c(text), want, "{text}");
        }
        // The library that has the function.
        assert!(of("ssl.h", "int SSL_CTX_set_min_proto_version(SSL_CTX *ctx, int version);\nconst SSL_METHOD *SSLv3_method(void);\n").is_empty());
    }

    #[test]
    fn a_version_that_is_switched_off_is_not_one_that_is_used() {
        let text =
            "void f(void) {\nSSL_CTX_set_options(ctx, SSL_OP_NO_SSLv3 | SSL_OP_NO_TLSv1);\n}\n";
        assert_eq!(of("f.c", text), ["TLS@2"]);
        assert_eq!(
            property("f.c", text, "tls.versions.off"),
            ["SSL 3.0, TLS 1.0"]
        );
        assert!(property("f.c", text, "tls.versions").is_empty());
        assert!(property("f.c", text, "protocol.weakVersion").is_empty());
        // Nothing is said that a program cannot tell.
        for property_of in ["tls.cipherSuites.source", "tls.keyExchange.default"] {
            assert!(
                property("f.c", text, property_of).is_empty(),
                "{property_of}"
            );
        }
    }

    #[test]
    fn what_the_file_does_not_settle_is_said_so() {
        for text in [
            "SSL_CTX_set_min_proto_version(ctx, config->min);",
            "SSL_CTX_set_min_proto_version(ctx, old ? TLS1_VERSION : TLS1_2_VERSION);",
            "SSL_CTX_set_min_proto_version(ctx, lowest());",
            "int v = TLS1_VERSION;\nv = TLS1_2_VERSION;\nSSL_CTX_set_min_proto_version(ctx, v);",
        ] {
            let text = format!("void f(void) {{\n{text}\n}}\n");
            let versions = property("f.c", &text, "tls.versions");
            assert_eq!(versions, ["chosen at run time"], "{text}");
            assert!(property("f.c", &text, "protocol.weakVersion").is_empty());
        }
        // One step to the only value of the name is taken.
        assert_eq!(
            c("int v = TLS1_3_VERSION;\nSSL_CTX_set_min_proto_version(ctx, v);"),
            ["TLS 1.3@3"]
        );
        // A name of another function is another name.
        let text = "void g(void) {\nint v = TLS1_VERSION;\n}\nvoid f(int v) {\nSSL_CTX_set_min_proto_version(ctx, v);\n}\n";
        assert_eq!(
            property("f.c", text, "tls.versions"),
            ["chosen at run time"]
        );
    }

    #[test]
    fn lists_of_ciphers_groups_and_schemes_in_c() {
        let text = "void f(void) {\nSSL_CTX_set_cipher_list(ctx, \"DES-CBC3-SHA:\"\n  \"RC4-MD5\");\nSSL_CTX_set1_groups_list(ctx, \"X25519:P-256\");\nSSL_CTX_set1_sigalgs_list(ctx, \"rsa_pkcs1_sha1\");\n}\n";
        assert_eq!(of("f.c", text), ["TLS@2"]);
        assert_eq!(
            property("f.c", text, "tls.cipherList"),
            ["DES-CBC3-SHA:RC4-MD5"]
        );
        let names = algorithms("f.c", text);
        for name in [
            "3DES-168-CBC",
            "RC4-128",
            "x25519",
            "ECDHE-P-256",
            "RSA-PKCS1-1.5-SHA-1",
        ] {
            assert!(names.iter().any(|have| have == name), "{name}: {names:?}");
        }
        let text = "static const int suites[] = { MBEDTLS_TLS_RSA_WITH_AES_128_CBC_SHA, 0 };\nvoid f(void) {\nmbedtls_ssl_conf_ciphersuites(&conf, suites);\n}\n";
        assert_eq!(of("f.c", text), ["TLS@3"]);
        assert!(algorithms("f.c", text).contains(&"AES-128-CBC".to_string()));
        // What stands in a program can be a secret: only a list is shown.
        let text = "void f(void) {\nSSL_CTX_set_cipher_list(ctx, \"correct horse battery\");\n}\n";
        let found = format!("{:?}", scan("f.c", text).assets);
        assert!(!found.contains("horse"), "{found}");
        assert_eq!(
            property("f.c", text, "tls.cipherList"),
            ["chosen at run time"]
        );
    }

    #[test]
    fn priority_texts_of_gnutls() {
        let text = "void f(void) {\ngnutls_priority_set_direct(session, \"NONE:+VERS-SSL3.0:+ARCFOUR-128:+MD5:+RSA\", NULL);\n}\n";
        assert_eq!(of("f.c", text), ["SSL 3.0@2"]);
        let text =
            "void f(void) {\ngnutls_priority_init(&cache, \"NORMAL:-VERS-TLS1.0\", NULL);\n}\n";
        assert_eq!(of("f.c", text), ["TLS@2"]);
        assert_eq!(
            property("f.c", text, "tls.priority"),
            ["NORMAL:-VERS-TLS1.0"]
        );
    }

    #[test]
    fn versions_and_suites_in_java() {
        let java = |body: &str| {
            of(
                "A.java",
                &format!("class A {{\n void f() {{\n{body}\n }}\n}}\n"),
            )
        };
        for (text, want) in [
            ("SSLContext c = SSLContext.getInstance(\"SSLv3\");", vec!["SSL 3.0@3"]),
            ("SSLContext c = SSLContext.getInstance(\"TLSv1.2\");", vec!["TLS 1.2@3"]),
            ("SSLContext c = SSLContext.getInstance(\"TLS\");", vec![]),
            ("socket.setEnabledProtocols(new String[] {\"TLSv1\", \"SSLv3\", \"SSLv2Hello\"});", vec!["SSL 3.0@3", "TLS 1.0@3"]),
            ("String[] p = {\"TLSv1.1\"};\nsocket.setEnabledProtocols(p);", vec!["TLS 1.1@4"]),
            ("params.setProtocols(new String[] {\"TLSv1.3\"});", vec!["TLS 1.3@3"]),
            ("conn.setTlsProtocols(\"TLSv1.2\", \"TLSv1\");", vec!["TLS 1.0@3", "TLS 1.2@3"]),
            ("conn.setTlsProtocols(new String[] {\"TLSv1.1\"});", vec!["TLS 1.1@3"]),
            ("System.setProperty(\"https.protocols\", \"TLSv1,TLSv1.1\");", vec!["TLS 1.0@3", "TLS 1.1@3"]),
            ("System.setProperty(\"jdk.tls.client.protocols\", \"SSLv3\");", vec!["SSL 3.0@3"]),
            ("new ConnectionSpec.Builder(s).tlsVersions(TlsVersion.TLS_1_0).cipherSuites(CipherSuite.TLS_RSA_WITH_AES_128_CBC_SHA).build();", vec!["TLS 1.0@3"]),
            ("new SSLConnectionSocketFactory(ctx, new String[] {\"TLSv1\"}, null, verifier);", vec!["TLS 1.0@3"]),
            // Jetty, Apache HttpComponents and the client of RabbitMQ.
            ("ssl.setIncludeProtocols(\"TLSv1.1\", \"TLSv1.2\");", vec!["TLS 1.1@3", "TLS 1.2@3"]),
            ("SSLContexts.custom().setProtocol(\"TLSv1\").build();", vec!["TLS 1.0@3"]),
            ("factory.useSslProtocol(\"TLSv1.1\");", vec!["TLS 1.1@3"]),
            // The same names elsewhere.
            ("factory.useSslProtocol();", vec![]),
            ("conn.setProtocol(\"HTTP/1.1\");", vec![]),
            ("mail.setProtocol(name);", vec![]),
            ("kafka.setProtocols(new String[] {\"http\", \"grpc\"});", vec![]),
            ("System.setProperty(\"user.name\", \"TLSv1\");", vec![]),
        ] {
            assert_eq!(java(text), want, "{text}");
        }
        assert_eq!(
            of("a.kt", "fun f() {\n socket.enabledProtocols = arrayOf(\"TLSv1\")\n engine.setEnabledProtocols(arrayOf(\"TLSv1.1\"))\n}\n"),
            ["TLS 1.0@2", "TLS 1.1@3"]
        );
        assert_eq!(
            of(
                "a.scala",
                "def f() = {\n e.setEnabledProtocols(Array(\"TLSv1\"))\n}\n"
            ),
            ["TLS 1.0@2"]
        );
        let text = "class A { void f() {\n s.setEnabledCipherSuites(new String[] {\"SSL_RSA_WITH_RC4_128_MD5\"});\n } }\n";
        assert!(
            algorithms("A.java", text).contains(&"RC4-128".to_string()),
            "{:?}",
            algorithms("A.java", text)
        );
    }

    #[test]
    fn options_of_node() {
        for (text, want) in [
            (
                "tls.connect({ minVersion: 'TLSv1', maxVersion: 'TLSv1.1' });",
                vec!["TLS 1.0@1", "TLS 1.1@1"],
            ),
            (
                "https.request({ host: h, secureProtocol: 'SSLv3_method' }, cb);",
                vec!["SSL 3.0@1"],
            ),
            (
                "const o = {\n  minVersion: 'TLSv1.3',\n};",
                vec!["TLS 1.3@2"],
            ),
            (
                "tls.DEFAULT_MIN_VERSION = 'TLSv1.3'\nfoo()",
                vec!["TLS 1.3@1"],
            ),
            (
                "https.createServer({ secureProtocol: 'TLS_method' });",
                vec![],
            ),
            // Other programs have a lowest version too.
            ("check({ minVersion: '1.2', ciphers: ['x'] });", vec![]),
            (
                "interface O { minVersion: string; secureProtocol?: string; }",
                vec![],
            ),
        ] {
            assert_eq!(of("a.js", text), want, "{text}");
        }
        let text = "tls.createServer({ ciphers: 'ECDHE-RSA-AES128-GCM-SHA256:!aNULL', ecdhCurve: 'P-256:X25519' });";
        assert_eq!(of("a.js", text), ["TLS@1"]);
        let text = "tls.createServer({ ciphers: ['AES128-SHA', 'AES256-SHA'].join(':') });";
        assert_eq!(
            property("a.js", text, "tls.cipherList"),
            ["AES128-SHA:AES256-SHA"]
        );
        // The reader of configuration files says none of it a second time.
        let text = "module.exports = {\n  minVersion: 'TLSv1.3',\n  ciphers: 'AES128-SHA',\n};\n";
        assert_eq!(of("a.js", text), ["TLS 1.3@2"]);
    }

    #[test]
    fn settings_of_the_other_languages() {
        for (name, text, want) in [
            ("a.php", "<?php\ncurl_setopt($ch, CURLOPT_SSLVERSION, CURL_SSLVERSION_SSLv3);", vec!["SSL 3.0@2"]),
            ("a.php", "<?php\ncurl_setopt($ch, CURLOPT_SSLVERSION, 3);", vec!["SSL 3.0@2"]),
            ("a.php", "<?php\ncurl_setopt_array($ch, [CURLOPT_SSLVERSION => CURL_SSLVERSION_TLSv1_3]);", vec!["TLS 1.3@2"]),
            ("a.php", "<?php\n$c = stream_context_create(['ssl' => ['crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_0_CLIENT, 'ciphers' => 'AES128-SHA']]);", vec!["TLS 1.0@2"]),
            ("a.php", "<?php\nstream_socket_enable_crypto($fp, true, STREAM_CRYPTO_METHOD_SSLv3_CLIENT);", vec!["SSL 3.0@2"]),
            ("a.php", "<?php\nstream_socket_enable_crypto($fp, true, STREAM_CRYPTO_METHOD_TLS_CLIENT);", vec![]),
            ("a.rb", "ctx.ssl_version = :TLSv1\n", vec!["TLS 1.0@1"]),
            ("a.rb", "http.min_version = OpenSSL::SSL::TLS1_3_VERSION\n", vec!["TLS 1.3@1"]),
            ("a.rb", "Net::HTTP.start(h, 443, use_ssl: true, ssl_version: :SSLv3) do |x|\nend\n", vec!["SSL 3.0@1"]),
            ("a.rb", "ctx = OpenSSL::SSL::SSLContext.new(:TLSv1_1)\n", vec!["TLS 1.1@1"]),
            ("a.rb", "gem.min_version = '1.2'\n", vec![]),
            ("a.go", "package a\nimport \"crypto/tls\"\nfunc f(c *tls.Config) {\n\tc.MinVersion = tls.VersionTLS13\n}\n", vec!["TLS 1.3@4"]),
            ("a.go", "package a\nimport t \"crypto/tls\"\nvar c = &t.Config{MinVersion: t.VersionTLS13}\n", vec!["TLS 1.3@3"]),
            ("a.rs", "fn f() {\n b.set_min_proto_version(Some(SslVersion::TLS1_3)).unwrap();\n}\n", vec!["TLS 1.3@2"]),
            ("a.rs", "fn f() {\n let c = TlsConnector::builder().min_protocol_version(Some(Protocol::Tlsv10)).max_protocol_version(Some(Protocol::Tlsv11)).build();\n}\n", vec!["TLS 1.0@2", "TLS 1.1@2"]),
            ("a.rs", "fn f() {\n let c = ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS12]);\n}\n", vec!["TLS 1.2@2"]),
            ("a.swift", "import Foundation\nconfig.tlsMinimumSupportedProtocolVersion = .TLSv13\n", vec!["TLS 1.3@2"]),
            ("a.swift", "import Foundation\nconfig.tlsMaximumSupportedProtocol = .sslProtocol3\n", vec!["SSL 3.0@2"]),
            ("a.pl", "my $s = IO::Socket::SSL->new(PeerAddr => $h, SSL_version => 'SSLv3', SSL_cipher_list => 'AES128-SHA');\n", vec!["SSL 3.0@1"]),
            ("a.pl", "Net::SSLeay::CTX_set_min_proto_version($ctx, Net::SSLeay::TLS1_3_VERSION());\n", vec!["TLS 1.3@1"]),
            ("a.ps1", "Invoke-WebRequest -Uri $u -SslProtocol Tls12\n", vec!["TLS 1.2@1"]),
        ] {
            assert_eq!(of(name, text), want, "{text}");
        }
        let text = "$c = IO::Socket::SSL->new(SSL_version => 'SSLv23:!SSLv3:!SSLv2');\n";
        assert_eq!(of("a.pl", text), ["TLS@1"]);
        assert_eq!(
            property("a.pl", text, "tls.versions.off"),
            ["SSL 2.0, SSL 3.0"]
        );
    }

    #[test]
    fn options_of_commands() {
        for (text, want) in [
            ("curl --sslv3 https://a.test", vec!["SSL 3.0@1"]),
            (
                "curl --tlsv1.0 --tls-max 1.1 https://a.test",
                vec!["TLS 1.0@1", "TLS 1.1@1"],
            ),
            (
                "/usr/bin/curl -s --tlsv1.3 \"$url\" | sh",
                vec!["TLS 1.3@1"],
            ),
            (
                "openssl s_client -ssl3 -connect a.test:443 -cipher RC4-SHA",
                vec!["SSL 3.0@1"],
            ),
            (
                "echo | openssl s_client -connect a.test:443 -tls1_1",
                vec!["TLS 1.1@1"],
            ),
            (
                "wget --secure-protocol=TLSv1 https://a.test",
                vec!["TLS 1.0@1"],
            ),
            ("wget --secure-protocol=auto https://a.test", vec![]),
            ("openssl s_client -connect a.test:443", vec![]),
            ("curl https://a.test/--sslv3", vec![]),
            ("echo curl --sslv3", vec![]),
            ("# curl --sslv3", vec![]),
        ] {
            assert_eq!(of("a.sh", &format!("{text}\n")), want, "{text}");
        }
        let text = "openssl s_client -no_ssl3 -no_tls1 -connect a.test:443\n";
        assert_eq!(
            property("a.sh", text, "tls.versions.off"),
            ["SSL 3.0, TLS 1.0"]
        );
        let text = "curl --ciphers \"$CIPHERS\" https://a.test\n";
        assert_eq!(
            property("a.sh", text, "tls.cipherList"),
            ["chosen at run time"]
        );
    }

    /// A program of Go with some declarations and one config in a function.
    fn go(before: &str, head: &str, inside: &str, fields: &str) -> String {
        format!("package a\nimport \"crypto/tls\"\n{before}\nfunc f({head}) *tls.Config {{\n{inside}\nreturn &tls.Config{{{fields}}}\n}}\n")
    }

    #[test]
    fn a_name_in_a_config_of_go_is_followed() {
        let old = ["TLS 1.0@6", "TLS 1.1@6", "TLS 1.2@6", "TLS 1.3@6"];
        let min = "MinVersion: v";
        for text in [
            go("", "", "", "MinVersion: tls.VersionTLS10"),
            go("const v = tls.VersionTLS10", "", "", min),
            go("const v uint16 = tls.VersionTLS10", "", "", min),
            go("const (a = 1; v uint16 = tls.VersionTLS10)", "", "", min),
            go("var v = uint16(tls.VersionTLS10)", "", "", min),
            go("const w = 0x0301; const v = w", "", "", min),
            go("", "", "v := uint16(tls.VersionTLS10)", min),
            go("", "", "v := tls.VersionTLS10 // v = tls.VersionTLS12", min),
            // The one of the function, and not the one of the file.
            go(
                "const v = tls.VersionTLS12",
                "",
                "v := tls.VersionTLS10",
                min,
            ),
            // Another function has a variable of its own with this name.
            go(
                "const v = tls.VersionTLS10; func g() { v := tls.VersionTLS13; _ = v }",
                "",
                "",
                min,
            ),
            go("", "", "", "MinVersion: 0x0301"),
            go("", "", "", "MinVersion: uint16(tls.VersionTLS10)"),
            go(
                "const v = tls.VersionTLS10",
                "",
                "",
                "ServerName: \"{,\", MinVersion: /* , */ v, Time: func() { g(1, 2) }",
            ),
            // The name of a variable is no version.
            go(
                "const minTLS12 = tls.VersionTLS10",
                "",
                "",
                "MinVersion: minTLS12",
            ),
        ] {
            assert_eq!(of("a.go", &text), old, "{text}");
        }
    }

    #[test]
    fn a_config_of_go_is_told_once_and_with_one_range() {
        let names = "const lowest = tls.VersionTLS11; const highest = tls.VersionTLS12";
        for fields in [
            "MinVersion: lowest, MaxVersion: highest",
            "MinVersion: lowest, MaxVersion: tls.VersionTLS12",
            "MaxVersion: tls.VersionTLS12,\nMinVersion: lowest,\n",
            "MinVersion: tls.VersionTLS11, MaxVersion: highest, CipherSuites: nil",
        ] {
            let text = go(names, "", "", fields);
            assert_eq!(of("a.go", &text), ["TLS 1.1@6", "TLS 1.2@6"], "{text}");
        }
        // Two on one line: one is written out, the other one is not.
        let text = "package a\nimport \"crypto/tls\"\nconst v = tls.VersionTLS13\nvar a, b = &tls.Config{MinVersion: v}, &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}\n";
        let mut all = of("a.go", text);
        all.sort();
        assert_eq!(all, ["TLS 1.2@4", "TLS 1.3@4"]);
        // One inside of the other one, and those of a list.
        let text = "package a\nconst v = tls.VersionTLS13\nvar a = &tls.Config{\nMinVersion: v,\nGetConfigForClient: func() { return &tls.Config{\nMinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12} }}\nvar b = []tls.Config{{\nMinVersion: v}}\n";
        let mut all = of("a.go", text);
        all.sort();
        assert_eq!(all, ["TLS 1.2@6", "TLS 1.3@4", "TLS 1.3@8"]);
    }

    #[test]
    fn lists_with_names_in_a_config_of_go() {
        let names = "var old = []uint16{\ntls.TLS_RSA_WITH_3DES_EDE_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,\n// tls.TLS_RSA_WITH_RC4_128_SHA,\n}\nvar curves = []tls.CurveID{tls.CurveP256}";
        let fields = "MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12, CipherSuites: old, CurvePreferences: curves";
        let text = go(names, "", "", fields);
        assert_eq!(of("a.go", &text), ["TLS 1.2@10"]);
        let found = algorithms("a.go", &text);
        assert!(found.contains(&"3DES-168-CBC".to_string()), "{found:?}");
        assert!(found.iter().any(|name| name.contains("P-256")), "{found:?}");
        assert!(!found.iter().any(|name| name.contains("RC4")), "{found:?}");
        // A part of a list that is not known is said.
        for list in [
            "append(old, more...)",
            "[]uint16{tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA, 0x0005}",
        ] {
            let text = go(names, "", "", &format!("CipherSuites: {list}"));
            assert!(algorithms("a.go", &text).contains(&"3DES-168-CBC".to_string()));
            assert_eq!(
                property("a.go", &text, "tls.cipherSuites.note").len(),
                1,
                "{list}"
            );
        }
    }

    #[test]
    fn a_version_that_a_config_of_go_leaves_open_is_said_so() {
        let min = "MinVersion: v";
        let file = "const v = tls.VersionTLS10";
        for text in [
            go("", "v uint16", "", min),
            // The argument hides the constant.
            go(file, "v uint16", "", min),
            go(
                "var v = uint16(tls.VersionTLS10); func g() { v = tls.VersionTLS12 }",
                "",
                "",
                min,
            ),
            go(
                "",
                "old bool",
                "v := uint16(tls.VersionTLS12)\nif old {\nv = tls.VersionTLS10\n}",
                min,
            ),
            go("var v uint16", "", "", min),
            go("", "", "a, v := tls.VersionTLS10, tls.VersionTLS12", min),
            go(
                "var all = map[string]uint16{\"1.0\": tls.VersionTLS10}",
                "",
                "v := all[g()]",
                min,
            ),
            go(file, "c conf", "", "MinVersion: c.v"),
            go("", "", "", "MinVersion: least(tls.VersionTLS10)"),
            go("", "", "", "MinVersion: tls.VersionTLS12 - 1"),
            go(
                "// const v = tls.VersionTLS10\nconst s = `\nconst v = tls.VersionTLS10\n`",
                "",
                "",
                min,
            ),
        ] {
            assert_eq!(
                property("a.go", &text, "tls.versions"),
                [super::AT_RUN_TIME],
                "{text}"
            );
            assert!(
                !of("a.go", &text).iter().any(|a| a.starts_with("TLS 1")),
                "{text}"
            );
        }
        // The highest one is known, the lowest one is not.
        let text = go(
            "",
            "v uint16",
            "",
            "MinVersion: v, MaxVersion: tls.VersionTLS11",
        );
        assert_eq!(of("a.go", &text), ["TLS 1.1@6"]);
        assert_eq!(
            property("a.go", &text, "tls.versions"),
            [super::AT_RUN_TIME]
        );
    }

    #[test]
    fn a_config_of_go_that_says_nothing_or_is_no_code() {
        let file = "const v = tls.VersionTLS10";
        for text in [
            go(file, "", "", "// MinVersion: v,\n"),
            go(file, "", "", "/* MinVersion: v, */"),
            go(file, "", "", "ServerName: v, MinVersion: 0"),
            go(file, "", "", "ServerName: `MinVersion: v,`"),
            format!("package a\n{file}\n// &tls.Config{{MinVersion: v}}\nconst s = `&tls.Config{{MinVersion: v}}`\n"),
            format!("package a\n{file}\nvar c = &other.Config{{MinVersion: v}}\n"),
        ] {
            assert_eq!(of("a.go", &text), Vec::<String>::new(), "{text}");
        }
    }

    #[test]
    fn a_config_of_go_that_is_cut_off_is_told_once() {
        let text = go(
            "const v = tls.VersionTLS12",
            "",
            "",
            "\nMinVersion: v,\nMaxVersion: v,\nServerName: \"a\",\n",
        );
        let end = text.find("ServerName").unwrap();
        assert_eq!(of("a.go", &text[..end]), ["TLS 1.2@7"]);
        for at in 0..text.len() {
            let all = of("a.go", &text[..at]);
            let mut once = all.clone();
            once.dedup();
            assert_eq!(all, once, "{at}");
            assert!(
                all.iter()
                    .all(|a| !a.starts_with("TLS 1.0") && !a.starts_with("TLS 1.1")),
                "{at}: {all:?}"
            );
        }
        // Many that are open end soon.
        let text = "&tls.Config{MinVersion: v, (".repeat(20_000);
        scan("a.go", &text);
    }

    #[test]
    fn hostile_programs_end_soon() {
        let start = crate::worktime::used();
        let many = 20_000;
        for (name, text) in [
            (
                "a.c",
                format!(
                    "void f(void) {{{}}}",
                    "SSL_CTX_set_min_proto_version(a, v);".repeat(many)
                ),
            ),
            (
                "a.c",
                format!(
                    "void f(void) {{{}",
                    "v = v; SSL_CTX_set_options(a, v); ".repeat(many)
                ),
            ),
            (
                "a.c",
                format!("void f(void) {{ SSLv3_method(); {}", "f(x) { ".repeat(many)),
            ),
            (
                "a.js",
                format!("x = {}{}", "{minVersion: ".repeat(many), "}".repeat(many)),
            ),
            ("a.js", format!("minVersion = {}", "a.b(c)".repeat(many))),
            (
                "a.rs",
                format!("set_min_proto_version{}", ".a(b)".repeat(many)),
            ),
            (
                "a.rs",
                format!("x{}.set_min_proto_version(v)", ".a(b)".repeat(many)),
            ),
            (
                "a.java",
                format!("{}setEnabledProtocols(p)", "String[] p = {p};".repeat(many)),
            ),
            ("a.sh", "curl --tls-max 1.0 ".repeat(many)),
            (
                "a.ps1",
                format!("SecurityProtocol = {}", "a -bor\n".repeat(many)),
            ),
        ] {
            let _ = scan(name, &text);
            let _ = scan(name, text.get(..text.len() / 2 + 7).unwrap_or(&text));
        }
        let used = crate::worktime::used().saturating_sub(start);
        assert!(used.as_secs() < 60, "{used:?}");
    }
}
