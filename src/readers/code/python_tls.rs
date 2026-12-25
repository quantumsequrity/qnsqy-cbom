//! TLS in programs of Python: the module `ssl`
//! (<https://docs.python.org/3/library/ssl.html>, and `Lib/ssl.py` of Python
//! 3.11 for `wrap_socket`, which newer releases no longer have) and the
//! module `SSL` of pyOpenSSL 26.5.1 (<https://github.com/pyca/pyopenssl>,
//! `src/OpenSSL/SSL.py`).
//!
//! Reported are the versions a program allows, its cipher lists, and clients
//! that do not check the server. A version that is switched off (`OP_NO_...`)
//! is none that it uses.

use std::ops::Range;

use super::facts::What;
use super::more::Allowed;
use super::python::{known, Side, Thing};
use super::split::Kind;
use super::{Code, Function, MOST_ARGUMENT_TOKENS};
use crate::model::ProtocolType;

/// The constants for one version, and that version.
const VERSIONS: &[(&str, &str)] = &[
    ("ssl.PROTOCOL_SSLv2", "2.0"),
    ("ssl.PROTOCOL_SSLv3", "3.0"),
    ("ssl.PROTOCOL_TLSv1", "1.0"),
    ("ssl.PROTOCOL_TLSv1_1", "1.1"),
    ("ssl.PROTOCOL_TLSv1_2", "1.2"),
    ("ssl.TLSVersion.SSLv3", "3.0"),
    ("ssl.TLSVersion.TLSv1", "1.0"),
    ("ssl.TLSVersion.TLSv1_1", "1.1"),
    ("ssl.TLSVersion.TLSv1_2", "1.2"),
    ("ssl.TLSVersion.TLSv1_3", "1.3"),
    ("OpenSSL.SSL.SSLv2_METHOD", "2.0"),
    ("OpenSSL.SSL.SSLv3_METHOD", "3.0"),
    ("OpenSSL.SSL.TLSv1_METHOD", "1.0"),
    ("OpenSSL.SSL.TLSv1_1_METHOD", "1.1"),
    ("OpenSSL.SSL.TLSv1_2_METHOD", "1.2"),
    ("OpenSSL.SSL.SSL3_VERSION", "3.0"),
    ("OpenSSL.SSL.TLS1_VERSION", "1.0"),
    ("OpenSSL.SSL.TLS1_1_VERSION", "1.1"),
    ("OpenSSL.SSL.TLS1_2_VERSION", "1.2"),
    ("OpenSSL.SSL.TLS1_3_VERSION", "1.3"),
];

/// The constants that leave the version to both ends, and whose connections
/// they are for.
const ANY_VERSION: &[(&str, Side)] = &[
    ("ssl.PROTOCOL_TLS", Side::Either),
    ("ssl.PROTOCOL_SSLv23", Side::Either),
    ("ssl.PROTOCOL_TLS_CLIENT", Side::Client),
    ("ssl.PROTOCOL_TLS_SERVER", Side::Server),
    ("OpenSSL.SSL.SSLv23_METHOD", Side::Either),
    ("OpenSSL.SSL.TLS_METHOD", Side::Either),
    ("OpenSSL.SSL.TLS_CLIENT_METHOD", Side::Client),
    ("OpenSSL.SSL.TLS_SERVER_METHOD", Side::Server),
];

/// The options that switch a version off: a program that takes one away again
/// allows the version.
const SWITCHED_OFF: &[(&str, &str)] = &[
    ("ssl.OP_NO_SSLv2", "2.0"),
    ("ssl.OP_NO_SSLv3", "3.0"),
    ("ssl.OP_NO_TLSv1", "1.0"),
    ("ssl.OP_NO_TLSv1_1", "1.1"),
    ("ssl.OP_NO_TLSv1_2", "1.2"),
    ("ssl.OP_NO_TLSv1_3", "1.3"),
];

/// Words of a program that is a server, or that may be one: it has a
/// certificate of its own, or takes connections.
const OF_A_SERVER: &[&str] = &[
    "CLIENT_AUTH",
    "PROTOCOL_TLS_SERVER",
    "TLS_SERVER_METHOD",
    "create_server",
    "load_cert_chain",
    "serve_forever",
    "server_side",
    "set_accept_state",
    "start_server",
    "use_certificate",
    "use_certificate_chain_file",
    "use_certificate_file",
];

impl<'a> Code<'a> {
    /// What a name of one of the two modules stands for.
    pub(super) fn thing_of_tls(
        &mut self,
        names: &[&str],
        arguments: Option<&[Range<usize>]>,
        depth: u32,
    ) -> Thing {
        let whole = names.join(".");
        match arguments {
            None => {
                let version = VERSIONS.iter().find(|(name, _)| *name == whole);
                if let Some((_, version)) = version {
                    return Thing::Version(Some(version), Side::Either);
                }
                let any = ANY_VERSION.iter().find(|(name, _)| *name == whole);
                if let Some((_, side)) = any {
                    return Thing::Version(None, *side);
                }
                match whole.as_str() {
                    "ssl.CERT_NONE" | "ssl.VerifyMode.CERT_NONE" | "OpenSSL.SSL.VERIFY_NONE" => {
                        Thing::Checks(false)
                    }
                    "ssl.CERT_OPTIONAL"
                    | "ssl.CERT_REQUIRED"
                    | "ssl.VerifyMode.CERT_OPTIONAL"
                    | "ssl.VerifyMode.CERT_REQUIRED"
                    | "OpenSSL.SSL.VERIFY_PEER" => Thing::Checks(true),
                    "ssl.Purpose.SERVER_AUTH" => Thing::Context(Side::Client),
                    "ssl.Purpose.CLIENT_AUTH" => Thing::Context(Side::Server),
                    _ => Thing::Open,
                }
            }
            Some(given) => match whole.as_str() {
                "ssl.SSLContext" | "OpenSSL.SSL.Context" => {
                    match self.thing_given(given, 0, "protocol", depth) {
                        Thing::Version(_, side) => Thing::Context(side),
                        _ => Thing::Context(Side::Either),
                    }
                }
                "ssl.create_default_context" => {
                    match self.thing_given(given, 0, "purpose", depth) {
                        Thing::Nothing => Thing::Context(Side::Client),
                        Thing::Context(side) => Thing::Context(side),
                        _ => Thing::Context(Side::Either),
                    }
                }
                "ssl._create_unverified_context" => {
                    match self.thing_given(given, 99, "purpose", depth) {
                        Thing::Nothing => Thing::Context(Side::Client),
                        Thing::Context(side) => Thing::Context(side),
                        _ => Thing::Context(Side::Either),
                    }
                }
                _ => Thing::Open,
            },
        }
    }

    /// A call or a name of one of the two modules. `true` where it was read.
    pub(super) fn call_of_tls(
        &mut self,
        at: usize,
        start: usize,
        names: &[&str],
        called: bool,
    ) -> bool {
        if !matches!(names, ["ssl", ..] | ["OpenSSL", "SSL", ..]) {
            return false;
        }
        let whole = names.join(".");
        if !called {
            // `ssl._create_default_https_context = ssl._create_unverified_context`
            if whole == "ssl._create_unverified_context" && self.is_given(start, at) {
                self.not_checked(
                    at,
                    whole,
                    "the library does not check the certificate of the server",
                );
            }
            return true;
        }
        let given = self.arguments(at);
        match whole.as_str() {
            "ssl.SSLContext" | "OpenSSL.SSL.Context" => {
                let name = if whole == "ssl.SSLContext" {
                    "protocol"
                } else {
                    "method"
                };
                let version = self.thing_given(&given, 0, name, 0);
                if !self.allows(at, &version, &whole) {
                    self.fact(at, whole, What::Connects(ProtocolType::Tls));
                }
            }
            "ssl.create_default_context" => {
                self.fact(at, whole, What::Connects(ProtocolType::Tls));
            }
            "ssl._create_unverified_context" => {
                let version = self.thing_given(&given, 0, "protocol", 0);
                self.allows(at, &version, &whole);
                let checks = self.thing_given(&given, 99, "cert_reqs", 0);
                let side = self.thing_of_tls(names, Some(&given), 0);
                if matches!(checks, Thing::Nothing | Thing::Checks(false))
                    && side == Thing::Context(Side::Client)
                {
                    self.not_checked(
                        at,
                        whole,
                        "the library does not check the certificate of the server",
                    );
                }
            }
            "ssl.wrap_socket" => {
                let version = self.thing_given(&given, 5, "ssl_version", 0);
                if !self.allows(at, &version, &whole) {
                    self.fact(at, whole.clone(), What::Connects(ProtocolType::Tls));
                }
                if let Some(list) = self.given(&given, 9, "ciphers") {
                    self.cipher_list(at, list, &whole, false);
                }
                let server = self
                    .given(&given, 3, "server_side")
                    .is_some_and(|part| !self.is_word(self.next(part.start), "False"));
                let checks = self.thing_given(&given, 4, "cert_reqs", 0);
                if !server && matches!(checks, Thing::Nothing | Thing::Checks(false)) {
                    self.not_checked(
                        at,
                        whole,
                        "the library does not check the certificate of the server",
                    );
                }
            }
            "ssl.get_server_certificate" => {
                let version = self.thing_given(&given, 1, "ssl_version", 0);
                self.allows(at, &version, &whole);
            }
            _ => {}
        }
        true
    }

    /// A setting of a context: `context.minimum_version = ...`,
    /// `context.set_ciphers(...)`. `true` where it was read.
    pub(super) fn setting_of_tls(
        &mut self,
        at: usize,
        start: usize,
        parts: &[&str],
        called: bool,
    ) -> bool {
        let (Some((name, owner)), Some(module)) = (parts.split_last(), self.module_of_tls()) else {
            return false;
        };
        let symbol = format!("SSLContext.{name}");
        if called {
            let given = self.arguments(at);
            match (module, *name) {
                ("ssl", "set_ciphers") => {
                    let list = self.given(&given, 0, "ciphers");
                    list.is_some_and(|list| self.cipher_list(at, list, &symbol, false))
                }
                ("ssl", "set_ecdh_curve") | ("OpenSSL", "set_tmp_ecdh") => {
                    match self.thing_given(&given, 0, "curve_name", 0) {
                        Thing::Text(text) => {
                            let curve = known(&format!("ECDH-{}", self.text(text)));
                            let function = Some(Function::Keyderive);
                            self.add(at, curve, function, symbol, false);
                            true
                        }
                        _ => false,
                    }
                }
                ("OpenSSL", "set_cipher_list") => {
                    let list = self.given(&given, 0, "cipher_list");
                    list.is_some_and(|list| {
                        self.cipher_list(at, list, "Context.set_cipher_list", false)
                    })
                }
                ("OpenSSL", "set_tls13_ciphersuites") => {
                    let list = self.given(&given, 0, "ciphersuites");
                    list.is_some_and(|list| {
                        self.cipher_list(at, list, "Context.set_tls13_ciphersuites", true)
                    })
                }
                ("OpenSSL", "set_min_proto_version" | "set_max_proto_version") => {
                    let version = self.thing_given(&given, 0, "version", 0);
                    self.allows(at, &version, &format!("Context.{name}"))
                }
                ("OpenSSL", "set_verify") => {
                    let checks = self.thing_given(&given, 0, "mode", 0);
                    if checks == Thing::Checks(false) && self.is_client(owner, start) {
                        let why = "the library does not check the certificate of the server (VERIFY_NONE)";
                        self.not_checked(at, "Context.set_verify".to_string(), why);
                    }
                    true
                }
                _ => false,
            }
        } else {
            // Not a field of a class of the file itself.
            if module != "ssl" || matches!(owner, ["self" | "cls"]) {
                return false;
            }
            // A longer value is not read.
            let end = self.end_of_line_within(at, MOST_ARGUMENT_TOKENS + 2);
            let given = self.is_sign(at + 1, "=") && !self.is_sign(at + 2, "=");
            match *name {
                "minimum_version" | "maximum_version" if given => {
                    let version = self.thing(at + 2..end, 0);
                    self.allows(at, &version, &symbol)
                }
                "verify_mode" if given => {
                    let checks = self.thing(at + 2..end, 0);
                    if checks == Thing::Checks(false) && self.is_client(owner, start) {
                        let why =
                            "the library does not check the certificate of the server (CERT_NONE)";
                        self.not_checked(at, symbol, why);
                    }
                    true
                }
                "check_hostname" if given && self.is_word(at + 2, "False") => {
                    if self.side_of(owner, start) != Some(Side::Server) {
                        let why =
                            "the library does not check the name in the certificate of the server \
                                   (check_hostname)";
                        self.not_checked(at, symbol, why);
                    }
                    true
                }
                "options" => {
                    self.options_of_tls(at, end, &symbol);
                    true
                }
                _ => false,
            }
        }
    }

    /// `context.options &= ~ssl.OP_NO_SSLv3` allows what is off by itself.
    fn options_of_tls(&mut self, at: usize, end: usize, symbol: &str) {
        let mut signs = String::new();
        let mut place = at + 1;
        while place < end && self.kind(place) == Some(Kind::Sign) && signs.len() < 4 {
            signs.push_str(self.text(place));
            place += 1;
        }
        if signs != "&=~" {
            return;
        }
        let mut words = Vec::new();
        while let Some(word) = self.word(place).filter(|_| place < end && words.len() < 4) {
            words.push(word);
            place += if self.is_sign(place + 1, ".") { 2 } else { 1 };
        }
        let whole = self.full_name_at(&words, at).join(".");
        let version = SWITCHED_OFF.iter().find(|(name, _)| *name == whole);
        if let Some((_, version)) = version {
            let version = Thing::Version(Some(version), Side::Either);
            self.allows(at, &version, symbol);
        }
    }

    /// Report a version that the program allows. `false` where none is named.
    fn allows(&mut self, at: usize, version: &Thing, symbol: &str) -> bool {
        let Thing::Version(Some(version), _) = version else {
            return false;
        };
        if self.allowed.len() >= super::MOST_FINDS {
            self.stopped = true;
            return true;
        }
        let line = self.line(at);
        self.allowed.push(Allowed {
            line,
            version,
            symbol: symbol.to_string(),
        });
        true
    }

    fn not_checked(&mut self, at: usize, symbol: String, why: &'static str) {
        self.fact(at, symbol, What::PeerNotChecked(ProtocolType::Tls, why));
    }

    /// A cipher list, where it is a text of the file.
    fn cipher_list(&mut self, at: usize, list: Range<usize>, symbol: &str, tls13: bool) -> bool {
        let list = match self.thing(list, 0) {
            Thing::Text(text) => self.text(text).to_string(),
            _ => return false,
        };
        let library = if symbol.starts_with("Context.") {
            "pyOpenSSL"
        } else {
            "Python ssl"
        };
        let what = if tls13 {
            What::Suites13(library, list)
        } else {
            What::CipherList(library, list)
        };
        self.fact(at, symbol.to_string(), what);
        true
    }

    /// Which of the two modules the file imports.
    fn module_of_tls(&self) -> Option<&'static str> {
        if self.python.ssl {
            Some("ssl")
        } else {
            self.python.open_ssl.then_some("OpenSSL")
        }
    }

    /// Whose connections a context is for, where the file shows how it was
    /// made.
    fn side_of(&mut self, owner: &[&str], at: usize) -> Option<Side> {
        let (value, used) = self.variable(owner, at)?;
        if used != owner.len() {
            return None;
        }
        match self.thing(value, 0) {
            Thing::Context(side) => Some(side),
            _ => None,
        }
    }

    /// Whether a context is for the connections of a client: it was made for
    /// them, or nothing in the file belongs to a server. A server that asks
    /// its clients for no certificate is usual.
    fn is_client(&mut self, owner: &[&str], at: usize) -> bool {
        match self.side_of(owner, at) {
            Some(Side::Client) => true,
            Some(Side::Server) => false,
            _ => {
                let tokens = self.tokens.len();
                if !self.goes_over(tokens) {
                    return false;
                }
                !(0..tokens).any(|at| {
                    self.word(at)
                        .is_some_and(|word| OF_A_SERVER.contains(&word))
                })
            }
        }
    }
}
