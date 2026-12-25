//! Calls and options that switch off the check of who is at the other end of
//! a connection, where the name alone does not say it: a server that asks its
//! clients for no certificate uses the same words, and it is the normal case.
//!
//! Sources: SSL_CTX_set_verify(3) of OpenSSL 3.5, the manual of wolfSSL,
//! `mbedtls_ssl_conf_authmode` of Mbed TLS 3.6, the module `ssl` of
//! Erlang/OTP 26 and 28, `X509TrustManager` and `HostnameVerifier` of Java,
//! the SSL context options of PHP, the request options of Guzzle, and
//! `Invoke-WebRequest` of PowerShell.

use super::{Code, Kind, Language, Value};
use std::ops::Range;

pub(super) const CERTIFICATE: &str = "the certificate of the other end is not checked";
/// The mode without a check of OpenSSL, wolfSSL and Mbed TLS
pub(super) const MODES_WITHOUT_A_CHECK: &[&str] = &[
    "SSL_VERIFY_NONE",
    "WOLFSSL_VERIFY_NONE",
    "MBEDTLS_SSL_VERIFY_NONE",
];
const EVERY: &str = "every certificate of a server is accepted";
const SELF_SIGNED: &str = "a certificate signed with its own key is accepted from anyone";

/// How many signs and names are looked at around one place.
const MOST_AROUND: usize = 2000;
/// How many brackets are looked at around one place.
const MOST_BRACKETS: usize = 12;

/// Names in C that only a server uses.
const SERVER_IN_C: &[&str] = &[
    "BIO_do_accept",
    "BIO_new_accept",
    "MBEDTLS_SSL_IS_SERVER",
    "SSL_CTX_set_alpn_select_cb",
    "SSL_CTX_set_client_CA_list",
    "SSL_CTX_set_session_id_context",
    "SSL_CTX_set_tlsext_servername_callback",
    "SSL_accept",
    "SSL_load_client_CA_file",
    "SSL_set_accept_state",
    "mbedtls_net_accept",
    "mbedtls_net_bind",
    "mbedtls_ssl_set_client_transport_id",
    "wolfSSL_accept",
    "wolfSSL_set_accept_state",
];

/// Names in Erlang and Elixir that show a server.
const SERVER_IN_ERLANG: &[&str] = &[
    "Bandit",
    "Cowboy",
    "ThousandIsland",
    "cowboy",
    "fail_if_no_peer_cert",
    "handshake",
    "listen",
    "mochiweb_http",
    "ranch",
    "ssl_accept",
    "start_listener",
    "yaws",
];

/// Calls of Erlang and Elixir that begin a connection.
const CLIENT_IN_ERLANG: &[&str] = &[
    "connect", "delete", "get", "head", "open", "options", "patch", "post", "put", "request",
];

/// The modules whose functions only work on a list.
const OF_LISTS: &[&str] = &[
    "Access",
    "Application",
    "Enum",
    "Keyword",
    "List",
    "Map",
    "application",
    "io",
    "lists",
    "maps",
    "proplists",
];

/// The calls of Guzzle that take options of a request.
const OF_GUZZLE: &[&str] = &[
    "Client",
    "GuzzleClient",
    "HttpClient",
    "delete",
    "deleteAsync",
    "get",
    "getAsync",
    "head",
    "headAsync",
    "options",
    "patch",
    "patchAsync",
    "post",
    "postAsync",
    "put",
    "putAsync",
    "request",
    "requestAsync",
    "send",
    "sendAsync",
];

/// What a whole file shows, looked up once.
#[derive(Clone, Copy, Default)]
pub(super) struct Seen {
    server: bool,
    /// The program asks for the result of the check by itself.
    asks_itself: bool,
    guzzle: bool,
    trust_manager: bool,
}

impl Code<'_> {
    pub(super) fn seen_of_partners(&self) -> Seen {
        let mut seen = Seen::default();
        for at in 0..self.tokens.len() {
            let Some(word) = self.word(at) else {
                continue;
            };
            match self.language {
                Language::C => {
                    seen.server |= word.ends_with("server_method")
                        || SERVER_IN_C.contains(&word)
                        || (matches!(word, "listen" | "accept") && self.is_sign(at + 1, "("));
                    seen.asks_itself |=
                        matches!(word, "SSL_get_verify_result" | "wolfSSL_get_verify_result");
                }
                Language::Erlang | Language::Elixir => {
                    seen.server |= SERVER_IN_ERLANG.contains(&word) || word.ends_with("Endpoint");
                }
                Language::Php => {
                    seen.server |= word.eq_ignore_ascii_case("stream_socket_server");
                    seen.guzzle |= word == "GuzzleHttp";
                }
                Language::Java => {
                    seen.trust_manager |=
                        matches!(word, "X509TrustManager" | "X509ExtendedTrustManager");
                }
                _ => return seen,
            }
        }
        seen
    }

    /// What a name switches off that says so only in its place.
    pub(super) fn switched_off_in_its_place(
        &mut self,
        at: usize,
        name: &str,
        seen: Seen,
    ) -> Option<&'static str> {
        match self.language {
            Language::C => self
                .asks_for_no_certificate(at, name, seen)
                .then_some(CERTIFICATE),
            Language::Erlang | Language::Elixir => {
                (name == "verify" && self.verifies_none(at, seen)).then_some(CERTIFICATE)
            }
            Language::Java => {
                (name == "checkServerTrusted" && seen.trust_manager && self.has_an_empty_body(at))
                    .then_some(EVERY)
            }
            Language::PowerShell => self.skips_the_check(at, name).then_some(CERTIFICATE),
            Language::Php => match name {
                "allow_self_signed" => {
                    (!seen.server && self.allows_self_signed(at)).then_some(SELF_SIGNED)
                }
                "verify" | "VERIFY" => {
                    (seen.guzzle && self.is_off_in_guzzle(at, name)).then_some(CERTIFICATE)
                }
                _ => None,
            },
            _ => None,
        }
    }

    // ---- places

    /// The bracket that is open at a place.
    fn around(&self, at: usize) -> Option<usize> {
        let mut at = at;
        for _ in 0..MOST_AROUND {
            at = at.checked_sub(1)?;
            if self.kind(at) != Some(Kind::Sign) {
                continue;
            }
            match self.text(at) {
                "(" | "[" | "{" => return Some(at),
                ")" | "]" | "}" => at = self.opens(at)?,
                _ => {}
            }
        }
        None
    }

    /// The places of a key right in a list, or first in one of its tuples.
    fn keys_in(&self, open: usize, key: &str) -> Vec<usize> {
        let mut found = Vec::new();
        let Some(close) = self.closes(open) else {
            return found;
        };
        let mut at = open + 1;
        while at < close.min(open + MOST_AROUND) {
            let mut place = at;
            if self.is_sign(at, "{") {
                place += 1 + usize::from(self.is_sign(at + 1, ":"));
            }
            if self.atom_at(place) == Some(key) {
                found.push(place);
            }
            at = self.closes(at).unwrap_or(at) + 1;
        }
        found
    }

    fn atom_at(&self, at: usize) -> Option<&str> {
        self.word(at).or_else(|| self.plain_text(at))
    }

    /// Nothing more of the value stands here.
    fn is_the_end_of_a_value(&self, at: usize) -> bool {
        match self.kind(at) {
            None | Some(Kind::LineEnd) => true,
            Some(Kind::Sign) => matches!(self.text(at), ";" | "," | ")" | "]" | "}"),
            _ => false,
        }
    }

    // ---- C

    /// `SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL)` of a client
    fn asks_for_no_certificate(&mut self, at: usize, name: &str, seen: Seen) -> bool {
        let of_mbedtls = match name {
            "SSL_CTX_set_verify"
            | "SSL_set_verify"
            | "wolfSSL_CTX_set_verify"
            | "wolfSSL_set_verify" => false,
            "mbedtls_ssl_conf_authmode" => true,
            _ => return false,
        };
        let Some((who, mode)) = self.who_and_mode(at) else {
            return false;
        };
        if !self.is_mode_none(&mode) || (!of_mbedtls && seen.asks_itself) {
            return false;
        }
        let named_server = who.clone().any(|part| {
            let name = self.text(part).to_ascii_lowercase();
            ["server", "srv", "listen"]
                .iter()
                .any(|word| name.contains(word))
        });
        if named_server || self.is_set_again(at, name, &who) {
            return false;
        }
        self.is_a_client(at, who, 0).unwrap_or(!seen.server)
    }

    /// The first two arguments of a call that is closed.
    fn who_and_mode(&self, at: usize) -> Option<(Range<usize>, Range<usize>)> {
        self.closes(at + 1).filter(|_| self.is_sign(at + 1, "("))?;
        let given = self.arguments(at);
        let mut who = given.first()?.clone();
        while self.is_sign(who.start, "&") {
            who.start += 1;
        }
        Some((who, given.get(1)?.clone()))
    }

    /// Whether an argument is the mode without a check, also behind a macro or
    /// a variable that the file gives one value. Each of the constants is 0.
    fn is_mode_none(&mut self, mode: &Range<usize>) -> bool {
        let whole = self.without_types(mode);
        if let Value::Number(number) = self.value(whole, 0) {
            return number == 0;
        }
        self.constant_at(Some(mode))
            .is_some_and(|word| MODES_WITHOUT_A_CHECK.contains(&word))
    }

    fn is_the_same(&self, part: &Range<usize>, at: usize) -> bool {
        !part.is_empty()
            && part
                .clone()
                .zip(at..)
                .all(|(one, other)| self.bytes(one) == self.bytes(other))
    }

    /// Whether the same block sets another mode further down, before the
    /// connection begins: the last one counts.
    fn is_set_again(&mut self, at: usize, name: &str, who: &Range<usize>) -> bool {
        let mut place = self.closes(at + 1).unwrap_or(at) + 1;
        let end = place + MOST_AROUND;
        while place < end {
            match self.text(place) {
                ""
                | "}"
                | "return"
                | "SSL_new"
                | "SSL_connect"
                | "SSL_do_handshake"
                | "wolfSSL_new"
                | "wolfSSL_connect"
                | "mbedtls_ssl_handshake" => return false,
                "{" => place = self.closes(place).unwrap_or(end),
                word if word == name => {
                    // Not `if (check) SSL_set_verify(...)`
                    let plain = self.before(place).is_some_and(|before| {
                        self.is_sign(before, ";") || self.is_sign(before, "}")
                    });
                    let other = self.who_and_mode(place).is_some_and(|(whose, mode)| {
                        whose.len() == who.len()
                            && self.is_the_same(who, whose.start)
                            && !self.is_mode_none(&mode)
                    });
                    if plain && other {
                        return true;
                    }
                }
                _ => {}
            }
            place += 1;
        }
        false
    }

    /// What the last lines before say that made the object: `ctx =
    /// SSL_CTX_new(TLS_client_method())`, `ssl = SSL_new(ctx)`,
    /// `mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_CLIENT, ...)`
    fn is_a_client(&self, at: usize, who: Range<usize>, depth: u32) -> Option<bool> {
        for place in (at.saturating_sub(MOST_AROUND)..at).rev() {
            if self.is_word(place, "mbedtls_ssl_config_defaults") {
                let given = self.who_and_mode(place);
                if let Some((_, role)) =
                    given.filter(|(whose, _)| self.is_the_same(&who, whose.start))
                {
                    let mut role = role.map(|part| self.text(part));
                    return role.find_map(|word| match word {
                        "MBEDTLS_SSL_IS_CLIENT" => Some(true),
                        "MBEDTLS_SSL_IS_SERVER" => Some(false),
                        _ => None,
                    });
                }
            }
            let value = place + who.len() + 1;
            if !self.is_the_same(&who, place) || !self.is_sign(value - 1, "=") {
                continue;
            }
            for part in (value..value + 12).take_while(|part| !self.is_sign(*part, ";")) {
                let word = self.text(part);
                if word.ends_with("client_method") {
                    return Some(true);
                }
                if word.ends_with("server_method") {
                    return Some(false);
                }
                if matches!(word, "SSL_new" | "wolfSSL_new") && depth == 0 {
                    let from = self.arguments(part).first()?.clone();
                    return self.is_a_client(place, from, 1);
                }
            }
            return None;
        }
        None
    }

    // ---- Erlang and Elixir

    /// `{verify, verify_none}`, `verify: :verify_none`
    fn verifies_none(&self, at: usize, seen: Seen) -> bool {
        let Some(mut value) = self.value_behind(at) else {
            return false;
        };
        let elixir = self.language == Language::Elixir;
        if elixir && self.is_sign(value, ":") {
            value += 1;
        }
        if self.atom_at(value) != Some("verify_none") || !self.is_the_end_of_a_value(value + 1) {
            return false;
        }
        let mut open = self.around(at);
        // The pair itself
        if self.is_sign(at + 1, ",") {
            let before = at.checked_sub(1 + usize::from(elixir));
            let pair = open.filter(|open| Some(*open) == before && self.is_sign(*open, "{"));
            let closed = pair.and_then(|pair| self.closes(pair));
            if closed.is_none() || closed != Some(self.next(value + 1)) {
                return false;
            }
            if self.is_a_pattern(pair) {
                return false;
            }
            open = pair.and_then(|pair| self.around(pair));
        }
        let list = open.filter(|open| !self.is_sign(*open, "("));
        if let Some(list) = list {
            // The last of two counts ("so we get the last set option if set
            // twice", `ssl.erl`). With a function of its own the program checks
            // by itself.
            if self.keys_in(list, "verify").last() != Some(&at)
                || !self.keys_in(list, "verify_fun").is_empty()
            {
                return false;
            }
        }
        for _ in 0..MOST_BRACKETS {
            let Some(place) = open else {
                break;
            };
            if self.is_a_pattern(open) || self.closes(place).is_none() {
                return false;
            }
            if let Some(client) = self.is_called_by_a_client(place) {
                return client;
            }
            open = self.around(place);
        }
        // A server cannot do without them.
        let of_a_server = list.is_some_and(|list| {
            ["certfile", "keyfile", "certs_keys"]
                .iter()
                .any(|key| !self.keys_in(list, key).is_empty())
        });
        !seen.server && !of_a_server
    }

    /// `{verify, verify_none} -> ...`, `X =:= {verify, verify_none}`: what is
    /// only compared.
    fn is_a_pattern(&self, open: Option<usize>) -> bool {
        let Some(open) = open else {
            return false;
        };
        let behind = self
            .closes(open)
            .map_or("", |close| self.text(self.next(close + 1)));
        // `->`, `=`, `==`, `=:=`
        if behind.starts_with('=') || behind.starts_with('-') || behind == "when" {
            return true;
        }
        self.before(open).is_some_and(|sign| {
            let text = self.text(sign);
            let more = sign.checked_sub(1).is_some_and(|sign| {
                self.kind(sign) == Some(Kind::Sign) && matches!(self.text(sign), "=" | ":" | "!")
            });
            self.kind(sign) == Some(Kind::Sign) && text.ends_with('=') && (text.len() > 1 || more)
        })
    }

    /// Whether the call of a bracket begins a connection (`Some(true)`), waits
    /// for one or does neither (`Some(false)`), or says nothing about it.
    fn is_called_by_a_client(&self, open: usize) -> Option<bool> {
        let mut before = self.before(open)?;
        if !self.is_sign(open, "(") {
            // `https: [...]` of Phoenix
            let key = before.checked_sub(1)?;
            return (self.is_sign(before, ":") && self.is_word(key, "https")).then_some(false);
        }
        // `HTTPoison.get!(...)`
        if self.is_sign(before, "!") {
            before = before.checked_sub(1)?;
        }
        let name = self.word(before)?;
        let joint = before.checked_sub(1);
        if joint.is_some_and(|at| matches!(self.text(at), "def" | "defp")) {
            return Some(false);
        }
        let joint = joint.filter(|at| self.is_sign(*at, ":") || self.is_sign(*at, "."));
        let owner = joint
            .and_then(|joint| joint.checked_sub(1))
            .and_then(|at| self.word(at));
        if owner.is_some_and(|owner| OF_LISTS.contains(&owner)) {
            let asks = [
                "delete",
                "format",
                "keydelete",
                "keymember",
                "member",
                "member?",
                "subtract",
            ];
            return asks.contains(&name).then_some(false);
        }
        if SERVER_IN_ERLANG.contains(&name) {
            return Some(false);
        }
        (owner.is_some() && CLIENT_IN_ERLANG.contains(&name)).then_some(true)
    }

    // ---- Java

    /// `public void checkServerTrusted(...) throws ... { }`
    fn has_an_empty_body(&self, at: usize) -> bool {
        let called = self
            .before(at)
            .is_some_and(|before| self.is_sign(before, "."));
        let Some(close) = self.closes(at + 1).filter(|_| self.is_sign(at + 1, "(")) else {
            return false;
        };
        let body = (close + 1..close + 24)
            .take_while(|place| {
                self.is_sign(*place, "{")
                    || self.word(*place).is_some()
                    || self.kind(*place) == Some(Kind::LineEnd)
                    || [",", ".", ":", "="]
                        .iter()
                        .any(|sign| self.is_sign(*place, sign))
            })
            .find(|place| self.is_sign(*place, "{"));
        !called && body.is_some_and(|body| self.closes(body) == Some(self.next(body + 1)))
    }

    /// `new HostnameVerifier() { public boolean verify(...) { return true; } }`
    /// in the call behind a name
    pub(super) fn has_a_verifier_that_says_yes(&self, open: usize) -> bool {
        let Some(close) = self.closes(open) else {
            return false;
        };
        let verify = (open + 1..close.min(open + 40))
            .find(|at| self.is_word(*at, "verify") && self.is_sign(*at + 1, "("));
        let Some(behind) = verify.and_then(|at| self.closes(at + 1)) else {
            return false;
        };
        let of_the_type = (open + 1..behind).any(|at| self.is_word(at, "HostnameVerifier"));
        // `: Boolean`
        let body =
            (behind + 1..behind + 6).find(|at| self.is_sign(*at, "{") || self.is_sign(*at, "="));
        of_the_type
            && body.is_some_and(|body| {
                let value = body + usize::from(self.is_sign(body, "="));
                self.only_says_yes(value)
            })
    }

    // ---- PowerShell

    /// `-SkipCertificateCheck`, and `SkipCertificateCheck = $true` in a table
    /// whose values are given to a command
    fn skips_the_check(&self, at: usize, name: &str) -> bool {
        const OPTION: &str = "SkipCertificateCheck";
        let yes = |at: usize| {
            self.word(at)
                .is_some_and(|word| word.eq_ignore_ascii_case("$true"))
                && (self.is_the_end_of_a_value(at + 1) || self.is_sign(at + 1, "|"))
        };
        if self.kind(at) == Some(Kind::Word) {
            let start = self.tokens.get(at).map_or(0, |token| token.range().start);
            let start = start + name.len() - name.trim_start_matches('-').len();
            let before = |back: usize| {
                start
                    .checked_sub(back)
                    .and_then(|place| self.data.get(place))
            };
            let named = name.trim_start_matches('-').eq_ignore_ascii_case(OPTION);
            if named && before(1) == Some(&b'-') {
                let alone = before(2).is_none_or(u8::is_ascii_whitespace);
                return alone && (!self.is_sign(at + 1, ":") || yes(at + 2));
            }
            if !named {
                return false;
            }
        } else {
            // `$PSDefaultParameterValues['Invoke-*:SkipCertificateCheck']`
            let last = name.rsplit(':').next().unwrap_or("");
            if !last.eq_ignore_ascii_case(OPTION) {
                return false;
            }
        }
        let Some(value) = self.value_behind(at).filter(|value| yes(*value)) else {
            return false;
        };
        let before = self.before(at);
        if self.is_sign(value - 1, ",") {
            // `$options.Add('SkipCertificateCheck', $true)`
            return before.is_some_and(|open| {
                self.is_sign(open, "(")
                    && open
                        .checked_sub(1)
                        .is_some_and(|at| self.is_word(at, "Add"))
            });
        }
        let of_an_object =
            before.is_some_and(|sign| self.is_sign(sign, ".") || self.is_sign(sign, "["));
        of_an_object
            || self.around(at).is_some_and(|open| {
                self.is_sign(open, "{")
                    && open
                        .checked_sub(1)
                        .is_some_and(|sign| self.text(sign).ends_with('@'))
            })
    }

    // ---- PHP

    /// `'allow_self_signed' => true`, where the check is not off as a whole
    fn allows_self_signed(&self, at: usize) -> bool {
        let on = self.value_behind(at).is_some_and(|value| {
            let word = self.atom_at(value).unwrap_or("");
            (word.eq_ignore_ascii_case("true") || word == "1")
                && self.is_the_end_of_a_value(value + 1)
        });
        let list = self.around(at);
        on && list.is_none_or(|list| {
            self.is_the_last_of_its_name(list, at)
                && !self.keys_in(list, "verify_peer").into_iter().any(|key| {
                    self.value_behind(key)
                        .is_some_and(|value| self.is_off(value))
                })
        })
    }

    /// Whether no other key of the same name stands further down in the array
    /// around a place.
    pub(super) fn is_the_last_of_its_array(&self, at: usize) -> bool {
        self.around(at)
            .is_none_or(|list| self.is_the_last_of_its_name(list, at))
    }

    /// Of two keys of one name in an array the last one counts.
    fn is_the_last_of_its_name(&self, list: usize, at: usize) -> bool {
        let name = self.atom_at(at).unwrap_or("");
        self.keys_in(list, name)
            .last()
            .is_none_or(|last| *last == at)
    }

    /// `new Client(['verify' => false])`, `RequestOptions::VERIFY => false`
    fn is_off_in_guzzle(&self, at: usize, name: &str) -> bool {
        let off = self.value_behind(at).is_some_and(|value| {
            self.word(value)
                .is_some_and(|word| word.eq_ignore_ascii_case("false"))
                && self.is_the_end_of_a_value(value + 1)
        });
        if !off || self.is_sign(at + 1, ",") {
            return false;
        }
        let list = self.around(at);
        if name == "VERIFY" {
            return (at.saturating_sub(3)..at).any(|at| self.is_word(at, "RequestOptions"));
        }
        let Some(list) = list.filter(|list| self.is_the_last_of_its_name(*list, at)) else {
            return false;
        };
        let Some(mut before) = self.before(list) else {
            return false;
        };
        if self.is_word(before, "array") {
            before = self.before(before).unwrap_or(before);
        }
        // An argument, and not a value within one
        (self.is_sign(before, "(") || self.is_sign(before, ","))
            && self
                .around(before + 1)
                .filter(|open| self.is_sign(*open, "("))
                .and_then(|open| self.word(self.before(open)?))
                .is_some_and(|call| OF_GUZZLE.contains(&call))
    }
}
