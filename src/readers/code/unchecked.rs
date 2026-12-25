//! Calls and options that switch off the check of who is at the other end of
//! a connection, by names that say nothing else. Python, Rust and the
//! languages of .NET have their own places for it, and `unchecked_calls` has
//! the names that say it only in their place.
//!
//! Sources: the manuals of the package `crypto/tls` of Go, of the module `tls`
//! of Node.js, of `Net::HTTP` and OpenSSL for Ruby, of libcurl
//! (`CURLOPT_SSL_VERIFYPEER`, `CURLOPT_SSL_VERIFYHOST`), of the SSL context
//! options of PHP, of `IO::Socket::SSL` and `LWP::UserAgent` for Perl, of
//! Apache HttpClient, and curl(1), wget(1) and ssh_config(5).

use super::facts::What;
use super::unchecked_calls::{Seen, CERTIFICATE};
use super::{Code, Kind, Language};
use crate::model::ProtocolType;
use regex::bytes::Regex;
use std::sync::LazyLock;

/// The words of which one stands in every such place.
static WORDS: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(concat!(
        r"InsecureSkipVerify|rejectUnauthorized|NODE_TLS_REJECT_UNAUTHORIZED|VERIFY_NONE",
        r"|verify_ssl|CURLOPT_SSL_VERIFY|verify_peer|SSL_verify_mode|verify_hostname",
        r"|HostnameVerifier|hostnameVerifier|HOSTNAME_VERIFIER|TrustAllStrategy",
        r"|\bcurl\b|--no-check-certificate|verify_none|checkServerTrusted",
        r"|(?i:SkipCertificateCheck)|allow_self_signed|(?:SSL|ssl)[A-Za-z_]*_set_verify",
        r"|mbedtls_ssl_conf_authmode|GuzzleHttp",
    ))
    .ok()
});

const NAME: &str = "the name in the certificate of the other end is not checked";

/// The options of curl(1) of one letter that take a value: what stands behind
/// one of them in the same word is that value.
const WITH_A_VALUE: &str = "AbCdDeEFHKmoPQrtTuUwxXyYz";

/// Whether a text may switch such a check off.
pub(super) fn mentions(data: &[u8]) -> bool {
    WORDS.as_ref().is_some_and(|words| words.is_match(data))
}

impl Code<'_> {
    pub(super) fn unchecked_partners(&mut self) {
        if !mentions(self.data) {
            return;
        }
        if self.language == Language::Shell {
            for command in self.tls_commands.clone() {
                self.unchecked_by_a_command(&command);
            }
            return;
        }
        // A name in Go and C is followed to its value by the blocks around it.
        if matches!(self.language, Language::Go | Language::C) {
            self.prepare();
        }

        if self.other_bracket.is_empty() {
            self.match_brackets();
        }
        let seen = self.seen_of_partners();
        for at in 0..self.tokens.len() {
            let name = match self.kind(at) {
                Some(Kind::Word) => self.text(at),
                Some(Kind::Text) => self.plain_text(at).unwrap_or(""),
                _ => continue,
            };
            if let Some(why) = self.switched_off(at, name, seen) {
                let symbol = name.to_string();
                self.fact(at, symbol, What::PeerNotChecked(ProtocolType::Tls, why));
            }
        }
    }

    /// What a name switches off with the value behind it.
    fn switched_off(&mut self, at: usize, name: &str, seen: Seen) -> Option<&'static str> {
        let value = self.value_behind(at);
        let off = value.is_some_and(|at| self.is_off(at));
        match (self.language, name) {
            // With one of the two others the program checks by itself.
            (Language::Go, "InsecureSkipVerify") => (value
                .is_some_and(|at| self.is_true_in_go(at))
                && !self.has_word(&["VerifyPeerCertificate", "VerifyConnection"]))
            .then_some(CERTIFICATE),
            // Of two keys of one name in an array of PHP the last one counts.
            (
                Language::Php,
                "verify_peer"
                | "verify_peer_name"
                | "CURLOPT_SSL_VERIFYPEER"
                | "CURLOPT_SSL_VERIFYHOST",
            ) if off && !self.is_the_last_of_its_array(at) => None,
            (Language::JavaScript, "rejectUnauthorized" | "NODE_TLS_REJECT_UNAUTHORIZED")
            | (Language::Php | Language::C, "CURLOPT_SSL_VERIFYPEER")
            | (Language::Php, "verify_peer")
            | (Language::Ruby, "verify_ssl") => off.then_some(CERTIFICATE),
            (Language::Php | Language::C, "CURLOPT_SSL_VERIFYHOST")
            | (Language::Php, "verify_peer_name")
            | (Language::Perl, "verify_hostname") => off.then_some(NAME),
            // A server that asks for no certificate says the same.
            (Language::Ruby, "verify_mode" | "ssl_verify_mode")
            | (Language::Perl, "SSL_verify_mode") => {
                let none = |at: usize| {
                    let words = at..at.saturating_add(8);
                    self.is_off(at)
                        || words
                            .take_while(|n| self.line(*n) == self.line(at))
                            .any(|n| matches!(self.text(n), "VERIFY_NONE" | "SSL_VERIFY_NONE"))
                };
                (value.is_some_and(none) && !self.has_word(&["SSLServer", "SSL_server", "Listen"]))
                    .then_some(CERTIFICATE)
            }
            (Language::Java, "NoopHostnameVerifier" | "TrustAllStrategy") => (self
                .is_sign(at + 1, ".")
                && self.is_word(at + 2, "INSTANCE"))
            .then_some(if name.starts_with("Noop") {
                NAME
            } else {
                CERTIFICATE
            }),
            // Not where it is only made known.
            (Language::Java, "ALLOW_ALL_HOSTNAME_VERIFIER") => {
                (self.is_sign(at + 1, ")") || self.is_sign(at + 1, ",")).then_some(NAME)
            }
            (
                Language::Java,
                "setHostnameVerifier" | "setDefaultHostnameVerifier" | "hostnameVerifier",
            ) => (self.always_says_yes(at + 1) || self.has_a_verifier_that_says_yes(at + 1))
                .then_some(NAME),
            _ => self.switched_off_in_its_place(at, name, seen),
        }
    }

    /// `true`, or a name that has this value and no other one.
    fn is_true_in_go(&self, at: usize) -> bool {
        self.is_word(at, "true")
            || (self.ends_expression(at + 1)
                && self.declared_once(at).is_some_and(|value| {
                    self.is_word(value, "true") && self.ends_expression(value + 1)
                }))
    }

    /// The token behind `name:`, `name =`, `name =>`, `name,` or `["name"] =`.
    pub(super) fn value_behind(&self, at: usize) -> Option<usize> {
        let mut at = at + 1;
        if self.is_sign(at, "]") {
            at += 1;
        }
        let gives = [":", "=", ",", "=>"]
            .iter()
            .any(|sign| self.is_sign(at, sign));
        if !gives {
            return None;
        }
        // `=>` as two signs
        if self.is_sign(at, "=") && self.is_sign(at + 1, ">") {
            at += 1;
        }
        Some(at + 1)
    }

    /// `false`, `0`, `0L`, `"0"`, and nothing more behind it.
    pub(super) fn is_off(&self, at: usize) -> bool {
        let value = match self.kind(at) {
            Some(Kind::Text) => self.plain_text(at).unwrap_or(""),
            _ => self.text(at),
        };
        let goes_on = ["|", "+", ".", "?", "(", "&&", "||", "=="]
            .iter()
            .any(|sign| self.is_sign(at + 1, sign));
        !goes_on
            && ["false", "0", "0L", "no"]
                .iter()
                .any(|off| value.eq_ignore_ascii_case(off))
    }

    /// `((host, session) -> true)`, `{ _, _ -> true }`, `((host, session) -> {
    /// return true; })`
    fn always_says_yes(&self, from: usize) -> bool {
        if !self.is_sign(from, "(") && !self.is_sign(from, "{") {
            return false;
        }
        (from..from.saturating_add(10)).any(|at| {
            let behind = if self.is_sign(at, "->") {
                at + 1
            } else if self.is_sign(at, "-") && self.is_sign(at + 1, ">") {
                at + 2
            } else {
                return false;
            };
            (self.is_sign(behind, "{") && self.only_says_yes(behind))
                || self.is_word(behind, "true")
                    && (self.is_sign(behind + 1, ")") || self.is_sign(behind + 1, "}"))
        })
    }

    /// `curl -k`, `curl -sSkL`, `curl --insecure`, `wget
    /// --no-check-certificate`
    fn unchecked_by_a_command(&mut self, command: &[usize]) {
        let Some((first, words)) = command.split_first() else {
            return;
        };
        let name = self.text(*first).rsplit('/').next().unwrap_or("");
        let of_curl = |word: &str| {
            word == "--insecure"
                || word
                    .strip_prefix('-')
                    .filter(|letters| letters.bytes().all(|b| b.is_ascii_alphanumeric()))
                    .is_some_and(|letters| {
                        letters
                            .chars()
                            .take_while(|letter| !WITH_A_VALUE.contains(*letter))
                            .any(|letter| letter == 'k')
                    })
        };
        let found = words.iter().copied().find(|at| {
            let word = self.text(*at);
            match name {
                "curl" => of_curl(word),
                "wget" => word == "--no-check-certificate",
                _ => false,
            }
        });
        if let Some(at) = found {
            let symbol = format!("{name} {}", self.text(at));
            self.fact(
                at,
                symbol,
                What::PeerNotChecked(ProtocolType::Tls, CERTIFICATE),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::readers::code::PEER_NOT_CHECKED;
    use crate::readers::network::scan;

    /// The lines on which the check of the other end is switched off.
    fn lines(name: &str, text: &str) -> Vec<u32> {
        let mut lines: Vec<u32> = scan(name, text)
            .assets
            .iter()
            .filter(|asset| asset.properties.contains_key(PEER_NOT_CHECKED))
            .flat_map(|asset| asset.occurrences.iter().filter_map(|place| place.line))
            .collect();
        lines.sort_unstable();
        lines
    }

    #[test]
    fn a_check_that_is_switched_off_is_found_in_each_language() {
        for (name, text, want) in [
            ("a.go", "package main\nimport \"crypto/tls\"\nvar a = &tls.Config{InsecureSkipVerify: true, ServerName: \"x\"}\nfunc f(c *tls.Config) {\n\tc.InsecureSkipVerify = true\n}\n", vec![3, 5]),
            ("a.js", "const a = new https.Agent({ rejectUnauthorized: false });\nprocess.env.NODE_TLS_REJECT_UNAUTHORIZED = \"0\";\nprocess.env['NODE_TLS_REJECT_UNAUTHORIZED'] = 0;\n", vec![1, 2, 3]),
            ("a.ts", "const a: Options = { rejectUnauthorized: false };\n", vec![1]),
            ("a.rb", "http.use_ssl = true\nhttp.verify_mode = OpenSSL::SSL::VERIFY_NONE\nURI.open(u, ssl_verify_mode: OpenSSL::SSL::VERIFY_NONE)\n", vec![2, 3]),
            ("a.php", "<?php\ncurl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);\ncurl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 0);\n$o = ['ssl' => ['verify_peer' => false, 'verify_peer_name' => false]];\n", vec![2, 3, 4, 4]),
            ("a.c", "void f(CURL *h) {\n  curl_easy_setopt(h, CURLOPT_SSL_VERIFYPEER, 0L);\n}\n", vec![2]),
            ("a.pl", "my $s = IO::Socket::SSL->new(PeerAddr => $h, SSL_verify_mode => SSL_VERIFY_NONE);\nmy $u = LWP::UserAgent->new(ssl_opts => { verify_hostname => 0 });\n", vec![1, 2]),
            ("A.java", "class A { void f(HttpsURLConnection c) {\n c.setHostnameVerifier((host, session) -> true);\n b.setSSLHostnameVerifier(NoopHostnameVerifier.INSTANCE);\n} }\n", vec![2, 3]),
            ("A.kt", "fun f(b: OkHttpClient.Builder) {\n    b.hostnameVerifier { _, _ -> true }\n}\n", vec![2]),
            ("a.sh", "#!/bin/sh\ncurl -k https://a.example/\ncurl -sSkL https://a.example/\ncurl --insecure https://a.example/\nwget --no-check-certificate https://a.example/\n", vec![2, 3, 4, 5]),
        ] {
            assert_eq!(lines(name, text), want, "{name}");
        }
    }

    #[test]
    fn a_name_that_switches_the_check_off_in_go() {
        let go = |rest: &str| format!("package a\nimport \"crypto/tls\"\n{rest}");
        let config = "return &tls.Config{InsecureSkipVerify: skip}\n}\n";
        for (text, want) in [
            (format!("func f() *tls.Config {{\n\tskip := true\n\t{config}"), vec![5]),
            (format!("const skip = true\nfunc f() *tls.Config {{\n\t{config}"), vec![5]),
            ("var skip bool = true\nfunc f(c *tls.Config) {\n\tc.InsecureSkipVerify = skip\n}\n".to_string(), vec![5]),
            (format!("const skip = false\nfunc f() *tls.Config {{\n\t{config}"), vec![]),
            (format!("const skip = true\nfunc f(skip bool) *tls.Config {{\n\t{config}"), vec![]),
            (format!("func f(b bool) *tls.Config {{\n\tskip := true\n\tif b {{\n\t\tskip = false\n\t}}\n\t{config}"), vec![]),
            (format!("func f() *tls.Config {{\n\tskip := true\n\tflag.BoolVar(&skip, \"k\", false, \"\")\n\t{config}"), vec![]),
            (format!("func f() *tls.Config {{\n\tskip := true && old()\n\t{config}"), vec![]),
            (format!("func f() *tls.Config {{\n\t// skip := true\n\t{config}"), vec![]),
        ] {
            assert_eq!(lines("a.go", &go(&text)), want, "{text}");
        }
    }

    #[test]
    fn a_client_that_asks_for_no_check_is_found() {
        for (name, text, want) in [
            ("a.c", "void f(void) {\n  SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());\n  SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);\n}\n", vec![3]),
            ("b.c", "void f(SSL *ssl) {\n  SSL_set_verify(ssl,\n    SSL_VERIFY_NONE,\n    0);\n}\n", vec![2]),
            // Behind a macro, a variable and a cast.
            ("h.c", "#define MODE SSL_VERIFY_NONE\n#define OFF 0\n#define TWICE MODE\nvoid f(SSL *s, SSL *t, SSL *u, SSL *v) {\n SSL_set_verify(s, MODE, 0);\n SSL_set_verify(t, OFF, 0);\n SSL_set_verify(u, (TWICE), 0);\n int mode = SSL_VERIFY_NONE;\n SSL_set_verify(v, mode, 0);\n}\n", vec![5, 6, 7, 9]),
            // Both in one file: each by the object it is for.
            ("c.c", "void f(void) {\n SSL_CTX *a = SSL_CTX_new(TLS_client_method());\n SSL_CTX *b = SSL_CTX_new(TLS_server_method());\n SSL_CTX_set_verify(a, SSL_VERIFY_NONE, NULL);\n SSL_CTX_set_verify(b, SSL_VERIFY_NONE, NULL);\n SSL *s = SSL_new(a);\n SSL_set_verify(s, SSL_VERIFY_NONE, NULL);\n}\n", vec![4, 7]),
            ("d.c", "void f(int no) {\n if (no) { SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, 0); }\n else { SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, 0); }\n if (no) SSL_set_verify(s, SSL_VERIFY_NONE, 0);\n else SSL_set_verify(s, SSL_VERIFY_PEER, 0);\n}\n", vec![2, 4]),
            ("e.cpp", "void f() {\n wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_NONE, 0);\n mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_NONE);\n}\n", vec![2, 3]),
            ("g.c", "void f(void) {\n mbedtls_ssl_config_defaults(&c, MBEDTLS_SSL_IS_CLIENT, 0, 0);\n mbedtls_ssl_conf_authmode(&c, MBEDTLS_SSL_VERIFY_NONE);\n mbedtls_ssl_config_defaults(&s, MBEDTLS_SSL_IS_SERVER, 0, 0);\n mbedtls_ssl_conf_authmode(&s, MBEDTLS_SSL_VERIFY_NONE);\n}\n", vec![3]),
            ("a.erl", "-module(a).\nf() -> ssl:connect(\"h\", 443, [{verify, verify_none}]).\ng() -> httpc:request(get, {U, []}, [{ssl, [\n  {verify,\n   verify_none}]}], []).\nh() -> [{verify, verify_peer}, {'verify', 'verify_none'}].\n", vec![2, 4, 6]),
            // Beside a server the call itself says it.
            ("b.erl", "-module(b).\nf() -> ssl:listen(443, [{verify, verify_none}]).\ng() -> ssl:connect(\"h\", 443, [{certfile, C}, {verify, verify_none}]).\n", vec![3]),
            ("a.ex", "defmodule A do\n  def f, do: :ssl.connect(~c\"h\", 443, [versions: [:tlsv1], verify: :verify_none])\n  def g, do: HTTPoison.get!(u, [], ssl: [verify: :verify_none])\n  def h, do: :ssl.connect(~c\"h\", 443, verify: :verify_none)\n  def i, do: [{:verify, :verify_none}]\nend\n", vec![2, 3, 4, 5]),
            ("a.exs", "import Config\nconfig :a, A.Repo,\n  ssl_opts: [\n    verify: :verify_none\n  ]\n", vec![4]),
            ("A.java", "class A implements X509TrustManager {\n public void checkClientTrusted(X509Certificate[] c, String a) {}\n public void checkServerTrusted(X509Certificate[] c, String a) throws CertificateException {\n  // trust all\n }\n}\n", vec![3]),
            ("A.kt", "val a = object : X509TrustManager {\n  override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {\n  }\n}\n", vec![2]),
            ("B.java", "class B { void f() {\n c.setHostnameVerifier((host, session) -> { return true; });\n c.setHostnameVerifier(new HostnameVerifier() {\n  @Override public boolean verify(String h, SSLSession s) { return true; }\n });\n} }\n", vec![2, 3]),
            ("a.php", "<?php\nuse GuzzleHttp\\Client;\n$a = ['ssl' => ['allow_self_signed' => true]];\n$b = new Client(['verify' => false]);\n$b->get($u, array('verify' => false));\n$b->post($u, [RequestOptions::VERIFY => false]);\n", vec![3, 4, 5, 6]),
            ("a.ps1", "Invoke-WebRequest -Uri https://a.example -SkipCertificateCheck\nInvoke-RestMethod `\n  -skipcertificatecheck `\n  -Uri https://a.example\nirm https://a.example -SkipCertificateCheck:$true | Out-Null\n$o = @{\n  SkipCertificateCheck = $true\n}\n$o.SkipCertificateCheck = $true\n$o['SkipCertificateCheck'] = $true\n$PSDefaultParameterValues['Invoke-*:SkipCertificateCheck'] = $true\n$o.Add('SkipCertificateCheck', $true)\n", vec![1, 3, 5, 7, 9, 10, 11, 12]),
        ] {
            assert_eq!(lines(name, text), want, "{name}");
        }
    }

    #[test]
    fn a_server_that_asks_for_no_certificate_is_the_normal_case() {
        for (name, text) in [
            ("a.c", "void f(void) {\n SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());\n SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);\n}\n"),
            ("b.c", "void f(SSL *s) { SSL_set_verify(s, SSL_VERIFY_NONE, 0); SSL_accept(s); }\n"),
            ("c.c", "void f(void) { mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_NONE); mbedtls_net_accept(&l, &c, 0, 0, 0); }\n"),
            ("d.c", "void f(void) { SSL_CTX_set_verify(server_ctx, SSL_VERIFY_NONE, 0); }\n"),
            // Both, and nothing says which of them it is for.
            ("e.c", "void f(SSL *s, int a) { SSL_set_verify(s, SSL_VERIFY_NONE, 0); if (a) SSL_accept(s); else SSL_connect(s); }\n"),
            ("a.erl", "f(S) -> {ok, L} = ssl:listen(443, [{verify, verify_none}]), ssl:handshake(S, [{verify, verify_none}]).\n"),
            ("b.erl", "opts() -> [{certfile, \"c.pem\"}, {keyfile, \"k.pem\"}, {verify, verify_none}].\n"),
            ("a.ex", "{:ok, l} = :ssl.listen(443, certfile: c, verify: :verify_none)\n:ssl.handshake(s, verify: :verify_none)\n"),
            ("a.exs", "import Config\nconfig :a, AWeb.Endpoint, https: [port: 443, verify: :verify_none]\n"),
            ("a.php", "<?php\n$c = stream_context_create(['ssl' => ['allow_self_signed' => true]]);\n$s = stream_socket_server('ssl://0.0.0.0:1', $e, $m, 4, $c);\n"),
        ] {
            assert!(lines(name, text).is_empty(), "{name}: {:?}", lines(name, text));
        }
    }

    #[test]
    fn a_check_that_stays_on_is_not_reported() {
        for (name, text) in [
            ("a.c", "// SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, 0);\n/* SSL_set_verify(s, SSL_VERIFY_NONE, 0); */\nconst char *t = \"SSL_set_verify(s, SSL_VERIFY_NONE, 0)\";\nvoid f(int c) { SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, 0); SSL_set_verify(s, c ? SSL_VERIFY_PEER : SSL_VERIFY_NONE, 0); if (SSL_get_verify_mode(s) == SSL_VERIFY_NONE) {} }\n"),
            // Set twice: the last one counts.
            ("b.c", "void f(SSL_CTX *c) {\n SSL_CTX_set_verify(c, SSL_VERIFY_NONE, 0);\n g();\n SSL_CTX_set_verify(c, SSL_VERIFY_PEER, 0);\n}\n"),
            // The program asks for the result by itself.
            ("c.c", "void f(SSL *s) { SSL_set_verify(s, SSL_VERIFY_NONE, 0); SSL_connect(s); if (SSL_get_verify_result(s) != X509_V_OK) stop(); }\n"),
            ("d.c", "void f(SSL *s) { SSL_set_verify(s, SSL_VERIFY_NONE"),
            // A macro with the check, one with two values, one that is not in
            // the file, and a variable that is set again.
            ("e.c", "#define MODE SSL_VERIFY_PEER\nvoid f(SSL *s) { SSL_set_verify(s, MODE, 0); }\n"),
            ("f.c", "#ifdef OLD\n#define MODE SSL_VERIFY_NONE\n#else\n#define MODE SSL_VERIFY_PEER\n#endif\nvoid f(SSL *s) { SSL_set_verify(s, MODE, 0); }\n"),
            ("g.c", "#include \"mode.h\"\nvoid f(SSL *s) { SSL_set_verify(s, MODE, 0); }\n"),
            ("h.c", "void f(SSL *s, int check) { int mode = SSL_VERIFY_NONE; if (check) mode = SSL_VERIFY_PEER; SSL_set_verify(s, mode, 0); }\n"),
            ("a.erl", "%% ssl:connect(H, 443, [{verify, verify_none}])\nf() -> ssl:connect(\"h\", 443, [{verify, verify_none}, {verify, verify_peer}]).\ng() -> io:format(\"{verify, verify_none}\").\nh({verify, verify_none}) -> no;\nh(X) -> case X of {verify, verify_none} -> no end.\ni(O) -> lists:member({verify, verify_none}, O).\nj() -> ssl:connect(\"h\", 443, [{verify, verify_none}, {verify_fun, {fun k/3, []}}]).\n-type t() :: {verify, verify_none | verify_peer}.\n"),
            ("b.erl", "f() -> ssl:connect(\"h\", 443, [{verify, verify_none"),
            ("a.ex", "# verify: :verify_none\ndef f(verify: :verify_none), do: 1\n:ssl.connect(h, 443, verify: :verify_peer)\nIO.puts(\"verify: :verify_none\")\nx == [verify: :verify_none]\n"),
            ("A.java", "class A implements X509TrustManager {\n // public void checkServerTrusted(X509Certificate[] c, String a) {}\n public void checkServerTrusted(X509Certificate[] c, String a) throws CertificateException { tm.checkServerTrusted(c, a); }\n public void checkClientTrusted(X509Certificate[] c, String a) {}\n}\n"),
            ("B.java", "interface B { void checkServerTrusted(X509Certificate[] c, String a) throws CertificateException; X509TrustManager get(); }\n"),
            ("C.java", "class C implements X509TrustManager { public void checkServerTrusted(X509Certificate[] c, String a) {"),
            ("D.java", "class D { void f() { c.setHostnameVerifier(new HostnameVerifier() { public boolean verify(String h, SSLSession s) { return h.equals(\"a\"); } }); c.setHostnameVerifier((h, s) -> { log(h); return check(h); }); } }\n"),
            ("a.php", "<?php\nuse GuzzleHttp\\Client;\n$a = ['allow_self_signed' => false];\n$b = new Client(['verify' => true]);\n$b->post($u, ['json' => ['verify' => false]]);\n$c = ['allow_self_signed' => true, 'allow_self_signed' => false];\n// $b = new Client(['verify' => false]);\n$t = \"'verify' => false\";\n"),
            ("b.php", "<?php\n$form->get('x', ['verify' => false]);\n"),
            // Set twice in one array: the last one counts.
            ("c.php", "<?php\n$a = ['ssl' => ['verify_peer' => false, 'verify_peer_name' => false,\n 'verify_peer' => true, 'verify_peer_name' => true]];\ncurl_setopt_array($c, [CURLOPT_SSL_VERIFYPEER => 0, CURLOPT_SSL_VERIFYPEER => 1]);\n"),
            ("a.ps1", "Invoke-WebRequest https://a.example -SkipCertificateCheck:$false\nInvoke-WebRequest https://a.example -SkipCertificateCheck:$Skip\n# Invoke-WebRequest -SkipCertificateCheck\n<# -SkipCertificateCheck #>\nWrite-Host 'use -SkipCertificateCheck'\nparam([switch]$SkipCertificateCheck = $true)\n$o = @{ SkipCertificateCheck = $false }\n$o.SkipCertificateCheck = $Skip\n"),
        ] {
            assert!(lines(name, text).is_empty(), "{name}: {:?}", lines(name, text));
        }
        // The other way round it is off, and so it is in an array of its own.
        let text = "<?php\n$a = ['verify_peer' => true,\n 'verify_peer' => false];\n\
                    $b = [['verify_peer' => false],\n ['verify_peer' => true]];\n\
                    $o['ssl']['verify_peer'] = false;\n\
                    curl_setopt_array($c, array(CURLOPT_SSL_VERIFYPEER => false, CURLOPT_URL => $u));\n";
        assert_eq!(lines("d.php", text), [3, 4, 6, 7]);
    }

    #[test]
    fn what_checks_and_what_only_speaks_of_it_is_not_reported() {
        for (name, text) in [
            ("a.go", "package main\nimport \"crypto/tls\"\n// InsecureSkipVerify: true\nvar a = &tls.Config{InsecureSkipVerify: false}\nvar b = \"InsecureSkipVerify: true\"\n"),
            ("b.go", "package main\nimport \"crypto/tls\"\nvar a = &tls.Config{InsecureSkipVerify: true, VerifyConnection: check}\n"),
            ("a.js", "const a = new https.Agent({ rejectUnauthorized: true });\nconst b = { rejectUnauthorized };\nif (o.rejectUnauthorized == false) {}\nconst t = 'rejectUnauthorized: false';\n"),
            ("a.rb", "http.verify_mode = OpenSSL::SSL::VERIFY_PEER\n# http.verify_mode = OpenSSL::SSL::VERIFY_NONE\n"),
            ("b.rb", "s = OpenSSL::SSL::SSLServer.new(t, c)\nc.verify_mode = OpenSSL::SSL::VERIFY_NONE\n"),
            ("a.php", "<?php\ncurl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);\ncurl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 2);\n"),
            ("A.java", "import org.apache.http.conn.ssl.NoopHostnameVerifier;\nclass A { void f(HttpsURLConnection c) { c.setHostnameVerifier((h, s) -> check(h, s)); } }\n"),
            ("a.sh", "#!/bin/sh\ncurl -o keep https://a.example/\ncurl -H 'X: -k' https://a.example/\necho curl -k\n# curl -k https://a.example/\ncurl --key k.pem https://a.example/\n"),
        ] {
            assert!(lines(name, text).is_empty(), "{name}: {:?}", lines(name, text));
        }
    }
}
