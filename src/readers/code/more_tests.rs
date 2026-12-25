use super::tests::{finds, scanned};
use super::Language;
use crate::scan::ScanOptions;

#[test]
fn repair_a_windows_paths_and_expressions() {
    for (language, text) in [
        (
            Language::CSharp,
            "class A { void F() {\nCryptCreateHash(p, Win32.CALG_MD5,0,0,out h);\n} }",
        ),
        (
            Language::Pascal,
            "begin\nCryptCreateHash(p,Wcrypt2.CALG_MD5,0,0,@h);\nend.",
        ),
        (
            Language::C,
            "void f(){\nCryptCreateHash(p,Win32::CALG_MD5,0,0,&h);\n}",
        ),
    ] {
        assert_eq!(finds(language, text), ["MD5@2"]);
    }
    for expression in [
        "cfg->alg",
        "get_alg()",
        "array[i]",
        "0x8000 | 3",
        "strong ? CALG_SHA_256 : CALG_MD5",
        "ALG_CLASS_HASH | ALG_TYPE_ANY | ALG_SID_MD5",
    ] {
        let s = format!("void f(){{\nCryptCreateHash(p,{expression},0,0,&h);\n}}");
        assert!(
            finds(Language::C, &s).contains(&"Unknown (chosen at run time)@2".into()),
            "{expression}"
        );
    }
}

#[test]
fn repair_a_two_assignments_do_not_lend_the_last_name_to_all_calls() {
    let call="cl_abap_message_digest=>calculate_hash_for_char( EXPORTING if_algorithm = alg if_data = x ).";
    for s in [format!("METHOD a.\nCONSTANTS alg TYPE string VALUE 'MD5'.\n{call}\nENDMETHOD.\nMETHOD b.\nCONSTANTS alg TYPE string VALUE 'SHA512'.\n{call}\nENDMETHOD."),
              format!("DATA alg TYPE string VALUE 'SHA256'.\nalg = 'MD5'.\n{call}")] {
        let values=finds(Language::Abap,&s);
        assert!(values.contains(&"Unknown (chosen at run time)@3".into()),"{values:?}");
        if s.contains("METHOD b.") {assert!(values.contains(&"Unknown (chosen at run time)@7".into()));}
    }
    let s="-ifdef(LEGACY).\n-define(ALG, md5).\n-else.\n-define(ALG, sha256).\n-endif.\nf(X) -> crypto:hash(?ALG, X).";
    assert_eq!(
        finds(Language::Erlang, s),
        ["Unknown (chosen at run time)@6"]
    );
}

#[test]
fn repair_a_nested_and_flat_tls_options_are_bounded() {
    let text = "[tls::init -ssl3 1 ".repeat(128) + &"]".repeat(128);
    let mut code = super::Code::new(
        Language::Tcl,
        text.as_bytes(),
        super::split(Language::Tcl, text.as_bytes()),
    );
    code.look();
    assert_eq!(code.allowed.len(), 128);
    for (language, line) in [
        (Language::Tcl, "tls::init -ssl3 1\n"),
        (Language::Erlang, "ssl:connect(X,[{versions,[sslv3]}]).\n"),
    ] {
        let text = line.repeat(super::MOST_FINDS + 1);
        let mut code = super::Code::new(
            language,
            text.as_bytes(),
            super::split(language, text.as_bytes()),
        );
        code.look();
        assert!(code.stopped && code.allowed.len() + code.finds.len() <= super::MOST_FINDS);
    }
}

#[test]
fn nested_lua_hmac_does_not_revisit_an_argument_exponentially() {
    let start = crate::worktime::used();
    for name in ["openssl.hmac(", "openssl.hmac.new("] {
        let text = format!(
            "local openssl = require \"openssl\"\nlocal x = {}\"md5\"{}",
            name.repeat(40),
            ", filler)".repeat(40)
        );
        let calls = finds(Language::Lua, &text);
        assert!(!calls.is_empty());
    }
    assert!(crate::worktime::used() - start < std::time::Duration::from_secs(1));
}

#[test]
fn repair_a_nested_options_and_constant_paths_are_independent() {
    let s = "tls::init -ssl3 0 [tls::socket -tls1 1]\n[tls::init -tls1 0]";
    let mut code = super::Code::new(
        Language::Tcl,
        s.as_bytes(),
        super::split(Language::Tcl, s.as_bytes()),
    );
    code.look();
    assert_eq!(code.allowed.len(), 1);
    assert_eq!(code.allowed[0].symbol, "tls::socket");
    assert_eq!(finds(Language::C, "void f(){ CryptAcquireContext(&p,0,0,Win::PROV_RSA_FULL,0);\nCryptGenKey(p, Win::AT_SIGNATURE,0,&k); }"), ["RSA@2"]);
    assert_eq!(
        finds(
            Language::Erlang,
            "-define(ALG, md5).\n-define(ALG, md5).\nf(X) -> crypto:hash(?ALG, X)."
        ),
        ["MD5@3"]
    );
}

#[test]
fn repair_b_only_interpolating_quotes_open_expressions() {
    for (lang, literal, actual) in [
        (
            Language::Elixir,
            r##"~S"#{:crypto.hash(:md5, data)}""##,
            r##"~s"#{:crypto.hash(:md5, data)}""##,
        ),
        (
            Language::Elixir,
            "~S\"\"\"\n#{:crypto.hash(:md5, data)}\n\"\"\"",
            "~s\"\"\"\n#{:crypto.hash(:md5, data)}\n\"\"\"",
        ),
        (
            Language::Dart,
            "import 'package:crypto/crypto.dart';\na = r'${md5.convert(x)}';",
            "import 'package:crypto/crypto.dart';\na = '${md5.convert(x)}';",
        ),
        (
            Language::Julia,
            "using MD5\na = raw\"$(md5(x))\"",
            "using MD5\na = \"$(md5(x))\"",
        ),
        (
            Language::Ruby,
            "require 'digest'\na = '#{Digest::MD5.hexdigest(x)}'",
            "require 'digest'\na = \"#{Digest::MD5.hexdigest(x)}\"",
        ),
        (
            Language::PowerShell,
            "$a = '$([System.Security.Cryptography.MD5]::Create())'",
            "$a = \"$([System.Security.Cryptography.MD5]::Create())\"",
        ),
        (
            Language::PowerShell,
            "$a = @'\n$([System.Security.Cryptography.MD5]::Create())\n'@",
            "$a = @\"\n$([System.Security.Cryptography.MD5]::Create())\n\"@",
        ),
        (
            Language::Java,
            "def a = '${MessageDigest.getInstance(\"MD5\")}'",
            "def b = \"${MessageDigest.getInstance('MD5')}\"",
        ),
        (
            Language::Java,
            "def a = $/MessageDigest.getInstance('MD5')/$",
            "def b = $/${MessageDigest.getInstance('MD5')}/$",
        ),
    ] {
        assert!(finds(lang, literal).is_empty(), "{lang:?}");
        assert!(
            finds(lang, actual).iter().any(|s| s.starts_with("MD5@")),
            "{lang:?}"
        );
    }
}

#[test]
fn repair_b_r_raw_text_ends_only_at_its_own_delimiter() {
    for pair in ["()", "[]", "{}"] {
        for gaps in ["", "-", "---"] {
            let s = format!(
                "library(openssl)\nhelp <- r\"{gaps}{}ignore \"md5(x)\"{}{}\"\nsha256(x)\n",
                &pair[..1],
                &pair[1..],
                gaps
            );
            assert_eq!(finds(Language::R, &s), ["SHA-256@3"]);
        }
    }
    assert_eq!(finds(Language::R,"library(openssl)\np <- R\"(C:\\filler\\)\"\na <- sha1(x)\nb <- r\"(say \"hi)\"\nc <- sha256(x)\nd <- \"end\""),["SHA-1@3","SHA-256@5"]);
}

#[test]
fn repair_b_haskell_hiding_is_scoped_to_the_import() {
    let source="import Crypto.Hash hiding (MD5, SHA1)\nimport qualified Crypto.Hash as H\ndata Shoe = MD5 | SHA1\nf x = hashWith SHA256 x\ng x = hashWith H.MD5 x";
    assert_eq!(finds(Language::Haskell, source), ["SHA-256@4", "MD5@5"]);
}

#[test]
fn repair_b_julia_aliases_and_callbacks() {
    for source in [
        "import SHA as S\nS.sha1(x)",
        "using SHA: sha1 as h1\nh1(x)",
        "using SHA\nopen(sha1, path)",
    ] {
        assert_eq!(finds(Language::Julia, source), ["SHA-1@2"]);
    }
}

#[test]
fn repair_b_many_imports_and_provider_lookups_do_bounded_work() {
    let imports = "import Crypto.Hash\n".repeat(20_000)
        + &"unknown x\n".repeat(20_000)
        + "a = hashWith SHA256 msg";
    assert_eq!(finds(Language::Haskell, &imports), ["SHA-256@40001"]);
    let calls = String::from("void f(){CryptAcquireContext(&p,0,0,PROV_DSS,0);\n")
        + &"CryptGenKey(p, AT_SIGNATURE, 0, &k);\n".repeat(100_000)
        + "}";
    let found = finds(Language::C, &calls);
    assert_eq!(found.len(), super::MOST_FINDS);
    assert!(found.iter().all(|s| s.starts_with("DSA@")));
}

#[test]
fn repair_b_imports_cannot_create_a_call_in_another_module() {
    for s in [
        "import Other as S\nS.sha1(x)",
        "using Other: sha1 as h\nh(x)",
        "open(sha1, path)",
    ] {
        assert!(finds(Language::Julia, s).is_empty());
    }
    assert!(finds(
        Language::Haskell,
        "import Crypto.Hash as H hiding (MD5)\nfoo = H.MD5"
    )
    .is_empty());
    assert!(finds(
        Language::Haskell,
        "import qualified Crypto.Hash as H (SHA1)\nfoo = H.MD5"
    )
    .is_empty());
}

#[test]
fn repair_c_r_local_functions_do_not_hide_calls_from_named_arguments() {
    for bind in ["=", "<-", "<<-"] {
        for body in ["function(x) x", r"\(x) x"] {
            let text = format!("library(openssl)\nmd5 {bind} {body}\nmd5(x)\nopenssl::sha256(x)");
            assert_eq!(finds(Language::R, &text), ["SHA-256@4"]);
        }
    }
    assert_eq!(
        finds(
            Language::R,
            "library(openssl)\nf(md5 = function(x) x)\nmd5(x)"
        ),
        ["MD5@3"]
    );
}

#[test]
fn repair_c_haskell_quotes_are_distinct_from_comprehensions_and_splices() {
    let text =
        "import Crypto.Hash\nhelp = [r|MD5\nSHA1|]\nx = [e| MD5 |]\ny = [x|x <- xs, f SHA1 x]";
    assert_eq!(finds(Language::Haskell, text), ["MD5@4", "SHA-1@5"]);
}

#[test]
fn repair_c_tcl_braces_can_hold_plain_text_or_a_script() {
    for command in [
        "puts",
        "set help",
        "append help",
        "lappend help",
        "error",
        "return",
        "list",
        "string length",
        "format",
    ] {
        let text=format!("{command} {{\nmd5::md5 x; [md5::md5 y]\n}}\nproc z {{}} {{md5::md5 x}}\nif {{1}} {{md5::md5 y}}");
        assert_eq!(finds(Language::Tcl, &text), ["MD5@4", "MD5@5"], "{command}");
    }
}

#[test]
fn repair_c_nested_r_arguments_are_local_and_bounded() {
    assert_eq!(
        finds(
            Language::R,
            "library(digest)\ndigest(digest(x, algo='sha256'))"
        ),
        ["MD5@2", "SHA-256@2"]
    );
    let text = format!(
        "library(digest)\n{}x{}",
        "digest(".repeat(100_000),
        ")".repeat(100_000)
    );
    let start = crate::worktime::used();
    let mut code = super::Code::new(
        Language::R,
        text.as_bytes(),
        super::split(Language::R, text.as_bytes()),
    );
    code.calls_of_code();
    assert_eq!(code.finds.len(), super::MOST_FINDS);
    assert!(code.stopped);
    code.settle_steps();
    assert_eq!(code.finds.len(), 1);
    assert_eq!(code.finds[0].line, 2);
    assert!(crate::worktime::used() - start < std::time::Duration::from_secs(2));
}

#[test]
fn repair_c_windows_reports_fixed_identifiers_and_applicable_key_sizes() {
    let code = "void f(){\nCryptCreateHash(h,CALG_MAC,0,0,&k);\nCryptCreateHash(h,0x8005,0,0,&k);\nCryptGenKey(h,CALG_DH_EPHEM,0x02000000,&k);\nCryptGenKey(h,CALG_DSS_SIGN,0x02000000,&k);\nCryptGenKey(h,CALG_DH_SF,0x02000000 | CRYPT_PREGEN,&k);\nCryptDeriveKey(h,0x6802,h,0,&k);\nCryptCreateHash(h,0x8008,0,0,&k);\nCryptCreateHash(h,CALG_FILLER,0,0,&k);\n}";
    assert_eq!(
        finds(Language::C, code),
        [
            "Unknown (MAC)@2",
            "Unknown (MAC)@3",
            "FFDH-512@4",
            "DSA-512@5",
            "FFDH@6",
            "Unknown (SEAL)@7",
            "Unknown (SSL3-SHAMD5)@8",
            "Unknown (CALG_FILLER)@9"
        ]
    );
}

#[test]
fn lua_names_its_hashes_by_the_module_it_requires() {
    let found = finds(
        Language::Lua,
        r#"local resty_sha1 = require "resty.sha1"
local sha256 = require("resty.sha256")
local aes = require "resty.aes"
local digest = require "resty.openssl.digest"
local cipher = require("resty.openssl.cipher")
local md5 = ngx.md5
local s = resty_sha1:new()
local t = sha256:new()
local a = aes:new("AKeyForAES")
local b = assert(aes:new("k", nil, aes.cipher(256,"cbc"), { iv = "x" }))
local d = digest.new("sha512")
local c = cipher.new("aes-128-gcm")
local h = require("resty.openssl.hmac").new(key, "sha256")
local x = md5(ngx.var.uri)
if ok then ngx.say(ngx.hmac_sha1(key, "x")) end
local y = ngx.sha1_bin("x")
local z = digest.new(alg)
"#,
    );
    assert_eq!(
        found,
        [
            "SHA-1@7",
            "SHA-256@8",
            "AES-128-CBC@9",
            "AES-256-CBC@10",
            "SHA-512@11",
            "AES-128-GCM@12",
            "HMAC-SHA-256@13",
            "MD5@14",
            "HMAC-SHA-1@15",
            "SHA-1@16",
            "Unknown (chosen at run time)@17",
        ]
    );
    let found = finds(
        Language::Lua,
        r#"require "crypto"
local openssl = require 'openssl'
local digest = openssl.digest
local md5 = require "md5"
local sha = require("sha2")
print(crypto.digest("md5", "x"))
print(crypto.hmac.digest("sha1", "x", "key"))
local e = crypto.encrypt("des3", input, key)
local k = crypto.pkey.generate("rsa", 1024)
local a = digest.digest("sha256", msg)
local b = openssl.cipher.get('aes-256-cbc')
print(md5.sumhexa("x"), des56)
local d = sha.sha3_256("x")
local h = sha.hmac(sha.sha1, "key", "x")
local g = digest.new "md4"
"#,
    );
    assert_eq!(
        found,
        [
            "MD5@6",
            "HMAC-SHA-1@7",
            "3DES@8",
            "RSA-1024@9",
            "SHA-256@10",
            "AES-256-CBC@11",
            "MD5@12",
            "SHA3-256@13",
            "HMAC-SHA-1@14",
            "MD4@15",
        ]
    );
}

#[test]
fn a_script_of_nmap_names_its_algorithms_in_openssl() {
    let found = finds(
        Language::Lua,
        r#"local ok, openssl = pcall(require,'openssl')
x = openssl.md5(a .. b) .. openssl.sha1(c)
return openssl.encrypt("des-ecb", key, nil, challenge, false)
"#,
    );
    assert_eq!(found, ["MD5@2", "SHA-1@2", "DES-ECB@3"]);
    let found = finds(
        Language::Lua,
        "local openssl = stdnse.silent_require \"openssl\"\nreturn true, openssl.hmac(\"MD5\", k, m), openssl.digest('sha256', m)\n",
    );
    assert_eq!(found, ["HMAC-MD5@2", "SHA-256@2"]);
}

#[test]
fn a_name_in_lua_that_no_library_gives_says_nothing() {
    let found = finds(
        Language::Lua,
        r#"-- ngx.md5("comment")
--[==[ local m = require "resty.md5"
m:new() ]==]
local text = [[ ngx.md5("x") ]]
local s = "ngx.md5('x')"
local function md5(x) return x end
md5("x")
sha1.new("x")
crypto.digest("md5", "x")
foo.ngx.md5("x")
ngx.md5sum("x")
"#,
    );
    assert!(found.is_empty(), "{found:?}");
}

#[test]
fn tcl_is_read_by_the_commands_of_its_library() {
    let found = finds(
        Language::Tcl,
        r#"package require md5
package require aes
set h [::md5::md5 -hex $data]
puts "sum: [sha1::sha1 -hex $data]"
proc seal {k d} {
    return [aes::aes -mode ecb -dir encrypt -key $k $d]
}
set x [::aes::aes -dir decrypt \
    -key $k $d]
set d [::DES::des -mode cbc -key $k $d]
if {$ok} { sha2::hmac $k $d }
set b [blowfish::Init ofb $k $iv]
rc4::rc4 -key $k $d
::ripemd::ripemd160 $d; md4::md4 $d
set p [::md5crypt::md5crypt $word $salt]
set q [md5crypt::aprcrypt $word $salt]
"#,
    );
    assert_eq!(
        found,
        [
            "MD5@3",
            "SHA-1@4",
            "AES-ECB@6",
            "AES-CBC@8",
            "Unknown (DES or 3DES (the length of the key decides))@10",
            "HMAC-SHA-256@11",
            "Blowfish-OFB@12",
            "RC4@13",
            "RIPEMD-160@14",
            "MD4@14",
            "md5crypt@15",
            "md5crypt@16",
        ]
    );
    let found = finds(
        Language::Tcl,
        r#"# md5::md5 $x \
md5::md5 $x
proc ::md5::md5 {args} { }
namespace import ::sha1::sha1
puts "sha1::sha1 of a file"
puts {"}
md5sum::md5 $x
own::md5::md5 $x
set a(\") 1
"#,
    );
    assert!(found.is_empty(), "{found:?}");
}

#[test]
fn a_program_of_tcl_says_which_versions_of_tls_it_allows() {
    let inv = scanned(
        &[
            (
                "client.tcl",
                "package require tls\ntls::init -ssl2 0 -ssl3 1 -tls1 true -tls1.1 $x \\\n  -tls1.2 1\n",
            ),
            (
                "server.erl",
                "start() -> ssl:listen(443, [{versions, ['tlsv1.2', tlsv1]}]).\n% {versions, [sslv3]}\n",
            ),
            ("app.ex", "opts = [versions: [:\"tlsv1.1\"]]\n"),
            (
                "run",
                "#!/bin/sh\n# the next line restarts it with tclsh \\\nexec tclsh \"$0\" \"$@\"\nputs [md5::md5 x]\n",
            ),
        ],
        &ScanOptions::at(0),
    );
    let mut said: Vec<String> = inv
        .assets()
        .flat_map(|asset| {
            asset.occurrences.iter().map(|place| {
                format!(
                    "{} {}:{}",
                    asset.name,
                    place.location,
                    place.line.unwrap_or(0)
                )
            })
        })
        .collect();
    said.sort();
    assert_eq!(
        said,
        [
            "MD5 run:4",
            "SSL 3.0 client.tcl:2",
            "TLS 1.0 client.tcl:2",
            "TLS 1.0 server.erl:1",
            "TLS 1.1 app.ex:1",
            "TLS 1.2 client.tcl:3",
            "TLS 1.2 server.erl:1",
        ]
    );
}

#[test]
fn erlang_and_elixir_name_an_algorithm_by_an_atom() {
    let found = finds(
        Language::Erlang,
        r#"-module(a).
-import(crypto, [hash/2]).
-define(HASH, sha256).
a(D) -> crypto:hash(md5, D).
b(D) -> crypto:hash(sha, D), $" , crypto:hash(?HASH, D).
c(K, D) -> crypto:mac(hmac, sha, K, D).
d(K, I, D) -> crypto:crypto_one_time(aes_256_ctr, K, I, D, true).
e(K, I, D) -> crypto:block_encrypt(des3_cbc, K, I, D).
f(K, D) -> crypto:hmac(sha256, K, D).
g(K, D) -> crypto:rc4_encrypt(K, D).
h(D) -> erlang:md5(D).
i() -> crypto:generate_key(ecdh, secp256r1).
j() -> crypto:generate_key(rsa, {1024, 65537}).
k(T, D) -> crypto:hash(T, D).
l(D) -> hash(sha512, D).
m(M, K) -> crypto:sign(rsa, sha256, M, K).
n(K, D) -> crypto:mac(cmac, aes_128_cbc, K, D).
o() -> public_key:generate_key({rsa, 2048, 65537}).
p(M, K) -> crypto:sign(rsa, sha256, M, K, [{rsa_padding, rsa_pkcs1_pss_padding}]).
q(M, K, O) -> crypto:sign(rsa, sha256, M, K, O).
"#,
    );
    assert_eq!(
        found,
        [
            "MD5@4",
            "SHA-1@5",
            "SHA-256@5",
            "HMAC-SHA-1@6",
            "AES-256-CTR@7",
            "3DES-CBC@8",
            "HMAC-SHA-256@9",
            "RC4@10",
            "MD5@11",
            "ECDH-P-256@12",
            "RSA-1024@13",
            "Unknown (chosen at run time)@14",
            "SHA-512@15",
            "RSA-PKCS1-1.5-SHA-256@16",
            "CMAC-AES-128@17",
            "RSA-2048@18",
            "RSA-PSS-SHA-256@19",
            "RSA@20",
        ]
    );
    let found = finds(
        Language::Elixir,
        r##"defmodule A do
  @algorithm :sha256
  def a(d), do: :crypto.hash(:md5, d)
  def b(d), do: :crypto.hash(@algorithm, d) |> Base.encode16()
  def c(k, d), do: "x #{:crypto.mac(:hmac, :sha512, k, d)}"
  def d(d), do: :sha |> :crypto.hash(d)
  def e(t, d), do: :crypto.hash(t, d)
  def f(d) do
    :crypto.hash :sha384, d
  end
  # :crypto.hash(:md5, d)
  @doc """
  :crypto.hash(:md5, d)
  """
  def g(d), do: crypto.hash(:md5, d)
end
"##,
    );
    assert_eq!(
        found,
        [
            "MD5@3",
            "SHA-256@4",
            "HMAC-SHA-512@5",
            "SHA-1@6",
            "Unknown (chosen at run time)@7",
            "SHA-384@9",
        ]
    );
    let found = finds(
        Language::Erlang,
        "a() -> \"crypto:hash(md5, D)\", own:hash(md5, D), crypto:hash_size(md5).\n% crypto:hash(md5, D)\nhash(md5, D) -> D.\nb() -> hash(md5, x).\n",
    );
    assert!(found.is_empty(), "{found:?}");
}

#[test]
fn r_and_julia_count_a_bare_name_only_with_its_package() {
    let found = finds(
        Language::R,
        r#"library(openssl)
library("tools")
a <- md5("x")
b <- sha256("x", key = "k")
c <- sha2("x", size = 512)
k <- rsa_keygen(1024)
e <- aes_cbc_encrypt(d, key = k)
f <- md5sum(files)
g <- digest::digest(x)
h <- digest::digest(x, algo = "sha1")
i <- digest(x, algo = 'sha256')
j <- digest::digest(x, "crc32")
l <- digest::hmac(k, x, "sha512")
m <- digest::AES(k, mode = "CBC")
n <- x |> digest::digest("sha512")
o <- openssl::sha1(x)
p <- digest::digest(x, algo = which)
"#,
    );
    assert_eq!(
        found,
        [
            "MD5@3",
            "HMAC-SHA-256@4",
            "SHA-512@5",
            "RSA-1024@6",
            "AES-CBC@7",
            "MD5@8",
            "MD5@9",
            "SHA-1@10",
            "SHA-256@11",
            "HMAC-SHA-512@13",
            "AES-CBC@14",
            "SHA-512@15",
            "SHA-1@16",
            "Unknown (chosen at run time)@17",
        ]
    );
    let found = finds(
        Language::R,
        "md5 <- function(x) x\nmd5(\"x\")\nsha256(x)\n# openssl::md5(x)\ns <- 'openssl::md5(x)'\nmy.md5(x)\ndigest(x)\nown::md5(x)\n",
    );
    assert!(found.is_empty(), "{found:?}");
    let found = finds(
        Language::Julia,
        r#"using SHA, MD5
using Nettle: Encryptor
import Nettle
a = bytes2hex(sha256("x"))
b = "sum $(md5("x"))"
c = SHA.sha3_256(x)
d = hmac_sha1(k, x)
e = Encryptor("AES256", key)
f = Nettle.digest("sha1", x)
g = Nettle.digest("md5", key, x)
h = Nettle.Hasher(name)
i = A' * sha1(x)'
"#,
    );
    assert_eq!(
        found,
        [
            "SHA-256@4",
            "MD5@5",
            "SHA3-256@6",
            "HMAC-SHA-1@7",
            "AES-256@8",
            "SHA-1@9",
            "HMAC-MD5@10",
            "Unknown (chosen at run time)@11",
            "SHA-1@12",
        ]
    );
    let found = finds(
        Language::Julia,
        "sha256(x) = x + 1\nsha256(2)\nusing Test\nmd5(2)\n#= using MD5\nmd5(x) =#\n\"\"\"\nusing SHA\n\"\"\"\nsha1(3)\n",
    );
    assert!(found.is_empty(), "{found:?}");
}

#[test]
fn haskell_names_an_algorithm_by_a_type_or_a_module() {
    let found = finds(
        Language::Haskell,
        r#"{-# LANGUAGE OverloadedStrings #-}
module Main where
import Crypto.Hash (hashWith, Digest, SHA256(..), MD5)
import qualified Crypto.Hash.SHA1 as SHA1
import Crypto.Cipher.AES (AES256)
import qualified Crypto.PubKey.RSA.PKCS15 as PKCS15
import Data.Digest.Pure.SHA
a = hashWith SHA256 bs
b = hash bs :: Digest MD5
c = SHA1.hash bs
d = SHA1.hmac key bs
e = cipherInit key :: CryptoFailable AES256
f = PKCS15.sign Nothing (Just SHA256) key msg
g = showDigest (sha1 bs)
h = map (\x' -> x') "SHA1.hash" -- SHA1.hash bs
{- SHA1.hash {- bs -} bs -}
"#,
    );
    assert_eq!(
        found,
        [
            "SHA-256@8",
            "MD5@9",
            "SHA-1@10",
            "HMAC-SHA-1@11",
            "AES-256@12",
            "RSA@13",
            "SHA-256@13",
            "SHA-1@14",
        ]
    );
    let found = finds(
        Language::Haskell,
        "module M where\nimport Data.List\nimport Own.Crypto (SHA256, sha1)\nimport Crypto.Hash hiding (MD5)\na = SHA256 1\nb = sha1 2\nc = Own.SHA256\n",
    );
    assert_eq!(found, ["SHA-256@5"]);
    let found = finds(
        Language::Haskell,
        "import Own.Crypto (SHA256, sha1)\na = SHA256 1\nb = sha1 2\n",
    );
    assert!(found.is_empty(), "{found:?}");
}

#[test]
fn ada_is_read_by_the_packages_of_gnat_and_by_the_c_it_imports() {
    let found = finds(
        Language::Ada,
        r#"with Ada.Text_IO; use Ada.Text_IO;
with GNAT.MD5; use GNAT.MD5;
with GNAT.SHA1;
procedure Main is
   package Sum renames GNAT.SHA256;
   procedure Start (C : System.Address);
   pragma Import (C, Start, "SHA1_Init");
   function Make (B : int) return Address
     with Import, Convention => C, External_Name => "RC4_set_key";
   C : Character := '"';
begin
   Put_Line (Digest ("x"));
   Put_Line (gnat.sha1.digest ("x"));
   Put_Line (Sum.Digest ("a ""b"" c"));
   Start (Ctx'Address);
   X := Make (2);
end Main; -- GNAT.MD5.Digest ("x")
"#,
    );
    assert_eq!(
        found,
        ["MD5@12", "SHA-1@13", "SHA-256@14", "SHA-1@15", "RC4@16"]
    );
    let found = finds(
        Language::Ada,
        "with GNAT.MD5;\nprocedure Main is\n   function Digest (S : String) return String;\nbegin\n   Put (Digest (\"x\"));\n   Put (\"GNAT.MD5.Digest (X)\");\n   Own.MD5.Digest (X);\nend;\n",
    );
    assert!(found.is_empty(), "{found:?}");
    let found = finds(
        Language::Ada,
        "use GNAT.MD5;\nuse GNAT.SHA1;\nbegin\n   Put (Digest (\"x\"));\n",
    );
    assert_eq!(found, ["Unknown (chosen at run time)@4"]);
}

#[test]
fn abap_is_read_by_its_classes_and_function_modules() {
    let found = finds(
        Language::Abap,
        r#"REPORT z.
CONSTANTS lc_alg TYPE string VALUE 'SHA512'.
CALL FUNCTION 'CALCULATE_HASH_FOR_CHAR'
  EXPORTING
    alg  = 'MD5'
    data = iv_value.
CALL FUNCTION 'CALCULATE_HASH_FOR_RAW'
  EXPORTING
*   ALG  = 'MD5'
    data = iv_value.
call function 'MD5_CALCULATE_HASH_FOR_CHAR' exporting data = x.
cl_abap_message_digest=>calculate_hash_for_char(
  EXPORTING if_algorithm = 'SHA256' if_data = lv IMPORTING ef_hashstring = x ).
CL_ABAP_HMAC=>calculate_hmac_for_raw( EXPORTING if_key = k if_data = d ).
lo = cl_abap_message_digest=>get_instance( 'sha384' ).
lo = cl_abap_message_digest=>get_instance( lc_alg ).
lo = cl_abap_message_digest=>get_instance( iv_alg ).
CALL METHOD cl_abap_message_digest=>calculate_hash_for_raw
  EXPORTING if_algorithm = 'SHA1' if_data = d.
"#,
    );
    assert_eq!(
        found,
        [
            "MD5@3",
            "SHA-1@7",
            "MD5@11",
            "SHA-256@12",
            "HMAC-SHA-1@14",
            "SHA-384@15",
            "SHA-512@16",
            "Unknown (chosen at run time)@17",
            "SHA-1@18",
        ]
    );
    let found = finds(
        Language::Abap,
        "* CALL FUNCTION 'CALCULATE_HASH_FOR_CHAR'\nWRITE 'cl_abap_hmac=>get_instance'. \" CALL FUNCTION 'CALCULATE_HASH_FOR_RAW'\nzcl_own=>get_instance( 'MD5' ).\nCALL FUNCTION 'Z_HASH' EXPORTING alg = 'MD5'.\n",
    );
    assert!(found.is_empty(), "{found:?}");
}

#[test]
fn dart_is_read_by_the_packages_it_imports() {
    let found = finds(
        Language::Dart,
        r#"import 'dart:convert';
import 'package:crypto/crypto.dart' as crypto;
import 'package:pointycastle/export.dart';
final a = crypto.md5.convert(utf8.encode('x')).toString();
final b = crypto.Hmac(crypto.sha256, key).convert(d);
final c = CBCBlockCipher(AESEngine())..init(true, p);
final d = Digest('SHA-1');
final e = PBKDF2KeyDerivator(HMac(SHA1Digest(), 64));
final f = RSAKeyGeneratorParameters(BigInt.parse('65537'), 1024, 64);
final g = PaddedBlockCipher('AES/ECB/PKCS7');
final h = '${crypto.sha1.convert(d)}';
// crypto.md5.convert(x)
String MD5Digest(String x) { return x; }
"#,
    );
    assert_eq!(
        found,
        [
            "MD5@4",
            "HMAC-SHA-256@5",
            "AES-CBC@6",
            "SHA-1@7",
            "PBKDF2-SHA-1@8",
            "RSA-1024@9",
            "AES-ECB@10",
            "SHA-1@11",
        ]
    );
    let found = finds(
        Language::Dart,
        "import 'package:own/crypto.dart';\nfinal a = md5.convert(x);\nfinal b = Digest('SHA-1');\nfinal c = r'crypto.md5.convert(x)';\n",
    );
    assert!(found.is_empty(), "{found:?}");
}

#[test]
fn cut_and_hostile_programs_of_these_languages_end_soon() {
    let many = 40_000;
    let cases = [
        (Language::Lua, "--[==[ ".repeat(many)),
        (Language::Lua, "local a = require \"x\".b.c.d ".repeat(many)),
        (Language::Lua, "ngx.md5(".repeat(many)),
        (Language::Lua, "a = ngx.a.b ".repeat(many)),
        (Language::Lua, "[[".repeat(many)),
        (Language::Tcl, "[md5::md5 ".repeat(many)),
        (Language::Tcl, "\"[md5::md5 ".repeat(many)),
        (Language::Tcl, "# \\\n".repeat(many)),
        (Language::Tcl, "tls::init -ssl3 -ssl3 ".repeat(many)),
        (Language::Tcl, "{\"".repeat(many)),
        (Language::Erlang, "crypto:hash(".repeat(many)),
        (Language::Erlang, "-define(A, ".repeat(many)),
        (Language::Erlang, "{versions, [sslv3, ".repeat(many)),
        (Language::Erlang, "$\\".repeat(many)),
        (Language::Elixir, "\"#{:crypto.hash(:md5 ".repeat(many)),
        (Language::Elixir, "~s(".repeat(many)),
        (Language::Elixir, ":a |> :crypto.hash(".repeat(many)),
        (Language::R, "library(openssl) md5(".repeat(many)),
        (Language::R, "digest(algo = ".repeat(many)),
        (Language::Julia, "using SHA: sha1, ".repeat(many)),
        (Language::Julia, "#= ".repeat(many)),
        (Language::Julia, "sha1(".repeat(many)),
        (Language::Haskell, "{- ".repeat(many)),
        (Language::Haskell, "import Crypto.Hash (\n".repeat(many)),
        (
            Language::Haskell,
            "import Crypto.Hash\nSHA1.SHA1.".repeat(many),
        ),
        (Language::Ada, "use GNAT.MD5, ".repeat(many)),
        (Language::Ada, "pragma Import (C, a, \"b\"".repeat(many)),
        (Language::Ada, "External_Name => \"a\" ".repeat(many)),
        (
            Language::Abap,
            "CALL FUNCTION 'CALCULATE_HASH_FOR_RAW' ".repeat(many),
        ),
        (Language::Abap, "cl_abap_hmac=>get_instance( ".repeat(many)),
        (Language::Abap, "|{ ".repeat(many)),
        (
            Language::Dart,
            "import 'package:crypto/a' as a; a.md5.convert(".repeat(many),
        ),
        (Language::Dart, "/* ".repeat(many)),
        (Language::Dart, "'${".repeat(many)),
    ];
    for (language, text) in &cases {
        let start = crate::worktime::used();
        finds(*language, text);
        let took = crate::worktime::used() - start;
        assert!(
            took < std::time::Duration::from_secs(20),
            "{language:?} {:?} took {took:?}",
            &text[..20]
        );
    }
    // Cut at every place, and with a zero byte in it.
    let text = "import 'package:crypto/crypto.dart';\nmd5.convert(\"a${b}\");";
    let others = [
        (Language::Dart, text),
        (
            Language::Lua,
            "local a = require(\"resty.aes\").new(\"k\", nil, a) --[=[ x ]=]",
        ),
        (
            Language::Tcl,
            "set a \"[aes::aes -mode cbc $k]\"\ntls::init -tls1.1 1",
        ),
        (
            Language::Erlang,
            "a() -> crypto:mac(hmac, 'sha', K, $\"), {versions, [sslv3]}.",
        ),
        (
            Language::Elixir,
            "@a :md5\n:x |> :crypto.hash(~s(a), \"#{b}\")",
        ),
        (Language::R, "library(openssl)\nx %>% sha2(size = 512)"),
        (
            Language::Julia,
            "using SHA: sha1\nsha1('a', \"$(sha1(b))\") #= x =#",
        ),
        (
            Language::Haskell,
            "import qualified Crypto.Hash.MD5 as M\nx = M.hash 'a' {- b -}",
        ),
        (
            Language::Ada,
            "use GNAT.MD5; pragma Import (C, A, \"MD5_Init\"); A (Digest ('x'));",
        ),
        (
            Language::Abap,
            "x = cl_abap_hmac=>get_instance( if_algorithm = |a{ b }| ).",
        ),
    ];
    for (language, text) in others {
        for cut in 0..text.len() {
            finds(language, &text[..cut]);
            finds(language, &format!("{}\0{}", &text[..cut], &text[cut..]));
        }
    }
}

/// Whether an algorithm was found in a line.
fn has(found: &[String], name: &str, line: u32) -> bool {
    found.contains(&format!("{name}@{line}"))
}

/// Functions of these libraries that newer releases have, or that take a weak
/// algorithm by themselves.
#[test]
fn the_newer_functions_of_the_libraries_are_read() {
    let r = |line: &str| finds(Language::R, &format!("library(openssl)\n{line}\n"));
    for (line, name) in [
        // "signature_create(data, hash = sha1, key = my_key(), ...)"
        ("s <- signature_create(data, key = key)", "SHA-1"),
        ("s <- signature_create(data)", "SHA-1"),
        ("s <- signature_create(data, sha256, key)", "SHA-256"),
        ("s <- signature_create(key = key, data, sha512)", "SHA-512"),
        (
            "s <- signature_create(data, hash = openssl::sha256)",
            "SHA-256",
        ),
        ("s <- openssl::signature_verify(data, sig)", "SHA-1"),
        ("s <- signature_verify(data, sig, sha256, pub)", "SHA-256"),
        ("k <- ec_keygen()", "EC-P-256"),
        ("k <- ec_keygen(\"P-521\")", "EC-P-521"),
        ("k <- ec_keygen(curve = 'P-384')", "EC-P-384"),
        ("k <- mlkem_keygen()", "ML-KEM-768"),
        ("k <- mlkem_keygen(\"ML-KEM-1024\")", "ML-KEM-1024"),
        ("k <- mldsa_keygen()", "ML-DSA-65"),
        ("k <- mldsa_keygen(variant = \"ML-DSA-87\")", "ML-DSA-87"),
        ("k <- kem_encapsulate(pub)", "ML-KEM"),
        ("c <- openssl::rsa_encrypt(data, pub)", "RSA-PKCS1-1.5"),
        ("c <- rsa_encrypt(data, pub, oaep = FALSE)", "RSA-PKCS1-1.5"),
        ("c <- rsa_encrypt(data, pub, TRUE)", "RSA-OAEP-SHA-1"),
        (
            "c <- rsa_decrypt(data, key, oaep = \"sha256\")",
            "RSA-OAEP-SHA-256",
        ),
        ("c <- encrypt_envelope(data, pub)", "AES-256-GCM"),
        ("c <- encrypt_envelope(data, pub, \"cbc\")", "AES-256-CBC"),
        (
            "c <- decrypt_envelope(d, i, s, cipher = \"cbc\")",
            "AES-256-CBC",
        ),
        ("k <- ec_dh(a, b)", "ECDH"),
        ("k <- bcrypt_pbkdf(p, s)", "bcrypt"),
    ] {
        assert!(has(&r(line), name, 2), "{line}: {:?}", r(line));
    }
    // What the call does not settle is said, and never guessed.
    for line in [
        "s <- signature_create(data, hash = NULL, key = key)",
        "s <- signature_create(data, chosen)",
        "s <- signature_create(data, ha = sha256)",
        "k <- mlkem_keygen(size)",
        "c <- rsa_encrypt(data, pub, padding)",
    ] {
        assert_eq!(r(line), ["Unknown (chosen at run time)@2"], "{line}");
    }
    let mut wrong = Vec::new();
    for (language, text, name, line) in [
        (
            Language::Erlang,
            "f(K, X) -> crypto:cmac(aes_cbc128, K, X).",
            "CMAC-AES-128",
            1,
        ),
        (
            Language::Erlang,
            "f(X) -> crypto:hash_xof(shake256, X, 512).",
            "SHAKE256",
            1,
        ),
        (
            Language::Erlang,
            "f(K) -> crypto:encapsulate_key(mlkem768, K).",
            "ML-KEM-768",
            1,
        ),
        (
            Language::Elixir,
            "def f(k), do: :crypto.decapsulate_key(:mlkem1024, k, c)",
            "ML-KEM-1024",
            1,
        ),
        (
            Language::Erlang,
            "f(D, K) -> public_key:encrypt_private(D, K).",
            "RSA-PKCS1-1.5",
            1,
        ),
        (
            Language::Erlang,
            "f(D, K) -> public_key:encrypt_public(D, K, [{rsa_padding, rsa_pkcs1_oaep_padding}]).",
            "RSA-OAEP",
            1,
        ),
        (
            Language::Erlang,
            "f(D, K) -> public_key:encrypt_public(D, K, [{rsa_padding, rsa_no_padding}]).",
            "RSA-NoPadding",
            1,
        ),
        (
            Language::Erlang,
            "f(D, K) -> public_key:encrypt_public(D, K, [{rsa_padding, rsa_x931_padding}]).",
            "RSA",
            1,
        ),
        (
            Language::Erlang,
            "f(D, K, P) -> public_key:encrypt_public(D, K, [{rsa_padding, P}]).",
            "RSA",
            1,
        ),
        (
            Language::Erlang,
            "f(D, K, O) -> public_key:encrypt_public(D, K, [{rsa_mgf1_md, sha} | O]).",
            "RSA",
            1,
        ),
        (
            Language::Erlang,
            "f(D, K) -> crypto:public_encrypt(rsa, D, K, rsa_no_padding).",
            "RSA-NoPadding",
            1,
        ),
        (
            Language::Erlang,
            "f(D, K) -> crypto:public_encrypt(rsa, D, K,\n [{rsa_padding, rsa_no_padding}]).",
            "RSA-NoPadding",
            1,
        ),
        (
            Language::Erlang,
            "f(D, K) -> crypto:private_decrypt(rsa, D, K, [{rsa_pad, rsa_pkcs1_oaep_padding}]).",
            "RSA-OAEP",
            1,
        ),
        (
            Language::Erlang,
            "f(D, K) -> crypto:private_encrypt(rsa, D, K, rsa_pkcs1_padding).",
            "RSA-PKCS1-1.5",
            1,
        ),
        (
            Language::Erlang,
            "f(D, K) -> crypto:public_encrypt(rsa, D, K, []).",
            "RSA-PKCS1-1.5",
            1,
        ),
        (
            Language::Erlang,
            "f(D, K, O) -> crypto:public_encrypt(rsa, D, K, O).",
            "RSA",
            1,
        ),
        (
            Language::Erlang,
            "f(D, K) -> crypto:rsa_public_encrypt(D, K, rsa_no_padding).",
            "RSA-NoPadding",
            1,
        ),
        (
            Language::Elixir,
            "def f(d, k), do: :crypto.public_encrypt(:rsa, d, k, :rsa_no_padding)",
            "RSA-NoPadding",
            1,
        ),
        (
            Language::Erlang,
            "f(D, K) -> public_key:encrypt_public(D, K, [ % rsa_no_padding\n ]).",
            "RSA-PKCS1-1.5",
            1,
        ),
        (
            Language::Haskell,
            "import Crypto.Hash\na x = hashWith Blake2b_256 x\n",
            "BLAKE2b-256",
            2,
        ),
        (
            Language::Haskell,
            "import qualified Crypto.KDF.BCrypt as B\na p = B.hashPassword 12 p\n",
            "bcrypt",
            2,
        ),
        (
            Language::Lua,
            "local sha2 = require \"sha2\"\nlocal a = sha2.blake2b(x)\n",
            "BLAKE2b-512",
            2,
        ),
        (
            Language::Lua,
            "local sha2 = require \"sha2\"\nlocal a = sha2.blake2s(x, k, s, 16)\n",
            "BLAKE2s-128",
            2,
        ),
        (
            Language::Julia,
            "using SHA\nc = SHA1_CTX()\nupdate!(c, x)\n",
            "SHA-1",
            2,
        ),
    ] {
        let found = finds(language, text);
        if !has(&found, name, line) {
            wrong.push(format!("{text}: {found:?}"));
        }
    }
    for (call, name) in [
        ("Argon2BytesGenerator()", "Argon2"),
        ("RIPEMD128Digest()", "RIPEMD-128"),
        ("Blake2bDigest()", "BLAKE2b-512"),
        ("Blake2bDigest(digestSize: 32)", "BLAKE2b-256"),
        ("SHA512tDigest(28)", "SHA-512/224"),
        ("SHAKEDigest(128)", "SHAKE128"),
        ("SHAKEDigest()", "SHAKE256"),
        // The segment of CFB in bytes. One that is not known leaves the mode
        // open.
        ("CFBBlockCipher(AESEngine(), 16)", "AES-CFB"),
        ("CFBBlockCipher(AESEngine(), 1)", "AES-CFB8"),
        ("CFBBlockCipher(DESedeEngine(), 8)", "3DES-CFB"),
        ("CFBBlockCipher(AESEngine(), 4)", "AES"),
        ("CFBBlockCipher(AESEngine(), size)", "AES"),
        ("BlockCipher('AES/CFB-8')", "AES-CFB8"),
        ("BlockCipher('AES/CFB-128')", "AES-CFB"),
        ("BlockCipher('AES/CFB-64')", "AES"),
        ("BlockCipher('DESede/CFB-64')", "3DES-CFB"),
        ("BlockCipher('AES/OFB-128')", "AES-OFB"),
        ("PaddedBlockCipher('AES/CFB-8/PKCS7')", "AES-CFB8"),
        ("PaddedBlockCipher('AES/CBC/PKCS7')", "AES-CBC"),
        ("BlockCipher('AES/CBC')", "AES-CBC"),
        // SP 800-38A knows OFB with the whole block alone.
        ("PaddedBlockCipher('AES/OFB-64/PKCS7')", "AES"),
        ("BlockCipher(name)", "Unknown (chosen at run time)"),
        (
            "PSSSigner(RSAEngine(), SHA1Digest(), SHA1Digest())",
            "RSA-PSS-SHA-1",
        ),
        ("ECDomainParameters('prime192v1')", "EC-P-192"),
    ] {
        let text = format!("import 'package:pointycastle/export.dart';\nfinal a = {call};\n");
        let found = finds(Language::Dart, &text);
        if !has(&found, name, 2) {
            wrong.push(format!("{call}: {found:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn macros_in_the_calls_of_windows() {
    let of = |macros: &str, call: &str| {
        finds(
            Language::C,
            &format!("{macros}\nvoid f() {{\n{call};\n}}").replace("\\\n", " "),
        )
    };
    let hash = "CryptCreateHash(h, OUR_HASH, 0, 0, &x)";
    for (macros, want) in [
        ("#define OUR_HASH CALG_MD5", "MD5@3"),
        ("#define OUR_HASH (CALG_MD5)", "MD5@3"),
        ("#define OUR_HASH ((ALG_ID)CALG_MD5)", "MD5@3"),
        ("#define OUR_HASH 0x8003", "MD5@3"),
        ("static const ALG_ID OUR_HASH = CALG_MD5;", "MD5@3"),
        (
            "#define OUR_HASH(x) CALG_MD5",
            "Unknown (chosen at run time)@3",
        ),
        (
            "// #define OUR_HASH CALG_MD5",
            "Unknown (chosen at run time)@3",
        ),
        (
            "#define OUR_HASH OUR_HASH",
            "Unknown (chosen at run time)@3",
        ),
    ] {
        assert_eq!(of(macros, hash), [want], "{macros}");
    }
    for (macros, line) in [
        ("#define OTHER CALG_MD5\n#define OUR_HASH OTHER", 4),
        ("#undef OUR_HASH\n#define OUR_HASH CALG_MD5", 4),
    ] {
        assert_eq!(of(macros, hash), [format!("MD5@{line}")], "{macros}");
    }
    for (macros, line) in [
        ("#define OUR_HASH CALG_MD5\n#undef OUR_HASH", 4),
        (
            "#define OUR_HASH CALG_MD5\n#undef OUR_HASH\n#define OUR_HASH CALG_SHA_256",
            5,
        ),
        (
            "#if A\n#define OUR_HASH CALG_MD5\n#else\n#define OUR_HASH CALG_SHA1\n#endif",
            7,
        ),
    ] {
        let want = format!("Unknown (chosen at run time)@{line}");
        assert_eq!(of(macros, hash), [want], "{macros}");
    }
    // A file with the definitions of the header itself.
    let header = "#define CALG_MD5 (ALG_CLASS_HASH | ALG_TYPE_ANY | ALG_SID_MD5)";
    assert_eq!(
        of(header, "CryptCreateHash(h, CALG_MD5, 0, 0, &x)"),
        ["MD5@3"]
    );
    // The size of a key in the upper half of the flags.
    for (macros, flags, want) in [
        ("#define BITS (1024 << 16)", "BITS", "RSA-1024@3"),
        (
            "#define BITS 1024 << 16",
            "BITS | CRYPT_EXPORTABLE",
            "RSA-1024@3",
        ),
        ("#define BITS 1024", "(BITS << 16) | 1", "RSA-1024@3"),
        ("#define BITS (1024)", "BITS << 16", "RSA-1024@3"),
        ("#define BITS 0x04000000", "BITS", "RSA-1024@3"),
        ("#define BITS(x) (x << 16)", "BITS(1024)", "RSA@3"),
        ("", "1024 << 16", "RSA-1024@3"),
    ] {
        let call = format!("CryptGenKey(p, CALG_RSA_KEYX, {flags}, &k)");
        assert_eq!(of(macros, &call), [want], "{macros}");
    }
    let twice = "#ifdef A\n#define BITS (512 << 16)\n#else\n#define BITS (2048 << 16)\n#endif";
    assert_eq!(
        of(twice, "CryptGenKey(p, CALG_RSA_KEYX, BITS, &k)"),
        ["RSA@7"]
    );
}
