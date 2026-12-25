//! A cryptographic library that a file imports while no call was read in it.
//!
//! Such a file is said not to be understood, instead of being passed over in
//! silence. What the file does with the library is not known, so nothing else
//! is said.
//!
//! Only languages in which an import holds the name of the package itself are
//! looked at, so that no name has to be guessed: npm in JavaScript and
//! TypeScript (<https://nodejs.org/api/packages.html>, "bare specifiers" in
//! <https://nodejs.org/api/esm.html>), the path of the module in Go
//! (<https://go.dev/ref/mod#module-path>), `package:name/` in Dart
//! (<https://dart.dev/tools/pub/dependencies>), and in Rust the first name of
//! a path, which is that of the crate with `_` for `-`
//! (<https://doc.rust-lang.org/reference/items/use-declarations.html>,
//! <https://doc.rust-lang.org/reference/names/preludes.html#extern-prelude>),
//! all read on 22 December 2026.

use super::split::{self, Kind, Token};
use super::{quotes, rust_tables, Language};
use crate::knowledge::packages::{library, Registry};
use crate::model::Unread;
use regex::bytes::Regex;
use std::collections::HashSet;
use std::sync::LazyLock;

/// Texts that may name a package, before the file is taken apart: most files
/// name none of the table, and are left at once.
static MAY: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"(?-u)["'`]([A-Za-z0-9@._~:/!-]{2,200})["'`]"#).ok());

/// Names in a Rust file that may be those of a crate, before the file is taken
/// apart: the first part of a path, or what `use` and `extern crate` name.
static MAY_BE_A_CRATE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?-u)\b([A-Za-z_][A-Za-z0-9_]{1,60})\s*(?:::|[;,}]|as\b)").ok());

/// The library that a crate is, by the name that a program has for it.
fn of_crate(name: &str) -> Option<&'static str> {
    // A crate `a-b` is `a_b` in a program.
    library(Registry::Cargo, name)
        .or_else(|| {
            name.contains('_')
                .then(|| library(Registry::Cargo, &name.replace('_', "-")))
                .flatten()
        })
        .map(|found| found.library)
        .or_else(|| rust_tables::for_cryptography(name))
}

/// The first crate for cryptography that a Rust file names: with `use`, with
/// `extern crate`, or in a path. A module that the file declares, or takes in
/// from its own program, hides the crate of the same name.
fn first_crate(data: &[u8], tokens: &[Token]) -> Option<(u32, &'static str)> {
    let text = |at: usize, kind: Kind| {
        let token = tokens.get(at).filter(|token| token.kind == kind)?;
        std::str::from_utf8(data.get(token.range())?).ok()
    };
    let word = |at: usize| text(at, Kind::Word);
    let is_sign = |at: usize, sign: &str| text(at, Kind::Sign) == Some(sign);
    let is_joint = |at: usize| is_sign(at, ":") && is_sign(at + 1, ":");
    let end_of = |from: usize| {
        (from..tokens.len())
            .find(|at| is_sign(*at, ";"))
            .unwrap_or(tokens.len())
    };

    let mut own: HashSet<&str> = HashSet::new();
    let mut at = 0;
    while at < tokens.len() {
        match word(at) {
            Some("mod") => own.extend(word(at + 1)),
            Some("use") if matches!(word(at + 1), Some("crate" | "self" | "super")) => {
                let end = end_of(at);
                own.extend((at + 2..end).filter_map(&word));
                at = end;
            }
            _ => {}
        }
        at += 1;
    }

    let found = |at: usize| {
        let name = word(at).filter(|name| !own.contains(name))?;
        Some((tokens.get(at)?.line, of_crate(name)?))
    };
    let mut at = 0;
    while at < tokens.len() {
        match word(at) {
            Some("use") => {
                let end = end_of(at);
                let first = at + 1 + if is_joint(at + 1) { 2 } else { 0 };
                if !is_sign(first, "{") {
                    if let Some(found) = found(first) {
                        return Some(found);
                    }
                }
                // `use {a::B, c::D};`: only what stands in the outer braces is
                // the first name of a path.
                let mut depth = 0_usize;
                for inner in first..end {
                    if is_sign(inner, "{") {
                        depth += 1;
                    } else if is_sign(inner, "}") {
                        depth = depth.saturating_sub(1);
                    } else if depth == 1
                        && is_sign(first, "{")
                        && (is_sign(inner - 1, "{") || is_sign(inner - 1, ","))
                    {
                        if let Some(found) = found(inner) {
                            return Some(found);
                        }
                    }
                }
                at = end;
            }
            Some("crate") if at > 0 && word(at - 1) == Some("extern") => {
                if let Some(found) = found(at + 1) {
                    return Some(found);
                }
            }
            Some(_) if is_joint(at + 1) => {
                // `::aes::X` names the crate too, `x::aes::X` and `$aes::X` do
                // not.
                let before = |back: usize| at.checked_sub(back);
                let inside = before(1).is_some_and(|b| is_sign(b, "$") || is_sign(b, "."))
                    || before(2).is_some_and(is_joint)
                        && before(3).is_some_and(|b| word(b).is_some() || is_sign(b, ">"));
                if !inside {
                    if let Some(found) = found(at) {
                        return Some(found);
                    }
                }
            }
            _ => {}
        }
        at += 1;
    }
    None
}

/// The package that an import names, and its registry.
fn package(language: Language, import: &str) -> Option<(Registry, &str)> {
    match language {
        Language::JavaScript => {
            // `@scope/name/part` and `name/part`; a path begins with a point.
            let parts = 1 + usize::from(import.starts_with('@'));
            let end = import
                .match_indices('/')
                .nth(parts - 1)
                .map_or(import.len(), |(at, _)| at);
            Some((Registry::Npm, import.get(..end)?))
        }
        Language::Dart => {
            let behind = import.strip_prefix("package:")?;
            Some((Registry::Pub, behind.split('/').next()?))
        }
        Language::Go => Some((Registry::Go, import)),
        _ => None,
    }
}

/// The library of the table that an import leads to.
fn known(language: Language, import: &str) -> Option<&'static str> {
    let (registry, mut name) = package(language, import)?;
    if registry != Registry::Go {
        return library(registry, name).map(|found| found.library);
    }
    // The path of a package begins with that of its module.
    loop {
        if let Some(found) = library(registry, name) {
            return Some(found.library);
        }
        name = name.rsplit_once('/')?.0;
    }
}

/// The first import of a library of the table.
pub(super) fn first(language: Language, rel: &str, data: &[u8]) -> Option<Unread> {
    if language == Language::Rust {
        let may = MAY_BE_A_CRATE.as_ref()?.captures_iter(data).any(|found| {
            found
                .get(1)
                .and_then(|name| std::str::from_utf8(name.as_bytes()).ok())
                .is_some_and(|name| of_crate(name).is_some())
        });
        if !may {
            return None;
        }
        let tokens = split::split_as(language, quotes::Dialect::of(rel, data), data);
        return first_crate(data, &tokens).map(|(line, library)| Unread::Imports {
            line: u64::from(line),
            library,
        });
    }
    if !matches!(
        language,
        Language::JavaScript | Language::Go | Language::Dart
    ) {
        return None;
    }
    let may = MAY.as_ref()?.captures_iter(data).any(|found| {
        found
            .get(1)
            .and_then(|text| std::str::from_utf8(text.as_bytes()).ok())
            .is_some_and(|text| known(language, text).is_some())
    });
    if !may {
        return None;
    }
    // A comment and a text of the program are no import.
    let tokens = split::split_as(language, quotes::Dialect::of(rel, data), data);
    let text = |token: &Token| {
        let text = data.get(token.range())?;
        std::str::from_utf8(text).ok()
    };
    let mut block = false;
    for (at, token) in tokens.iter().enumerate() {
        let before = |back: usize| {
            let token = at.checked_sub(back).and_then(|at| tokens.get(at))?;
            matches!(token.kind, Kind::Word | Kind::Sign)
                .then(|| text(token))
                .flatten()
        };
        if token.kind == Kind::Sign && language == Language::Go {
            match text(token) {
                Some("(") if before(1) == Some("import") => block = true,
                Some(")") => block = false,
                _ => {}
            }
        }
        if token.kind != Kind::Text || !token.plain {
            continue;
        }
        let imported = match language {
            Language::Go => {
                block
                    || before(1) == Some("import")
                    || before(2) == Some("import") && before(1).is_some()
            }
            Language::Dart => matches!(before(1), Some("import" | "export")),
            _ => {
                matches!(before(1), Some("from" | "import"))
                    || before(1) == Some("(") && matches!(before(2), Some("require" | "import"))
            }
        };
        if !imported {
            continue;
        }
        if let Some(library) = text(token).and_then(|name| known(language, name)) {
            return Some(Unread::Imports {
                line: u64::from(token.line),
                library,
            });
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(language: Language, text: &str) -> Option<(u64, &'static str)> {
        match first(language, "a", text.as_bytes()) {
            Some(Unread::Imports { line, library }) => Some((line, library)),
            None => None,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn an_import_is_known_by_the_whole_name_of_the_package() {
        let js = Language::JavaScript;
        for (text, expected) in [
            ("import C from 'crypto-js';", Some((1, "crypto-js"))),
            (
                "\nconst x = require(\"crypto-js/aes\");",
                Some((2, "crypto-js")),
            ),
            (
                "import a from 'react'\nimport { sha256 } from '@noble/hashes/sha256'",
                Some((2, "@noble/hashes")),
            ),
            ("import 'jose'", Some((1, "jose"))),
            ("const j = await import('jose')", Some((1, "jose"))),
            ("export { x } from \"jose\"", Some((1, "jose"))),
            // Names that only look alike, and texts that import nothing.
            ("import C from 'crypto-jss';", None),
            ("import C from './crypto-js';", None),
            ("import C from '@mine/crypto-js';", None),
            ("import C from '@noble';", None),
            ("// import C from 'crypto-js'", None),
            ("/* require('crypto-js') */", None),
            ("const name = 'crypto-js';", None),
            ("load('crypto-js');", None),
            ("log(\"import C from 'crypto-js'\");", None),
        ] {
            assert_eq!(of(js, text), expected, "{text}");
        }
        for (text, expected) in [
            (
                "package a\n\nimport \"golang.org/x/crypto/ssh/agent\"\n",
                Some((3, "golang.org/x/crypto")),
            ),
            (
                "package a\nimport (\n\t\"fmt\"\n\tj \"github.com/golang-jwt/jwt/v5\"\n)\n",
                Some((4, "github.com/golang-jwt/jwt")),
            ),
            (
                "package a\nimport _ \"github.com/cloudflare/circl/kem\"",
                Some((2, "github.com/cloudflare/circl")),
            ),
            ("package a\nimport \"golang.org/x/cryptography\"", None),
            (
                "package a\nimport \"example.org/golang.org/x/crypto\"",
                None,
            ),
            (
                "package a\nimport \"fmt\"\nvar x = f(\"golang.org/x/crypto\")",
                None,
            ),
            ("package a\n// import \"golang.org/x/crypto\"", None),
        ] {
            assert_eq!(of(Language::Go, text), expected, "{text}");
        }
        for (text, expected) in [
            (
                "import 'package:pointycastle/export.dart';",
                Some((1, "Pointy Castle")),
            ),
            ("import 'package:pointycastles/export.dart';", None),
            ("import 'pointycastle/export.dart';", None),
        ] {
            assert_eq!(of(Language::Dart, text), expected, "{text}");
        }
        // Other languages have names of their own for a package.
        assert_eq!(of(Language::Python, "import cryptography"), None);
    }

    #[test]
    fn a_crate_is_known_where_a_path_begins_with_it() {
        for (text, expected) in [
            ("use rsa::RsaPublicKey;", Some((1, "rsa"))),
            ("use ::rsa::RsaPublicKey;", Some((1, "rsa"))),
            ("\npub use rsa::RsaPublicKey;", Some((2, "rsa"))),
            ("extern crate rsa;", Some((1, "rsa"))),
            ("extern crate rsa as r;", Some((1, "rsa"))),
            ("use rsa;", Some((1, "rsa"))),
            ("use rsa as r;", Some((1, "rsa"))),
            ("use {std::fmt, rsa::RsaPublicKey, x::y};", Some((1, "rsa"))),
            ("fn f(k: rsa::RsaPublicKey) {}", Some((1, "rsa"))),
            ("fn f(k: ::rsa::RsaPublicKey) {}", Some((1, "rsa"))),
            // A name with a dash at crates.io
            ("use ed25519_dalek::Signature;", Some((1, "ed25519-dalek"))),
            // What the program has itself, and names inside other paths
            ("mod rsa;\nuse rsa::RsaPublicKey;", None),
            ("mod rsa { }\nfn f(k: rsa::Key) {}", None),
            ("use crate::own::rsa;\nuse rsa::Key;", None),
            ("use super::{own, rsa};\nfn f(k: rsa::Key) {}", None),
            ("use crate::rsa::Key;", None),
            ("use own::rsa::Key;", None),
            ("use own::{rsa::Key, b};", None),
            ("fn f(k: own::rsa::Key) {}", None),
            ("fn f() { let rsa = 1; g(rsa, 2); }", None),
            ("fn f() { x.rsa; }", None),
            ("// use rsa::Key;", None),
            ("const A: &str = \"use rsa::Key;\";", None),
            // Cryptography only inside: not listed for its name alone
            ("use reqwest::Client;", None),
            ("use rsaa::Key;", None),
        ] {
            assert_eq!(of(Language::Rust, text), expected, "{text}");
        }
        let before = crate::worktime::used();
        for text in [
            "use {",
            "use a::",
            "mod ",
            "extern crate ",
            "::a::",
            "rsa::",
        ] {
            // The first line leads past the quick look at the names.
            let text = format!("mod rsa;\nrsa::a();\n{}", text.repeat(150_000));
            assert_eq!(of(Language::Rust, &text), None);
        }
        assert!((crate::worktime::used() - before).as_secs() < 20);
    }

    #[test]
    fn a_file_full_of_texts_is_gone_through_in_bounded_time() {
        let before = crate::worktime::used();
        let deep = format!("import \"{}\"\n", "a/".repeat(90)).repeat(20_000);
        assert_eq!(of(Language::Go, &deep), None);
        let many = "x('crypto-js');\n".repeat(200_000);
        assert_eq!(of(Language::JavaScript, &many), None);
        assert!((crate::worktime::used() - before).as_secs() < 20);
    }

    #[test]
    fn the_words_say_which_library_and_where() {
        let mut facts = crate::model::ScanFacts::default();
        for (path, line) in [("web/a.js", 3), ("web/b.js", 1)] {
            let library = "crypto-js";
            facts.add_not_understood(path, Unread::Imports { line, library }, 1);
        }
        assert_eq!(facts.imports_without_calls, 2);
        assert_eq!(
            facts.not_understood_words().as_deref(),
            Some(
                "2 files of program code import a cryptographic library, and no call of it was \
                 read"
            )
        );
        // The list holds one here, the number counts all.
        assert_eq!(facts.not_understood_files.len(), 1);
        let first = &facts.not_understood_files[0];
        assert_eq!(first.place(), "web/a.js:3");
        assert!(first.says().ends_with("read no call of it: crypto-js"));
    }
}
