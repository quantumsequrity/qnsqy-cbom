//! Calls of cryptographic functions in the source code of programs.
//!
//! A program names its cryptography where it calls it:
//! `Cipher.getInstance("DES/ECB/PKCS5Padding")`, `MD5_Init(&context)`,
//! `openssl enc -des3`. This reader finds such calls and says which algorithm
//! each one names, with the mode, the padding and the key size where the call
//! gives them.
//!
//! What it does not do: it compiles nothing and follows nothing. It does not
//! know whether a call ever runs, and it does not see an algorithm behind a
//! function of the program's own, a macro or a name put together at run time.
//! Where a call takes the algorithm from a variable that the file does not
//! settle, that is said, and no algorithm is guessed.
//!
//! No compiler is needed, and broken or partial code is read like any other:
//! [`split`] parts comments, texts and code, and the calls of each language
//! are in [`calls`]. What stands in a comment is never read, and a text
//! counts only as an argument of a call that takes the name of an algorithm.

mod alone;
mod bound;
mod c_values;
mod calls;
mod castle;
pub(crate) mod classes;
mod commands;
mod constants;
mod derivations;
mod digest_calls;
mod dotnet;
mod dotnet_names;
pub(crate) mod dotnet_tables;
mod facts;
pub(crate) mod go_config;
mod gpg;
mod hosts;
mod imported;
mod inside;
mod javascript;
mod libraries;
mod lines;
mod mainframe;
mod markup;
mod masks;
mod meanings;
mod more;
mod more_split;
mod never_taken;
mod openssl_keys;
mod other_names;
mod own_names;
mod packages;
mod pages;
mod pascal;
mod passwords;
mod php_names;
mod postquantum;
mod powershell;
mod python;
mod python_cryptography;
mod python_more;
mod python_pycryptodome;
mod python_tls;
mod rust;
mod rust_calls;
mod rust_names;
mod rust_signs;
mod rust_tables;
mod scopes;
mod shell;
mod split;
mod sql;
mod swift;
mod tokens;
mod unchecked;
mod unchecked_calls;
mod unread;
mod windows;

mod classes_more;
mod costs;
mod given;
mod go;
mod hashes;
mod jca;
pub(crate) mod native;
pub(super) mod pieces;
mod quotes;
mod ssh_lists;
mod static_imports;
mod tls;

pub use jca::UNNAMED_DERIVATION;

pub(crate) use alone::{begins_a_symbol, is_one_word, parts, Parts};

pub(crate) use tls::reads_general_names;

use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ops::Range;
use std::sync::LazyLock;

use regex::bytes::{Regex, RegexBuilder};

#[cfg(test)]
use self::split::split;
use self::split::{place, Kind, Token};
use super::Ctx;
use crate::error::Result;
use crate::fsio::FileView;
use crate::knowledge::mainframe as mainframe_services;
use crate::knowledge::{functions, names};
use crate::model::{AlgorithmSpec, Asset, Basis, Family, Found, Function, Mode, Occurrence};

/// What it looks for.
pub const ABOUT: &str = "Calls of cryptographic functions in source code (C and C++, Java, \
     Kotlin, Scala, Groovy, Python, Go, Rust, Swift, JavaScript, TypeScript, C#, Visual Basic, \
     PHP, Perl, Ruby, Delphi, COBOL, PL/I, RPG, REXX, mainframe assembler, SQL, shell, \
     PowerShell, Lua, Tcl, Dart, Erlang, Elixir, R, Julia, Haskell, Ada and ABAP): the \
     algorithm each call names. Whether a call ever runs is not known. Files \
     in other languages are counted by language. Off with --no-code.";

/// The property of an algorithm that was found in a call, and its value.
pub const FOUND_BY: &str = "found.by";
/// See [`FOUND_BY`].
pub const CALL: &str = "call in source code";

/// The words for the constant of a library that a program puts into a name,
/// where no call of the file takes it from there.
pub(crate) const ONLY_SET: &str = "set in source code; whether a call uses it is not known";

/// The words for an algorithm that a call takes from a variable.
pub const AT_RUN_TIME: &str = "chosen at run time";

/// The property for the rounds of a password function that a call gives.
pub(crate) const ITERATIONS: &str = "protection.kdf.iterations";

/// The property of an algorithm that rests on a hash function (HMAC, HKDF,
/// PBKDF2), where a call takes the hash from a variable and the file does not
/// say which one it is.
pub(crate) const HASH_AT_RUN_TIME: &str = "hash.chosenAtRunTime";
/// What stands beside such a call.
pub(crate) const HASH_IS_OPEN: &str = "the hash is chosen at run time";
/// What stands beside a hash function that a call names for a signature, where
/// the kind of the key is not in the call.
pub(crate) const IN_A_SIGNATURE: &str = "in a signature, the kind of its key not in the call";
/// What stands beside the hash function of a key exchange that a program asks
/// SSH for.
pub(crate) const IN_A_KEY_EXCHANGE: &str = "in a key exchange of SSH";
/// What is said of a hash that makes a key from a password by itself.
pub(crate) const FOR_A_PASSWORD: &str =
    "makes a key from a password, in a way that no standard has";
pub(crate) use facts::{NOT_FOR_KEYS, PEER_NOT_CHECKED};

/// Why such an algorithm is not known.
const NOT_NAMED: &str = "the call takes its algorithm from a variable, and the code does not say \
     which one it is";

/// What a report says about the program code that was read.
#[must_use]
pub fn statement(files: u64) -> String {
    let (read, of) = if files == 1 {
        ("file was", "its")
    } else {
        ("files were", "their")
    };
    format!(
        "Program code: {files} {read} read, by {of} calls of cryptographic functions and {of} \
         settings of TLS and SSH only. \
         Whether a call ever runs is not known. Cryptography behind a function of the program's \
         own, a macro, reflection or a name put together at run time is not seen."
    )
}

/// What a report says about program code in languages that are not read:
/// `3 files of program code in languages this tool does not read: Ada 2,
/// Fortran 1`.
#[must_use]
pub fn not_read(languages: &BTreeMap<String, u64>) -> Option<String> {
    let all: u64 = languages.values().sum();
    if all == 0 {
        return None;
    }
    let names: Vec<String> = languages
        .iter()
        .map(|(language, count)| format!("{language} {count}"))
        .collect();
    let (files, tongues) = match (all, languages.len()) {
        (1, _) => ("file", "a language"),
        (_, 1) => ("files", "a language"),
        _ => ("files", "languages"),
    };
    Some(format!(
        "{all} {files} of program code in {tongues} this tool does not read: {}",
        names.join(", ")
    ))
}

/// The most calls taken from one file.
const MOST_FINDS: usize = 20_000;

/// The most tokens looked at for the arguments of one call.
const MOST_ARGUMENT_TOKENS: usize = 4_000;

/// The most words looked at in the brackets of all functions that a file
/// defines.
const MOST_PARAMETERS: usize = 2_000_000;

/// The most words behind a command of a script.
const MOST_COMMAND_WORDS: usize = 200;

/// How deep calls inside the arguments of a call are read.
const MOST_NESTING: u32 = 6;

/// The languages, those with the same comments and texts as one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Language {
    /// C, C++ and Objective-C
    C,
    /// Java, Kotlin, Scala and Groovy
    Java,
    Python,
    Go,
    Rust,
    /// JavaScript and TypeScript
    JavaScript,
    CSharp,
    /// Visual Basic, old and of .NET, and its scripts
    Basic,
    Php,
    Perl,
    Ruby,
    /// Delphi and Pascal
    Pascal,
    Cobol,
    Sql,
    Shell,
    PowerShell,
    /// RPG of IBM i, in columns and free
    Rpg,
    Pli,
    Rexx,
    /// The assembler of the mainframe
    Assembler,
    Swift,
    Lua,
    Tcl,
    Dart,
    Erlang,
    Elixir,
    /// The language for statistics
    R,
    Julia,
    Haskell,
    Ada,
    Abap,
}

impl Language {
    const ALL: [Self; 31] = [
        Self::C,
        Self::Java,
        Self::Python,
        Self::Go,
        Self::Rust,
        Self::JavaScript,
        Self::CSharp,
        Self::Basic,
        Self::Php,
        Self::Perl,
        Self::Ruby,
        Self::Pascal,
        Self::Cobol,
        Self::Sql,
        Self::Shell,
        Self::PowerShell,
        Self::Rpg,
        Self::Pli,
        Self::Rexx,
        Self::Assembler,
        Self::Swift,
        Self::Lua,
        Self::Tcl,
        Self::Dart,
        Self::Erlang,
        Self::Elixir,
        Self::R,
        Self::Julia,
        Self::Haskell,
        Self::Ada,
        Self::Abap,
    ];

    /// The language of a file by the ending of its name.
    fn of_ending(ending: &str) -> Option<Self> {
        Some(match ending {
            "c" | "h" | "cc" | "cpp" | "cxx" | "c++" | "hh" | "hpp" | "hxx" | "h++" | "inl"
            | "ipp" | "tcc" | "m" | "mm" | "ino" | "pc" | "ec" => Self::C,
            "java" | "kt" | "kts" | "scala" | "sc" | "groovy" | "gvy" | "gradle" | "jsp"
            | "jspx" => Self::Java,
            "py" | "pyw" | "pyi" | "pyx" => Self::Python,
            "go" => Self::Go,
            "rs" => Self::Rust,
            "js" | "mjs" | "cjs" | "jsx" | "ts" | "mts" | "cts" | "tsx" | "vue" | "svelte" => {
                Self::JavaScript
            }
            "cs" | "csx" | "cshtml" | "razor" | "aspx" | "ascx" | "ashx" | "asmx" => Self::CSharp,
            "vb" | "vbs" | "bas" | "cls" | "frm" | "vba" | "asp" | "ctl" => Self::Basic,
            "php" | "php3" | "php4" | "php5" | "phtml" | "phps" => Self::Php,
            "pl" | "pm" | "plx" | "cgi" => Self::Perl,
            "rb" | "rake" | "gemspec" => Self::Ruby,
            "pas" | "dpr" | "dpk" | "lpr" => Self::Pascal,
            "cbl" | "cob" | "cobol" | "cpy" => Self::Cobol,
            "sql" | "pls" | "plsql" | "pks" | "pkb" | "ddl" | "psql" | "tsql" => Self::Sql,
            "sh" | "bash" | "ksh" | "zsh" | "ash" | "dash" => Self::Shell,
            "ps1" | "psm1" | "psd1" => Self::PowerShell,
            "rpg" | "rpgle" | "rpgleinc" | "sqlrpg" | "sqlrpgle" => Self::Rpg,
            "pli" | "pl1" => Self::Pli,
            "rexx" | "rex" | "rx" => Self::Rexx,
            "hlasm" | "asma" | "assemble" | "bal" | "mlc" => Self::Assembler,
            "swift" => Self::Swift,
            // The scripts of nmap are programs of Lua.
            "lua" | "nse" => Self::Lua,
            "tcl" => Self::Tcl,
            "dart" => Self::Dart,
            "erl" | "hrl" => Self::Erlang,
            "ex" | "exs" => Self::Elixir,
            "r" => Self::R,
            "jl" => Self::Julia,
            "hs" => Self::Haskell,
            "ada" | "adb" | "ads" => Self::Ada,
            "abap" => Self::Abap,
            _ => return None,
        })
    }

    /// The language of a file with an ending that several languages have, by
    /// what stands in it.
    fn of_ending_and_text(ending: &str, head: &[u8]) -> Option<Self> {
        let of_the_mainframe = || {
            OF_THE_MAINFRAME
                .as_ref()
                .is_some_and(|orders| orders.is_match(head))
        };
        match ending {
            // The orders of the mainframe's assembler that every program has.
            "asm" | "s" | "mac" if of_the_mainframe() => Some(Self::Assembler),
            // OS/2: a program that begins with a comment is REXX.
            "cmd" if head.starts_with(b"/*") => Some(Self::Rexx),
            _ => None,
        }
    }

    /// The language of a script by its first line (`#!/usr/bin/perl`).
    fn of_first_line(head: &[u8]) -> Option<Self> {
        Some(match program_of_first_line(head)? {
            // `# the next line restarts it with tclsh \`, `exec tclsh "$0"`:
            // a program of Tcl that the shell starts.
            "sh" | "bash" | "ksh" | "zsh" | "ash" | "dash"
                if RESTARTED.as_ref().is_some_and(|sign| sign.is_match(head)) =>
            {
                Self::Tcl
            }
            "sh" | "bash" | "ksh" | "zsh" | "ash" | "dash" => Self::Shell,
            "python" | "pypy" => Self::Python,
            "perl" => Self::Perl,
            "ruby" => Self::Ruby,
            "node" | "nodejs" | "deno" | "bun" => Self::JavaScript,
            "php" => Self::Php,
            "pwsh" => Self::PowerShell,
            "rexx" | "regina" => Self::Rexx,
            "groovy" | "scala" => Self::Java,
            "swift" => Self::Swift,
            "lua" | "luajit" => Self::Lua,
            "tclsh" | "wish" | "expect" => Self::Tcl,
            "escript" => Self::Erlang,
            "elixir" => Self::Elixir,
            "Rscript" => Self::R,
            "julia" => Self::Julia,
            "runghc" | "runhaskell" => Self::Haskell,
            _ => return None,
        })
    }

    /// Whether small and capital letters are the same in its names.
    fn any_case(self) -> bool {
        matches!(
            self,
            Self::Basic
                | Self::Php
                | Self::Pascal
                | Self::Cobol
                | Self::Sql
                | Self::PowerShell
                | Self::Rpg
                | Self::Pli
                | Self::Rexx
                | Self::Assembler
                | Self::Ada
                | Self::Abap
        )
    }

    /// Whether a function can be called without brackets behind its name.
    fn without_brackets(self) -> bool {
        matches!(
            self,
            Self::Ruby | Self::Perl | Self::Basic | Self::Pascal | Self::PowerShell
        )
    }

    /// Whether programs in it call the functions of C libraries by name.
    fn calls_c(self) -> bool {
        matches!(
            self,
            Self::C
                | Self::CSharp
                | Self::Basic
                | Self::Pascal
                | Self::Rust
                | Self::Perl
                | Self::Go
                | Self::Swift
        )
    }
}

/// Orders to the assembler of the mainframe, with or without a name from
/// column 1 on, and the calls of its services.
static OF_THE_MAINFRAME: LazyLock<Option<Regex>> = LazyLock::new(|| {
    RegexBuilder::new(
        r"^(?:[A-Z@#$_][A-Z0-9@#$_]{0,62})? +(?:[CDR]SECT|USING +[A-Z0-9*(]|[AR]MODE +|D[CS] +[0-9]*CL[0-9]|CALL +CS[NF][A-Z]{3,6},|(?:LINKX?|LOAD) +EP=CS[NF])",
    )
    .unicode(false)
    .multi_line(true)
    .case_insensitive(true)
    .build()
    .ok()
});

/// The line that starts a program of Tcl over from the shell, behind a comment
/// that goes on over it for Tcl alone.
static RESTARTED: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"(?-u)(?m)^#[^\n]*\\\r?\n[ \t]*exec[ \t]+(?:[^\s]*/)?(?:tclsh|wish|expect)"#).ok()
});

/// The program that the first line of a script names (`#!/usr/bin/perl`),
/// without the numbers behind it.
fn program_of_first_line(head: &[u8]) -> Option<&str> {
    let line = head.strip_prefix(b"#!")?;
    let line = line.split(|c| *c == b'\n').next()?;
    let line = std::str::from_utf8(line.get(..line.len().min(200))?).ok()?;
    // The program, or what `env` is to start.
    let program = line
        .split_ascii_whitespace()
        .map(|word| word.rsplit('/').next().unwrap_or(word))
        .find(|word| *word != "env" && !word.starts_with('-') && !word.contains('='))?;
    Some(program.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.'))
}

/// The language of a file that is program code.
fn language_of(view: &FileView) -> Option<Language> {
    let ending = view.ext().to_ascii_lowercase();
    Language::of_ending(&ending)
        .or_else(|| Language::of_ending_and_text(&ending, view.head()))
        .or_else(|| Language::of_first_line(view.head()))
}

/// Whether the first part of a file is no text: a file of data that has the
/// ending of a program. A stray zero byte in a program changes nothing.
fn is_binary(head: &[u8]) -> bool {
    let sample = head.get(..head.len().min(8192)).unwrap_or(head);
    let text = sample
        .iter()
        .filter(|c| (0x20..0x7F).contains(*c) || b"\t\n\r".contains(c))
        .count();
    sample.contains(&0) && text * 10 < sample.len() * 9
}

/// The words of each language of which one stands in every call.
static QUICK: LazyLock<BTreeMap<Language, Regex>> = LazyLock::new(|| {
    Language::ALL
        .iter()
        .filter_map(|language| {
            let of_tokens = tokens::quick_words(*language);
            let words = calls::quick_words(*language);
            let mut words = if of_tokens.is_empty() {
                words
            } else {
                format!("{words}|{of_tokens}")
            };
            if postquantum::reads(*language) {
                words = format!("{words}|{}", postquantum::QUICK_WORDS);
            }
            RegexBuilder::new(&words)
                .unicode(false)
                .case_insensitive(!matches!(language, Language::Go))
                .build()
                .ok()
                .map(|words| (*language, words))
        })
        .collect()
});

/// The calls of each language by their name.
static RULES: LazyLock<BTreeMap<Language, HashMap<String, Rule>>> = LazyLock::new(|| {
    Language::ALL
        .iter()
        .map(|language| {
            let rules = calls::of(*language)
                .iter()
                .flat_map(|rows| rows.iter())
                .map(|(call, algorithm, function)| {
                    let (name, any_object) = match call.strip_prefix("*.") {
                        Some(name) => (name, true),
                        None => (*call, false),
                    };
                    let key = if language.any_case() {
                        name.to_ascii_lowercase()
                    } else {
                        name.to_string()
                    };
                    (
                        key,
                        Rule {
                            name,
                            algorithm,
                            function: *function,
                            any_object,
                        },
                    )
                })
                .collect();
            (*language, rules)
        })
        .collect()
});

/// The last names of all calls of a language, for a quick look at a word.
struct Names {
    known: HashSet<String>,
    /// For each first byte the lengths of the names that begin with it
    lengths: Vec<u64>,
}

impl Names {
    fn new(language: Language) -> Self {
        let mut known: HashSet<String> = calls::last_names(language).into_iter().collect();
        if language.calls_c() {
            known.extend(mainframe_services::known());
            known.extend(libraries::NAMES.iter().map(|name| (*name).to_string()));
            known.extend(native::NAMES.iter().map(|name| (*name).to_string()));
            known.extend(windows::names_of_calls().map(str::to_string));
            known.extend(meanings::names_of_calls());
            known.extend(mainframe_services::system_calls().map(str::to_string));
            for name in functions::known() {
                known.insert(name.to_string());
                // nettle's headers give its functions shorter names.
                if let (Language::C, Some(short)) = (language, name.strip_prefix("nettle_")) {
                    known.insert(short.to_string());
                }
            }
            known.extend(
                [
                    "EVP_get_digestbynid",
                    "EVP_get_cipherbynid",
                    "EC_KEY_new_by_curve_name",
                    "EVP_PKEY_CTX_set_ec_paramgen_curve_nid",
                    "EVP_PKEY_CTX_new_id",
                    "EVP_PKEY_assign",
                    "crypt",
                    "crypt_r",
                    "crypt_ra",
                    "crypt_rn",
                ]
                .map(str::to_string),
            );
        }
        if language.any_case() {
            known = known
                .into_iter()
                .map(|name| name.to_ascii_lowercase())
                .collect();
        }
        let mut lengths = vec![0; 256];
        for name in &known {
            let first = name.bytes().next().map_or(0, usize::from);
            if let Some(lengths) = lengths.get_mut(first) {
                *lengths |= Self::length(name.len());
            }
        }
        Self { known, lengths }
    }

    fn length(len: usize) -> u64 {
        1 << len.min(63)
    }

    fn has(&self, word: &[u8], any_case: bool) -> bool {
        let Some(first) = word.first() else {
            return false;
        };
        let first = if any_case {
            first.to_ascii_lowercase()
        } else {
            *first
        };
        let lengths = self.lengths.get(usize::from(first)).copied().unwrap_or(0);
        lengths & Self::length(word.len()) != 0
            && std::str::from_utf8(word).is_ok_and(|word| {
                if any_case {
                    self.known.contains(&word.to_ascii_lowercase())
                } else {
                    self.known.contains(word)
                }
            })
    }
}

/// [`Names`] of each language.
static NAMES: LazyLock<BTreeMap<Language, Names>> = LazyLock::new(|| {
    Language::ALL
        .iter()
        .map(|language| (*language, Names::new(*language)))
        .collect()
});

/// The beginnings of the constants of libraries that name an algorithm
/// wherever they stand. Those of OpenSSL, NSS and PKCS #11 are also passed
/// around as names, and count in a few functions only.
const CONSTANTS: [&str; 13] = [
    "CALG_",
    "szOID_",
    "BCRYPT_",
    "NCRYPT_",
    "GCRY_",
    "MBEDTLS_",
    "PSA_ALG_",
    "GNUTLS_",
    "WC_HASH_TYPE_",
    "HASH_Alg",
    "kCCAlgorithm",
    "kCCHmacAlg",
    "kCCPRFHmacAlg",
];

/// One call of the tables.
struct Rule {
    name: &'static str,
    algorithm: &'static str,
    function: Option<Function>,
    any_object: bool,
}

/// Look for calls in one file.
pub fn read(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    if !cx.limits.code {
        return Ok(());
    }
    let page = pages::Page::of_file(view.ext(), view.head());
    let own = language_of(view);
    let holder = inside::holder(view).filter(|holder| match own {
        // A program is read as one. A Jenkinsfile is that and holds commands.
        Some(language) => holder.language() == Some(language),
        None => true,
    });
    let own = own.or_else(|| holder.and_then(inside::Holder::language));
    if own.is_none() && holder.is_none() && page.is_none() {
        out.code_not_read = unread::language_not_read(view);
        return Ok(());
    }
    if unread::is_ebcdic(view.head()) {
        // A program in the code of a mainframe: said, not passed over.
        out.partly_read = true;
        return Ok(());
    }
    if is_binary(view.head()) {
        // A file of data with the ending of a program.
        return Ok(());
    }
    let (rel, place) = (view.rel().to_string(), view.place().to_string());
    let ending = view.ext().to_string();
    let Some(data) = view.full(cx.limits.max_file_bytes)? else {
        out.partly_read = true;
        return Ok(());
    };
    if let Some(page) = page {
        out.code_read |= page.is_code();
        let language = page.language(&ending, data);
        let dialect = quotes::Dialect::of(&rel, data);
        let parts = page.parts(data);
        let code = pages::only(data, &parts.code);
        look_at(language, dialect, &code, Some(&parts.code), &rel, cx, out);
        scripts_of_page(&pages::without(data, &parts.kept), &rel, cx, out);
        return Ok(());
    }
    if let Some(language) = own {
        out.code_read = true;
        let dialect = match holder {
            Some(inside::Holder::Jenkinsfile) => quotes::Dialect::Groovy,
            _ => quotes::Dialect::of(&rel, data),
        };
        if markup::is_page(&ending) {
            let scripts = markup::scripts_of(data);
            look_at(language, dialect, &scripts, None, &rel, cx, out);
        } else {
            look_at(language, dialect, data, None, &rel, cx, out);
        }
        if language == Language::Php && crate::parse::pem::find(data, b"<script").is_some() {
            scripts_of_page(&split::outside_php(data), &rel, cx, out);
        }
    }
    if let Some(holder) = holder {
        for (language, script) in inside::scripts(holder, &place, data) {
            out.code_read |= holder.is_code();
            let dialect = quotes::Dialect::default();
            look_at(language, dialect, &script, None, &rel, cx, out);
        }
    }
    Ok(())
}

/// Look for calls in the scripts that a page gives to a browser.
fn scripts_of_page(page: &[u8], rel: &str, cx: &Ctx<'_>, out: &mut Found) {
    let scripts = markup::scripts_of_html(page);
    if !scripts.iter().all(u8::is_ascii_whitespace) {
        let dialect = quotes::Dialect::default();
        look_at(Language::JavaScript, dialect, &scripts, None, rel, cx, out);
    }
}

/// Look for calls in the text of one language, or in the parts of a page that
/// are code.
fn look_at(
    language: Language,
    dialect: quotes::Dialect,
    data: &[u8],
    parts: Option<&[Range<usize>]>,
    rel: &str,
    cx: &Ctx<'_>,
    out: &mut Found,
) {
    // The one place that every code passes, whatever file it stands in. A
    // program counts also when it is empty, any other file with code in it.
    out.calls_read |= out.code_read || !data.iter().all(u8::is_ascii_whitespace);
    out.code_by_libraries |= more::is_one(language);
    if cx.limits.functions.is_empty()
        && !QUICK
            .get(&language)
            .is_some_and(|words| words.is_match(data))
        && !tls::mentions(language, data)
        && !unchecked::mentions(data)
    {
        let seen = out.not_understood.take();
        out.not_understood = seen.or_else(|| imported::first(language, rel, data));
        return;
    }
    let before = out.assets.len();
    let tokens = match parts {
        Some(parts) => split::split_parts(language, dialect, data, parts),
        None => split::split_as(language, dialect, data),
    };
    out.partly_read |= tokens.len() >= split::MOST_TOKENS;
    let mut code = Code::new(language, data, tokens);
    code.custom = cx.limits.functions.clone();
    code.in_a_header = constants::is_a_header(rel);
    code.look();
    code.look_further();
    if tls::mentions(language, data) {
        for policy in code.tls(rel) {
            policy.emit_as(Basis::Mentioned, rel, out);
        }
    }
    out.partly_read |= code.stopped || code.cut.get();
    for allowed in code.allowed {
        out.add(more::version_allowed(rel, allowed));
    }
    for unsecured in code.jose.unsecured {
        out.add(tokens::without_signature(rel, unsecured));
    }
    for find in code.finds {
        out.add(asset(rel, find));
    }
    for fact in code.facts {
        facts::report(rel, fact, out);
    }
    if out.assets.len() == before {
        let seen = out.not_understood.take();
        out.not_understood = seen.or_else(|| imported::first(language, rel, data));
    }
}

/// The entry for one call.
fn asset(rel: &str, find: Find) -> Asset {
    let place = match find.constant {
        None => "call in source code; whether it ever runs is not known",
        Some(_) => ONLY_SET,
    };
    let signs = meanings::note_of_a_signature(&find);
    let of_ssh_1 = find.note.as_deref() == Some(commands::OF_SSH_1);
    let mut notes: Vec<String> = find.note.into_iter().collect();
    if find.hash_is_open {
        notes.push(HASH_IS_OPEN.to_string());
    }
    notes.extend(signs.map(str::to_string));
    let occurrence = Occurrence::at(rel)
        .line(find.line)
        .symbol(find.symbol)
        .context(if notes.is_empty() {
            place.to_string()
        } else {
            format!("{}: {place}", notes.join(", "))
        });
    let spec = find.spec.used_for(find.function.as_slice());
    let mut asset = Asset::algorithm(spec, Basis::Mentioned, occurrence);
    // An entry of its own beside the same algorithm in a certificate or a
    // setting: that one is in use, of this one it is not known.
    asset.bom_ref = asset
        .bom_ref
        .replacen("crypto/algorithm/", "crypto/code/", 1);
    let mut reason = None;
    if let crate::model::AssetKind::Algorithm(algorithm) = &mut asset.kind {
        algorithm.functions.extend(find.function);
        let unknown = algorithm.spec.family == Family::Unknown;
        reason = match algorithm.spec.label.as_deref().filter(|_| unknown) {
            Some(AT_RUN_TIME) => Some(NOT_NAMED.to_string()),
            Some(name) => names::why_not_read(name),
            None => None,
        };
    }
    if let Some(reason) = reason {
        asset = asset.with("read.reason", reason);
    }
    if let Some(rounds) = find.rounds {
        asset = asset.with(ITERATIONS, rounds.to_string());
    }
    if find.hash_is_open {
        asset = asset.with(HASH_AT_RUN_TIME, "true");
    }
    if of_ssh_1 {
        asset = asset.with("ssh.protocolVersion", "1");
    }
    asset.with(FOUND_BY, CALL)
}

/// Whether an entry stands for calls of an algorithm that also has an entry
/// of its own from a file that uses it.
#[must_use]
pub fn is_listed_twice(inv: &crate::model::Inventory, asset: &Asset) -> bool {
    is_call(asset)
        && crate::hybrids::stands_for_itself(
            inv,
            &asset
                .bom_ref
                .replacen("crypto/code/", "crypto/algorithm/", 1),
        )
}

/// Whether an entry stands for calls in source code.
#[must_use]
pub fn is_call(asset: &Asset) -> bool {
    asset
        .properties
        .get(FOUND_BY)
        .is_some_and(|found| found == CALL)
}

/// One call that names an algorithm.
#[derive(Debug)]
struct Find {
    spec: AlgorithmSpec,
    function: Option<Function>,
    line: u32,
    /// The call, as the tables of this tool write it
    symbol: String,
    /// Whether it only goes on with a use that another call began
    step: bool,
    /// The rounds of a password function
    rounds: Option<u32>,
    /// What else the call says about its work, in words for the report
    note: Option<String>,
    /// Whether a variable holds the hash function that the algorithm takes
    hash_is_open: bool,
    /// The constant of a library that the program only puts into a name
    constant: Option<usize>,
}

/// What an argument says.
#[derive(Debug, Clone, PartialEq)]
enum Value {
    /// The name of an algorithm
    Name(String),
    /// A number
    Number(u32),
    /// Something that the file does not settle
    Open,
    /// There is no such argument
    Missing,
}

/// The arguments of a call: the tokens of each.
type Arguments = Vec<Range<usize>>;

struct Code<'a> {
    custom: crate::knowledge::custom::Functions,
    language: Language,
    data: &'a [u8],
    /// Whether the file is a header of C, which other files take in
    in_a_header: bool,
    tokens: Vec<Token>,
    /// For each opening bracket the token that closes it, and the other way
    /// round; else the token itself
    other_bracket: Vec<u32>,
    /// What a name of this file stands for, by its imports
    imports: BTreeMap<String, String>,
    /// The packages of Go whose names stand alone: `import . "crypto/sha1"`
    without_name: BTreeSet<String>,
    has_imports: bool,
    imports_all: bool,
    /// Functions and types that this file defines itself
    own: BTreeSet<String>,
    /// The names of this file with the token of their only value; `None` for
    /// one that has several
    values: HashMap<String, Option<usize>>,
    /// Tokens that were read as part of another call
    used: BTreeSet<usize>,
    finds: Vec<Find>,
    /// The versions of TLS that the program allows
    allowed: Vec<more::Allowed>,
    jose: tokens::Jose,
    /// What it does beside the calls of algorithms
    facts: Vec<facts::Fact>,
    /// Words looked at in the brackets of functions that the file defines
    parameters: usize,
    /// The words of command lines gone over (shell)
    command_words: usize,
    /// What the variables of a script stand for (shell)
    /// The commands whose options can set TLS (shell)
    tls_commands: Vec<Vec<usize>>,
    /// What stands behind `#define NAME`: gathered when it is first asked for
    macros: std::cell::OnceCell<HashMap<String, Option<costs::Macro>>>,
    /// The variables that hold a hash function: gathered in the same way
    hashes: Option<hashes::Given>,
    /// Whether a limit ended the reading before the end of the file
    stopped: bool,
    /// Whether a call or a command was longer than what is read of it
    cut: std::cell::Cell<bool>,
    sql: sql::Sql,
    /// Whether the file uses Bouncy Castle
    bouncy: bool,
    objects: classes::Objects,
    pascal: pascal::Pascal,
    /// What the names of a program in PHP stand for
    php: php_names::Names,
    /// Every word of the file, once it is asked for
    every_word: OnceCell<HashSet<String>>,
    /// Whether a crate `pqcrypto-*` of Rust is named, once it is asked for
    names_pqcrypto: OnceCell<bool>,
    /// Windows provider choices for signatures and exchange, once per file.
    providers: [std::cell::OnceCell<Option<&'static str>>; 2],
    asked: meanings::Asked,
    /// What the names of a program in JavaScript stand for
    names: javascript::Names,
    python: python::Python,
    dotnet: dotnet::Dotnet,
    /// What the names of a program in Rust stand for
    rust: rust::Names,
    /// Where the names of the file count
    scopes: scopes::Scopes,
    /// What gives the names their values in R, Tcl, Erlang and Elixir
    bound: std::cell::OnceCell<bound::Bound>,
    /// The variables of a shell script
    script: shell::Script<'a>,
    never_taken: never_taken::NeverTaken,
}

impl<'a> Code<'a> {
    fn new(language: Language, data: &'a [u8], tokens: Vec<Token>) -> Self {
        Self {
            language,
            data,
            in_a_header: false,
            custom: Default::default(),
            other_bracket: Vec::new(),
            tokens,
            imports: BTreeMap::new(),
            without_name: BTreeSet::new(),
            has_imports: false,
            imports_all: false,
            own: BTreeSet::new(),
            values: HashMap::new(),
            used: BTreeSet::new(),
            finds: Vec::new(),
            allowed: Vec::new(),
            jose: tokens::Jose::default(),
            facts: Vec::new(),
            parameters: 0,
            command_words: 0,
            tls_commands: Vec::new(),
            macros: std::cell::OnceCell::new(),
            hashes: None,
            stopped: false,
            cut: std::cell::Cell::new(false),
            sql: sql::Sql::default(),
            bouncy: false,
            objects: None,
            pascal: pascal::Pascal::default(),
            php: php_names::Names::default(),
            every_word: OnceCell::new(),
            names_pqcrypto: OnceCell::new(),
            providers: Default::default(),
            asked: meanings::Asked::default(),
            names: javascript::Names::default(),
            python: python::Python::default(),
            dotnet: dotnet::Dotnet::default(),
            rust: rust::Names::default(),
            scopes: scopes::Scopes::default(),
            bound: std::cell::OnceCell::new(),
            script: shell::Script::default(),
            never_taken: never_taken::NeverTaken::default(),
        }
    }

    // ---- tokens

    fn text(&self, at: usize) -> &'a str {
        std::str::from_utf8(self.bytes(at)).unwrap_or("")
    }

    fn kind(&self, at: usize) -> Option<Kind> {
        self.tokens.get(at).map(|token| token.kind)
    }

    fn line(&self, at: usize) -> u32 {
        self.tokens.get(at).map_or(0, |token| token.line)
    }

    fn word(&self, at: usize) -> Option<&'a str> {
        (self.kind(at)? == Kind::Word).then(|| self.text(at))
    }

    /// Whether one of these words stands anywhere in the file.
    fn has_word(&self, words: &[&str]) -> bool {
        let every_word = self.every_word.get_or_init(|| {
            (0..self.tokens.len())
                .filter_map(|at| self.word(at).map(str::to_string))
                .collect()
        });
        words.iter().any(|word| every_word.contains(*word))
    }

    fn bytes(&self, at: usize) -> &'a [u8] {
        // The name that another name of this file stands for (PHP)
        if !self.php.stand_for.is_empty() {
            if let Some(range) = self.php.stand_for.get(&at) {
                return self.data.get(range.clone()).unwrap_or_default();
            }
        }
        self.tokens
            .get(at)
            .and_then(|token| self.data.get(token.range()))
            .unwrap_or_default()
    }

    fn is_sign(&self, at: usize, sign: &str) -> bool {
        self.kind(at) == Some(Kind::Sign) && self.bytes(at) == sign.as_bytes()
    }

    fn is_word(&self, at: usize, word: &str) -> bool {
        let found = self.bytes(at);
        self.kind(at) == Some(Kind::Word)
            && if self.language.any_case() {
                found.eq_ignore_ascii_case(word.as_bytes())
            } else {
                found == word.as_bytes()
            }
    }

    fn same(&self, a: &str, b: &str) -> bool {
        if self.language.any_case() {
            a.eq_ignore_ascii_case(b)
        } else {
            a == b
        }
    }

    /// A name as the tables hold it.
    fn folded(&self, name: &str) -> String {
        if self.language.any_case() {
            name.to_ascii_lowercase()
        } else {
            name.to_string()
        }
    }

    /// A text that stands in the file as it is.
    fn plain_text(&self, at: usize) -> Option<&'a str> {
        let token = self.tokens.get(at)?;
        (token.kind == Kind::Text && token.plain).then(|| self.text(at))
    }

    /// The token before, over the ends of lines.
    fn before(&self, at: usize) -> Option<usize> {
        let mut at = at.checked_sub(1)?;
        while self.kind(at) == Some(Kind::LineEnd) {
            at = at.checked_sub(1)?;
        }
        Some(at)
    }

    /// The next token from here on, over the ends of lines.
    fn next(&self, mut at: usize) -> usize {
        while self.kind(at) == Some(Kind::LineEnd) {
            at += 1;
        }
        at
    }

    fn match_brackets(&mut self) {
        self.other_bracket = (0..self.tokens.len()).map(place).collect();
        let mut open: Vec<(usize, u8)> = Vec::new();
        for at in 0..self.tokens.len() {
            if self.kind(at) != Some(Kind::Sign) {
                continue;
            }
            let sign = self.bytes(at).first().copied().unwrap_or(0);
            match sign {
                b'(' | b'[' | b'{' => open.push((at, sign)),
                b')' | b']' | b'}' => {
                    let wanted = match sign {
                        b')' => b'(',
                        b']' => b'[',
                        _ => b'{',
                    };
                    // A bracket that is missing its other half is passed over.
                    let found = open
                        .iter()
                        .rev()
                        .take(8)
                        .position(|(_, sign)| *sign == wanted);
                    if let Some(back) = found {
                        open.truncate(open.len() - back);
                        if let Some((start, _)) = open.pop() {
                            if let Some(other) = self.other_bracket.get_mut(start) {
                                *other = place(at);
                            }
                            if let Some(other) = self.other_bracket.get_mut(at) {
                                *other = place(start);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    /// The bracket that closes the one at a place.
    fn closes(&self, open: usize) -> Option<usize> {
        self.other_bracket
            .get(open)
            .and_then(|close| usize::try_from(*close).ok())
            .filter(|close| *close > open)
    }

    /// The bracket that opens what is closed at a place.
    fn opens(&self, close: usize) -> Option<usize> {
        self.other_bracket
            .get(close)
            .and_then(|open| usize::try_from(*open).ok())
            .filter(|open| *open < close)
    }

    // ---- names

    /// The place of the last sign before `at` that joins two names (`.`,
    /// `::`, `->`), counted from its first sign.
    fn joined(&self, at: usize) -> Option<usize> {
        let last = self.before(at)?;
        if self.kind(last) != Some(Kind::Sign) {
            return None;
        }
        let previous = last.checked_sub(1);
        let is = |sign: &str| previous.is_some_and(|at| self.is_sign(at, sign));
        match self.text(last) {
            "." if is(".") || self.language == Language::Erlang => None,
            "." if is("?") => previous,
            "." => Some(last),
            // `do: :crypto.hash(...)` of Elixir is no joint.
            ":" if is(":") && self.language != Language::Elixir => previous,
            // `crypto:hash(...)`, `sha1:new()`
            ":" if matches!(self.language, Language::Erlang | Language::Lua) => Some(last),
            ">" if is("-") && !more::is_one(self.language) => previous,
            // `\md5` is the function itself, `Hash\md5` another one.
            "\\" if self.language == Language::Php => previous
                .filter(|at| self.kind(*at) == Some(Kind::Word))
                .filter(|_| self.follows_closely(last))
                .map(|_| last),
            _ => None,
        }
    }

    /// Whether nothing stands between a token and the one before it.
    fn follows_closely(&self, at: usize) -> bool {
        let start = self.tokens.get(at).map(Token::start);
        let end = at
            .checked_sub(1)
            .and_then(|before| self.tokens.get(before))
            .map(Token::end);
        start.is_some() && start == end
    }

    /// The name that ends at a word, with the names in front of it, the outer
    /// one first (`["java", "security", "MessageDigest", "getInstance"]`),
    /// and the place where it starts. An empty name stands for an object that
    /// has none (`f().g`).
    fn path(&self, last: usize) -> (Vec<&'a str>, usize) {
        let mut parts = vec![self.text(last)];
        let mut start = last;
        while parts.len() < 9 {
            let Some(joint) = self.joined(start) else {
                break;
            };
            // At the root of a Ruby constant path, :: has no receiver.
            if self.language == Language::Ruby
                && self.is_sign(joint, ":")
                && self.before(joint).is_none_or(|owner| {
                    self.line(owner) != self.line(joint) || self.kind(owner) != Some(Kind::Word)
                })
            {
                break;
            }
            let Some(mut owner) = self.before(joint) else {
                break;
            };
            // `Hmac::<Sha1>::new`: the types between the signs are passed.
            if self.language == Language::Rust && self.is_sign(owner, ">") {
                let Some(open) = (owner.saturating_sub(12)..owner)
                    .rev()
                    .find(|at| self.is_sign(*at, "<"))
                else {
                    break;
                };
                // `<Sha1 as Digest>::digest`
                if self.is_word(open + 2, "as") {
                    parts.push(self.text(open + 1));
                    start = open;
                    break;
                }
                let behind = self.joined(open).unwrap_or(open);
                let Some(name) = self.before(behind) else {
                    break;
                };
                owner = name;
            }
            // `[System.Security.Cryptography.MD5]::Create`
            if self.language == Language::PowerShell && self.is_sign(owner, "]") {
                if let Some(open) = self.opens(owner) {
                    if self.kind(owner - 1) == Some(Kind::Word) {
                        let (inner, _) = self.path(owner - 1);
                        parts.extend(inner.into_iter().rev());
                        start = open;
                        break;
                    }
                }
            }
            match self.kind(owner) {
                Some(Kind::Word) => {
                    parts.push(self.text(owner));
                    start = owner;
                }
                _ => {
                    parts.push("");
                    start = self.opens(owner).unwrap_or(owner);
                    break;
                }
            }
        }
        parts.reverse();
        (parts, start)
    }

    /// A name with what the imports of the file say about its first part.
    fn full_name(&self, parts: &[&str]) -> Vec<String> {
        let mut full: Vec<String> = Vec::with_capacity(parts.len() + 2);
        let mut parts = parts.iter();
        if let Some(first) = parts.next() {
            match self.imports.get(*first) {
                Some(import) if self.language == Language::Go => full.push(import.clone()),
                Some(import) => full.extend(import.split('.').map(str::to_string)),
                None if self.language == Language::Go && parts.len() == 0 => {
                    if let Some(package) = self.package_without_name(first) {
                        full.push(package.to_string());
                    }
                    full.push(self.folded(first));
                }
                None => full.push(self.folded(first)),
            }
        }
        full.extend(parts.map(|part| self.folded(part)));
        full
    }

    /// The package of Go that a name alone is from: `import . "crypto/sha1"`
    /// and `Sum(x)`.
    fn package_without_name(&self, name: &str) -> Option<&str> {
        let rules = RULES.get(&self.language)?;
        self.without_name
            .iter()
            .map(String::as_str)
            .find(|path| rules.contains_key(&format!("{path}.{name}")))
    }

    // ---- what the file says about its own names

    fn collect(&mut self) {
        let mut parens = 0usize;
        for at in 0..self.tokens.len() {
            match self.kind(at) {
                Some(Kind::Word) => {
                    let behind_a_word =
                        at.checked_sub(1).and_then(|before| self.kind(before)) == Some(Kind::Word);
                    if behind_a_word || self.is_sign(at + 1, "(") {
                        self.definition(at);
                    }
                    match self.language {
                        Language::Python | Language::Go | Language::Java | Language::CSharp => {
                            self.import(at)
                        }
                        Language::Php | Language::Perl => self.constant_by_call(at),
                        language if more::is_one(language) => self.library(at, parens == 0),
                        _ => {}
                    }
                }
                Some(Kind::Sign) if self.is_sign(at, "(") => parens += 1,
                Some(Kind::Sign) if self.is_sign(at, ")") => parens = parens.saturating_sub(1),
                Some(Kind::Sign) if self.bytes(at) == b"=" && !self.is_bound() => {
                    self.assignment(at);
                    if self.language == Language::Lua {
                        self.other_name_in_lua(at);
                    }
                }
                _ => {}
            }
        }
    }

    /// Names that a statement defines or that take a value later are not
    /// those of a library.
    fn definition(&mut self, at: usize) {
        use Language as L;
        let Some(previous) = self.before(at) else {
            return;
        };
        let mut keyword = self.word(previous).unwrap_or("");
        // `fun String.hashed(`, `func (s store) hashed(`, `function
        // THasher.Hashed(`: a function of a type.
        let mut of_a_type = false;
        if self.is_sign(at + 1, "(") && keyword.is_empty() {
            let start = match self.joined(at) {
                Some(_) => self.path(at).1,
                None if self.language == L::Go && self.is_sign(previous, ")") => {
                    self.opens(previous).unwrap_or(previous)
                }
                None => at,
            };
            if let Some(word) = self.before(start).filter(|_| start < at) {
                keyword = self.word(word).unwrap_or("");
                of_a_type = true;
            }
        }
        let names: &[&str] = match self.language {
            L::Python => &["def", "class"],
            L::Go => &["func", "type"],
            L::Rust => &["fn", "struct", "enum", "trait", "mod", "type"],
            L::JavaScript => &["function", "class"],
            L::Java => &["class", "interface", "object", "def", "fun", "enum"],
            L::CSharp => &["class", "struct", "interface", "enum"],
            L::Php => &["function", "class"],
            L::Perl => &["sub"],
            L::Ruby => &["def", "class", "module"],
            L::Basic => &["function", "sub", "class", "property"],
            L::Pascal => &["function", "procedure", "class"],
            L::Sql => &["function", "procedure"],
            L::PowerShell => &["function", "class", "filter"],
            L::C => &["class", "struct", "union", "namespace"],
            L::Swift => &["func", "class", "struct", "enum", "protocol", "extension"],
            L::Lua => &["function"],
            L::Dart => &["class", "enum", "extension", "mixin"],
            L::Elixir => &["def", "defp", "defmacro"],
            L::Julia => &["function", "struct", "macro", "module"],
            L::Ada => &["function", "procedure"],
            L::Cobol | L::Shell | L::Rpg | L::Pli | L::Rexx | L::Assembler => &[],
            L::Tcl | L::Erlang | L::R | L::Haskell | L::Abap => &[],
        };
        let mut defined = names.iter().any(|name| self.same(keyword, name));
        // `#define NAME`
        if self.language == L::C && keyword == "define" {
            defined = true;
        }
        let open = at + 1;
        if self.is_sign(open, "(") {
            if let Some(close) = self.closes(open) {
                let body = matches!(
                    self.language,
                    L::C | L::Java | L::JavaScript | L::CSharp | L::Php | L::Dart
                ) && self.is_sign(close + 1, "{")
                    && !matches!(
                        self.text(at),
                        "if" | "for"
                            | "while"
                            | "switch"
                            | "catch"
                            | "foreach"
                            | "using"
                            | "lock"
                            | "synchronized"
                            | "when"
                            | "with"
                            | "return"
                            | "function"
                    )
                    && !keyword.eq_ignore_ascii_case("new")
                    && self.joined(at).is_none();
                if body {
                    defined = true;
                }
                self.stopped |= defined && self.parameters >= MOST_PARAMETERS;
                if defined && !self.stopped {
                    // What the function is given is not settled in this file.
                    let end = close.min(open + 400);
                    self.parameters += end - open;
                    for inside in open + 1..end {
                        if let Some(name) = self.word(inside) {
                            let name = self.folded(name);
                            self.values.insert(name, None);
                        }
                    }
                }
            }
        }
        if (defined || self.is_prototype(at)) && !of_a_type && !self.of_a_library(at) {
            let name = self.folded(self.text(at));
            self.own.insert(name);
        }
        // `for x in ...`, `foreach (... as $x)`
        if matches!(keyword, "for" | "as") && self.language != L::Python
            || (keyword == "for" && self.language == L::Python)
        {
            let name = self.folded(self.text(at));
            self.values.insert(name, None);
        }
    }

    /// Whether a function that the file declares is one of a library: `Declare
    /// Function X Lib "advapi32.dll"`, `external 'libeay32.dll'`. PHP has no
    /// second function with the name of one of its own, but in a namespace.
    fn of_a_library(&self, at: usize) -> bool {
        match self.language {
            Language::Basic => self.is_word(at + 1, "Lib"),
            Language::Pascal => {
                let from = self.closes(at + 1).unwrap_or(at + 1);
                (from..from + 14)
                    .take_while(|at| {
                        !["function", "procedure", "begin", "implementation"]
                            .iter()
                            .any(|word| self.is_word(*at, word))
                    })
                    .any(|at| self.is_word(at, "external"))
            }
            Language::Php => !self.is_function_of_a_namespace(at),
            _ => false,
        }
    }

    /// `define('NAME', 'value')` of PHP, `use constant NAME => 'value'` of
    /// Perl.
    fn constant_by_call(&mut self, at: usize) {
        let (name, value) = match self.language {
            Language::Php if self.is_word(at, "define") && self.is_sign(at + 1, "(") => {
                (at + 2, at + 4)
            }
            Language::Perl if self.is_word(at, "constant") => (at + 1, at + 4),
            _ => return,
        };
        let known = self.word(name).or_else(|| self.plain_text(name));
        let padding = self
            .word(value)
            .filter(|word| self.language == Language::Php && meanings::is_padding_of_php(word));
        if let (Some(known), Some(_)) = (known, self.plain_text(value).or(padding)) {
            let known = self.folded(known);
            self.scopes.by_call.push((known.clone(), name, value));
            self.values.insert(known, Some(value));
        }
    }

    fn import(&mut self, at: usize) {
        match (self.language, self.text(at)) {
            (Language::Python, "import") => self.import_of_python(at),
            (Language::Go, "import") => {
                self.has_imports = true;
                let open = at + 1;
                let end = if self.is_sign(open, "(") {
                    self.closes(open).unwrap_or(open)
                } else {
                    at + 3
                };
                for place in at + 1..end.min(at + 2_000) {
                    if self.kind(place) != Some(Kind::Text) {
                        continue;
                    }
                    let path = self.text(place);
                    // `import . "crypto/sha1"`: its names stand alone.
                    if self.is_sign(place - 1, ".") {
                        self.imports.insert(format!(".{path}"), path.to_string());
                        self.without_name.insert(path.to_string());
                        continue;
                    }
                    let alias = place
                        .checked_sub(1)
                        .filter(|before| *before > at)
                        .and_then(|before| self.word(before));
                    let name = alias.unwrap_or_else(|| {
                        let mut parts = path.rsplit('/');
                        let last = parts.next().unwrap_or(path);
                        // `.../v2` is a version, not the name.
                        if last.len() > 1
                            && last.starts_with('v')
                            && last
                                .get(1..)
                                .is_some_and(|n| n.bytes().all(|c| c.is_ascii_digit()))
                        {
                            parts.next().unwrap_or(last)
                        } else {
                            last
                        }
                    });
                    self.imports.insert(name.to_string(), path.to_string());
                }
            }
            // `import a.b.C as D` (Kotlin, Groovy), `{C => D}` (Scala).
            (Language::Java, "import") => {
                self.class_of_another_package(at);
                let line = self.line(at);
                for place in at + 1..at + 60 {
                    if self.is_sign(place, ";") || self.line(place) != line {
                        break;
                    }
                    let alias = if self.is_word(place, "as") {
                        self.word(place + 1)
                    } else if self.is_sign(place, "=") && self.is_sign(place + 1, ">") {
                        self.word(place + 2)
                    } else {
                        None
                    };
                    let name = place.checked_sub(1).and_then(|name| self.word(name));
                    if let (Some(alias), Some(name)) = (alias, name) {
                        self.imports.insert(alias.to_string(), name.to_string());
                    }
                }
            }
            (Language::CSharp, "using") if self.is_word(at + 1, "static") => self.static_class(at),
            // `using Hash = System.Security.Cryptography.MD5;`
            (Language::CSharp, "using") if self.is_sign(at + 2, "=") => {
                let end = (at + 3..at + 30).find(|place| self.is_sign(*place, ";"));
                let name = end.and_then(|end| self.word(end - 1));
                if let (Some(alias), Some(name)) = (self.word(at + 1), name) {
                    self.imports.insert(alias.to_string(), name.to_string());
                }
            }
            _ => {}
        }
    }

    /// `import a.b as c`, `from a.b import c as d, e`.
    fn import_of_python(&mut self, at: usize) {
        self.has_imports = true;
        let dotted = |code: &Self, mut place: usize| -> (String, usize) {
            let mut name = String::new();
            loop {
                match code.word(place) {
                    Some(word) if word != "import" && word != "as" => name.push_str(word),
                    _ => break,
                }
                if code.is_sign(place + 1, ".") {
                    name.push('.');
                    place += 2;
                } else {
                    place += 1;
                    break;
                }
            }
            (name, place)
        };
        // The package in front: `from X import`.
        let mut from = None;
        let mut back = at;
        let mut behind_a_word = false;
        while let Some(before) = back.checked_sub(1) {
            if self.is_word(before, "from") {
                from = Some(dotted(self, before + 1).0);
                break;
            }
            // Two words side by side, or another import, are no path.
            let is_word = self.word(before).is_some();
            if (is_word && (behind_a_word || self.is_word(before, "import")))
                || (!is_word && !self.is_sign(before, "."))
            {
                break;
            }
            behind_a_word = is_word;
            back = before;
        }
        let mut place = at + 1;
        let in_brackets = self.is_sign(place, "(");
        let end = if in_brackets {
            self.closes(place).unwrap_or(place)
        } else {
            (place..self.tokens.len().min(place + 400))
                .find(|at| self.kind(*at) == Some(Kind::LineEnd) || self.is_sign(*at, ";"))
                .unwrap_or(self.tokens.len())
        };
        if in_brackets {
            place += 1;
        }
        while place < end {
            place = self.next(place);
            // `from hashlib import *`: any name may be one of the package.
            if self.is_sign(place, "*") {
                self.imports_all = true;
                self.star_of_python(from.as_deref().unwrap_or_default());
            }
            let (name, next) = dotted(self, place);
            if name.is_empty() {
                // The line can go on behind a backslash. Anything else that is
                // no name ends the import: without an end of the line every
                // import of a file would be read to the end of the file.
                if self.is_sign(place, "*") || self.is_sign(place, "\\") {
                    place += 1;
                    continue;
                }
                break;
            }
            let mut known_as = match &from {
                Some(_) => name.clone(),
                // `import a.b` makes the name `a` known.
                None => name.split('.').next().unwrap_or(&name).to_string(),
            };
            let mut stands_for = match &from {
                Some(package) => format!("{package}.{name}"),
                None => known_as.clone(),
            };
            place = next;
            if self.is_word(place, "as") {
                if let Some(alias) = self.word(place + 1) {
                    known_as = alias.to_string();
                    if from.is_none() {
                        stands_for = name;
                    }
                }
                place += 2;
            }
            self.imported_in_python(at, known_as, stands_for);
            place = self.next(place);
            if !self.is_sign(place, ",") {
                break;
            }
            place += 1;
        }
    }

    /// `NAME = "text"`: the value of a name, where it has one only.
    fn assignment(&mut self, at: usize) {
        let Some(mut name) = self.before(at) else {
            return;
        };
        // `==`, `=>`, `=~`, `!=`, `<=`
        if self.is_sign(at + 1, "=")
            || self.is_sign(at + 1, ">")
            || self.is_sign(at + 1, "~")
            || (self.kind(name) == Some(Kind::Sign)
                && matches!(self.text(name), "=" | "!" | "<" | ">")
                && name + 1 == at)
        {
            return;
        }
        // `:=`, and `+=` and its like, which add to a value.
        let adds = self.kind(name) == Some(Kind::Sign) && name + 1 == at && {
            matches!(
                self.text(name),
                "+" | "." | "-" | "|" | "&" | "*" | "/" | "^" | "?"
            )
        };
        if self.is_sign(name, ":") || adds {
            let Some(before) = self.before(name) else {
                return;
            };
            name = before;
        }
        // `const char NAME[] = "MD5"`. What `name[2] = '4'` or a call makes of
        // an array that is not constant is not followed.
        if self.language == Language::C && self.is_sign(name, "]") {
            let array = self.opens(name).and_then(|open| self.before(open));
            let Some(array) = array.filter(|array| self.word(*array).is_some()) else {
                return;
            };
            if !self.is_constant_array(array) {
                self.values.insert(self.text(array).to_string(), None);
                return;
            }
            name = array;
        }
        // A type between the name and the sign: `X: String = `, `X As String
        // = `, `const x string = `.
        if let Some(typed) = self.typed_name(name) {
            name = typed;
        }
        let Some(word) = self.word(name) else {
            return;
        };
        let word = self.folded(word);
        let value = self.simple_value(at + 1).filter(|_| !adds);
        self.record_value(word, value);
    }

    /// The token of a value that is one text, one number or one constant of a
    /// library alone.
    fn simple_value(&self, from: usize) -> Option<usize> {
        let (value, end) = self.value_in_types(from, 0)?;
        self.ends_expression(end).then_some(value)
    }

    // A conflicting or unresolved assignment stays unresolved even if a
    // later occurrence happens to repeat one of the alternatives.
    fn record_value(&mut self, word: String, value: Option<usize>) {
        let settled = match (self.values.get(&word).copied(), value) {
            (None, value) => value,
            (Some(Some(old)), Some(new)) if self.same_value(old, new) => Some(old),
            _ => None,
        };
        self.values.insert(word, settled);
    }

    /// Whether an array of C is declared here as a constant.
    fn is_constant_array(&self, name: usize) -> bool {
        let mut at = name;
        for _ in 0..8 {
            let Some(before) = self.before(at).filter(|at| self.word(*at).is_some()) else {
                return false;
            };
            if matches!(self.text(before), "const" | "constexpr") {
                return true;
            }
            at = before;
        }
        false
    }

    /// Whether the word in front of a colon is a label, and no name with its
    /// type: `default:`, `case MD5:`, `case .md5:`, and `hkMD5: Alg := ...` in
    /// Pascal, where `var Alg: Cardinal := ...` declares a name.
    fn is_a_label(&self, word: usize, last: usize) -> bool {
        let first = self.path(word).1;
        let is_in_front = |known: &str| {
            self.before(first)
                .is_some_and(|before| self.is_word(before, known))
        };
        if self.language == Language::Pascal {
            return self.is_sign(last + 1, ":") && !is_in_front("var");
        }
        self.is_word(word, "default") || self.is_word(first, "case") || is_in_front("case")
    }

    /// The name in front of a type that ends at `last`. In C the type stands
    /// in front of the name.
    fn typed_name(&self, last: usize) -> Option<usize> {
        if self.language == Language::C {
            return None;
        }
        let mut at = last;
        for _ in 0..8 {
            let before = self.before(at)?;
            match self.language {
                Language::Basic => {
                    return self
                        .is_word(before, "as")
                        .then(|| self.before(before))
                        .flatten();
                }
                Language::Go | Language::Sql => {
                    let name = self.word(before)?;
                    return (!matches!(
                        name.to_ascii_lowercase().as_str(),
                        "const" | "var" | "set" | "declare"
                    ))
                    .then_some(before);
                }
                _ => {}
            }
            if self.is_sign(before, ":") && !self.is_sign(before.wrapping_sub(1), ":") {
                return self
                    .before(before)
                    .filter(|at| self.word(*at).is_some() && !self.is_a_label(*at, last));
            }
            let part_of_type = self.kind(before) == Some(Kind::Word)
                || matches!(
                    self.text(before),
                    "&" | "<" | ">" | "." | "[" | "]" | "?" | "'"
                );
            if !part_of_type || self.line(before) != self.line(last) {
                return None;
            }
            at = before;
        }
        None
    }

    /// Whether an expression ends before this token.
    fn ends_expression(&self, at: usize) -> bool {
        match self.kind(at) {
            None | Some(Kind::LineEnd) => true,
            Some(Kind::Sign) => matches!(self.text(at), ";" | "," | ")" | "}" | "]" | "#" | ":"),
            Some(Kind::Word) => {
                self.line(at) != self.line(at.saturating_sub(1))
                    && !matches!(self.text(at), "or" | "and" | "if" | "unless")
            }
            Some(_) => false,
        }
    }

    // ---- arguments

    /// The arguments of the call whose name ends at `last`.
    fn arguments(&self, last: usize) -> Arguments {
        let open = last + 1;
        let (from, to) = if self.is_sign(open, "(") {
            (open + 1, self.closes(open).unwrap_or(open + 1))
        } else if self.language == Language::Lua {
            // `digest.new "sha256"`: one text alone.
            (open, open + 1)
        } else {
            // Without brackets: the rest of the statement.
            let end = (open..self.tokens.len().min(open + 200))
                .find(|at| {
                    self.kind(*at) == Some(Kind::LineEnd)
                        || (self.kind(*at) == Some(Kind::Sign)
                            && matches!(self.text(*at), ";" | ")" | "}" | "]" | "|"))
                        || self
                            .word(*at)
                            .is_some_and(|word| matches!(word, "if" | "unless" | "do"))
                })
                .unwrap_or(self.tokens.len());
            (open, end)
        };
        self.parts(from, to)
    }

    /// The parts between commas.
    fn parts(&self, from: usize, to: usize) -> Arguments {
        let most = from.saturating_add(MOST_ARGUMENT_TOKENS);
        if to > most {
            self.cut.set(true);
        }
        let to = to.min(most);
        let mut parts = Vec::new();
        let mut start = from;
        let mut at = from;
        while at < to {
            if self.kind(at) == Some(Kind::Sign) {
                match self.text(at) {
                    "(" | "[" | "{" => {
                        at = self.closes(at).map_or(at + 1, |close| close + 1);
                        continue;
                    }
                    "," => {
                        parts.push(start..at);
                        start = at + 1;
                    }
                    _ => {}
                }
            }
            at += 1;
        }
        if start < to {
            parts.push(start..to);
        }
        parts
    }

    /// The argument with a name: `key_size=1024`, `name: 'RSA'`,
    /// `-cipher => 'DES'`, also inside `{ }` and `[ ]`.
    fn named(&self, arguments: &[Range<usize>], name: &str) -> Option<Range<usize>> {
        for argument in arguments {
            let mut at = argument.start;
            while at < argument.end {
                if self.language == Language::R {
                    if let Some(close) = self.closes(at) {
                        at = close + 1;
                        continue;
                    }
                }
                let quoted = self.kind(at) == Some(Kind::Text);
                let found = (self.kind(at) == Some(Kind::Word) || quoted)
                    && self.text(at).trim_start_matches(['-', '$', ':']) == name;
                if found {
                    let joint = at + 1;
                    let value = if self.is_sign(joint, "=") && self.is_sign(joint + 1, ">") {
                        Some(joint + 2)
                    } else if self.is_sign(joint, "=") || self.is_sign(joint, ":") {
                        Some(joint + 1)
                    } else {
                        None
                    };
                    if let Some(value) = value {
                        let parts = self.parts(value, argument.end);
                        return parts.into_iter().next().map(|part| {
                            // Up to the bracket that ends the list.
                            let end = (part.start..part.end)
                                .find(|at| {
                                    self.is_sign(*at, "}") && self.opens(*at) < Some(part.start)
                                })
                                .unwrap_or(part.end);
                            part.start..end
                        });
                    }
                }
                at += 1;
            }
        }
        None
    }

    fn argument(&mut self, arguments: &[Range<usize>], which: &str) -> Option<Range<usize>> {
        which.split('|').find_map(|which| {
            if which == "last" {
                return arguments.last().cloned();
            }
            match which.parse::<usize>() {
                // An argument with a name stands for itself, not for its
                // place.
                Ok(n) => arguments.get(n).cloned().filter(|part| {
                    !(self.language == Language::Python
                        && self.word(part.start).is_some()
                        && self.is_sign(part.start + 1, "=")
                        && !self.is_sign(part.start + 2, "="))
                }),
                Err(_) => self.named(arguments, which),
            }
        })
    }

    /// The first argument that names an algorithm by its own words
    /// (`MCRYPT_DES`, `'rijndael-256'`), wherever it stands.
    fn named_by_itself(&mut self, arguments: &[Range<usize>], depth: u32) -> Value {
        for part in arguments {
            if let Value::Name(name) = self.value(part.clone(), depth) {
                let lower = name.to_ascii_lowercase();
                if names::parse(&lower).is_some() || lower.starts_with("rijndael") {
                    return Value::Name(name);
                }
            }
        }
        Value::Missing
    }

    /// What an argument says.
    fn value(&mut self, part: Range<usize>, depth: u32) -> Value {
        if depth > MOST_NESTING {
            return Value::Open;
        }
        let mut from = self.next(part.start);
        let mut to = part.end;
        while to > from && self.kind(to - 1) == Some(Kind::LineEnd) {
            to -= 1;
        }
        // `alg <- "md5"`, `Alg = md5`, `kind = :sha`
        if to.checked_sub(from) == Some(1) && self.is_bound() {
            match self.held_by_binding(from) {
                Some(Some(part)) if depth < 4 => return self.value(part, depth + 1),
                Some(_) => return Value::Open,
                None => {}
            }
        }
        // `Alg()`, `use.Alg`: what the file gives them.
        if let Some(part) = self.written_elsewhere(from, to).filter(|_| depth < 4) {
            self.used.extend(part.clone());
            return self.value(part, depth + 1);
        }
        if let Some(value) = self.value_of_more(from, to) {
            return value;
        }
        if self.language == Language::JavaScript && from < to {
            // `NAME as string`
            if let Some(part) = self.without_a_type(from, to) {
                return self.value(part, depth + 1);
            }
            if let Some(value) = self.value_of_javascript(from, to, depth) {
                return value;
            }
        }
        // `&digest::SHA1`, `:sha1`, a value in brackets of its own.
        while to > from
            && self.kind(from) == Some(Kind::Sign)
            && matches!(self.text(from), "&" | ":" | "*")
        {
            from += 1;
        }
        while self.is_sign(from, "(") && self.closes(from) == Some(to.saturating_sub(1)) {
            from += 1;
            to -= 1;
        }
        if from >= to {
            return Value::Missing;
        }
        // `'sha256'::text` of PostgreSQL.
        if self.language == Language::Sql
            && self.plain_text(from).is_some()
            && self.is_sign(from + 1, ":")
        {
            to = from + 1;
        }
        // `(int)1024`, `UInt32(16)`, `1024 as usize`, `TEXT("MD5")`
        if let Some(part) = self.without_a_type(from, to) {
            return self.value(part, depth + 1);
        }
        if to - from == 1 {
            if let Some(text) = self.plain_text(from) {
                return Value::Name(text.to_string());
            }
            if self.kind(from) == Some(Kind::Number) {
                return number(self.text(from)).map_or(Value::Open, Value::Number);
            }
        }
        if let Some(text) = self.text_of_android(from, to) {
            return Value::Name(text);
        }
        if let Some(joined) = self.joined_texts(from, to) {
            return joined;
        }
        self.value_of_name(from, to, depth)
    }

    /// Texts put together: `"DES" + "/ECB"`, `"DES/" + mode`.
    fn joined_texts(&self, from: usize, to: usize) -> Option<Value> {
        let first = self.plain_text(from)?;
        let mut whole = first.to_string();
        let mut only_texts = true;
        for at in from + 1..to.min(from + 64) {
            match self.kind(at) {
                Some(Kind::Text) if self.plain_text(at).is_some() => whole.push_str(self.text(at)),
                Some(Kind::Sign) if matches!(self.text(at), "+" | "." | "&" | "|") => {}
                Some(Kind::LineEnd) => {}
                _ => {
                    only_texts = false;
                    break;
                }
            }
        }
        if only_texts {
            return Some(Value::Name(whole));
        }
        // The first part names the algorithm, the rest is chosen later.
        let family = first.strip_suffix(['/', '-', '_'])?;
        names::parse(family).map(|_| Value::Name(family.to_string()))
    }

    /// A name as an argument: a constant of this file or of a library, or a
    /// class or a function that stands for an algorithm.
    fn value_of_name(&mut self, from: usize, to: usize, depth: u32) -> Value {
        // The name that the argument is, up to a bracket behind it.
        let mut last = from;
        let mut at = from;
        while at < to {
            match self.kind(at) {
                Some(Kind::Word) => last = at,
                Some(Kind::Sign) if matches!(self.text(at), "." | ":" | ">" | "-" | "\\") => {}
                Some(Kind::Sign) if self.text(at) == "(" => break,
                _ => return Value::Open,
            }
            at += 1;
        }
        let called = self.is_sign(at, "(") && at < to;
        if called && self.closes(at) != Some(to - 1) {
            return Value::Open;
        }
        let (parts, start) = self.path(last);
        if start < from || parts.is_empty() {
            return Value::Open;
        }
        let word = self.text(last);
        if !called && self.is_dotnet() {
            // In its block, and not one of the same name elsewhere.
            if let Some(value) = self.declared(&parts, last).map(|have| have.worth.clone()) {
                return match value {
                    dotnet_names::Worth::One(part) if depth < 4 => self.value(part, depth + 1),
                    _ => Value::Open,
                };
            }
        } else if !called {
            // Where the name stands, and not one of the same name elsewhere.
            match self.held(last) {
                scopes::Held::One(place) if depth < 4 => {
                    return self.value(self.whole_value(place), depth + 1);
                }
                scopes::Held::NotHere => {}
                _ => return Value::Open,
            }
            // `#define NAME "sha256"`
            let part = self.behind_a_macro(last..last + 1);
            if let Some(part) = part.filter(|part| !part.is_empty() && depth < 4) {
                return self.value(part, depth + 1);
            }
            if self.language.calls_c() {
                if let Some(text) = hashes::text_of_openssl(word) {
                    return Value::Name(text);
                }
            }
        }
        if let Some(name) = self.name_of(&parts) {
            self.used.insert(last);
            return Value::Name(name);
        }
        // `OpenSSL::Digest.new('md5')`: a call that takes a name itself.
        if called {
            let full = self.full_name(&parts);
            let rule = self.rule(&full).map(|(rule, _)| rule.algorithm);
            if let Some(algorithm) = rule {
                let arguments = self.arguments(last);
                if let Outcome::Known(spec) = self.fill(algorithm, &arguments, depth + 1) {
                    self.used.insert(last);
                    return Value::Name(spec.name());
                }
            }
        }
        Value::Open
    }

    /// The algorithm that a name stands for by a table or by its own words
    /// (`hashlib.sha1`, `sha1.New`, `crypto.SHA1`, `EVP_md5()`,
    /// `HashAlgorithmName.SHA1`).
    fn name_of(&self, parts: &[&str]) -> Option<String> {
        let last = parts.last()?;
        if let Some(row) = functions::function(last) {
            return Some(row.algorithm.to_string());
        }
        if let Some(spec) = functions::constant(last) {
            return Some(spec.name());
        }
        let full = self.full_name(parts);
        if let Some((rule, _)) = self.rule(&full) {
            let algorithm = rule.algorithm.trim_start_matches("!keyed ");
            if !algorithm.contains(['{', '!']) {
                return Some(algorithm.to_string());
            }
        }
        if let Some((_, algorithm)) = self.class_of(&full) {
            return Some(algorithm.to_string());
        }
        // The labels of the constants of PHP.
        for label in ["MCRYPT_", "MHASH_", "OPENSSL_ALGO_", "PASSWORD_"] {
            if let Some(name) = last.strip_prefix(label) {
                let said = names::parse(name).is_some() || name.starts_with("RIJNDAEL_");
                return said.then(|| name.replace('_', "-"));
            }
        }
        if parts.len() < 2 && !matches!(self.language, Language::Ruby) {
            return None;
        }
        // `crypto.SHA1`, `elliptic.P256()`, `:sha1`: read by its words.
        let owner = full
            .get(full.len().checked_sub(2)?)
            .map_or("", String::as_str)
            .to_ascii_lowercase();
        let known_owner = [
            "crypto",
            "hashlib",
            "hashes",
            "digest",
            "hash",
            "hmac",
            "ec",
            "elliptic",
            "hashalgorithmname",
            "namedcurves",
            "signature",
            "agreement",
            "aead",
            "messagedigestalgorithms",
            "hmacalgorithms",
        ]
        .iter()
        .any(|known| owner == *known || owner.ends_with(&format!("/{known}")));
        (known_owner && names::parse(last).is_some()).then(|| (*last).to_string())
    }

    /// The mode of a block cipher that an argument names.
    fn mode(&self, part: &Range<usize>) -> Option<Mode> {
        let last = (part.start..part.end)
            .take_while(|at| !self.is_sign(*at, "("))
            .filter(|at| matches!(self.kind(*at), Some(Kind::Word | Kind::Text)))
            .last()?;
        let word = self.text(last);
        let word = match self.held(last) {
            scopes::Held::One(value) => self.text(value),
            _ => word,
        };
        functions::mode(word)
            .or_else(|| names::mode(word))
            .or_else(|| names::mode(word.rsplit('_').next()?))
    }

    // ---- the calls of the tables

    /// The rule for a name, with how many of its last parts it fits.
    fn rule(&self, full: &[String]) -> Option<(&'static Rule, usize)> {
        let rules = RULES.get(&self.language)?;
        for parts in (1..=full.len().min(6)).rev() {
            let key = full.get(full.len() - parts..)?.join(".");
            let Some(rule) = rules.get(&key) else {
                continue;
            };
            let of_module = self.language == Language::Perl
                && full.first().is_some_and(|module| module == "Digest");
            if rule.any_object || parts == full.len() || parts > 1 || of_module {
                return Some((rule, parts));
            }
        }
        None
    }

    /// The class of a library that a call is made of, and its algorithm.
    fn class_of(&self, full: &[String]) -> Option<(&'static str, &'static str)> {
        let last = full.last()?;
        match self.language {
            Language::CSharp | Language::Basic | Language::PowerShell => {
                let find = |name: &str| {
                    calls::DOTNET_CLASSES
                        .iter()
                        .find(|(class, _)| self.same(class, name))
                        .copied()
                };
                // `MD5.Create`, `SHA1.HashData`
                if ["Create", "HashData", "HashDataAsync", "new", "TryHashData"]
                    .iter()
                    .any(|call| self.same(last, call))
                {
                    return find(full.get(full.len().checked_sub(2)?)?);
                }
                None
            }
            Language::Ruby => {
                let (owner, call) = full.split_at(full.len().checked_sub(1)?);
                let used = matches!(
                    call.first().map(String::as_str),
                    Some("new" | "digest" | "hexdigest" | "base64digest" | "file")
                );
                let name = if used {
                    owner.join(".")
                } else {
                    full.join(".")
                };
                calls::RUBY_HASHES
                    .iter()
                    .find(|(class, _)| {
                        name == *class || name.strip_prefix("Openssl.").is_some_and(|n| n == *class)
                    })
                    .copied()
            }
            _ => None,
        }
    }

    /// Read an algorithm out of a call: the text of the table with what the
    /// arguments give.
    fn fill(&mut self, algorithm: &str, arguments: &[Range<usize>], depth: u32) -> Outcome {
        let mut name = String::new();
        let mut bits = None;
        let mut mode = None;
        let mut rest = algorithm;
        while let Some((fixed, behind)) = rest.split_once('{') {
            name.push_str(fixed);
            let Some((place, behind)) = behind.split_once('}') else {
                break;
            };
            rest = behind;
            if place == "crypt" {
                return Outcome::AtRunTime;
            }
            if let Some(which) = place.strip_prefix("#!") {
                // A size that is part of the name (`SHA2(x, 256)`).
                match self
                    .argument(arguments, which)
                    .map(|part| self.value(part, depth))
                {
                    // MySQL: "or 0 (which is equivalent to 256)".
                    Some(Value::Number(0)) => name.push_str("256"),
                    Some(Value::Number(size)) => name.push_str(&size.to_string()),
                    _ => return Outcome::AtRunTime,
                }
                continue;
            }
            if let Some(which) = place.strip_prefix('#') {
                if let Some(Value::Number(size)) = self
                    .argument(arguments, which)
                    .map(|part| self.value(part, depth))
                {
                    bits = Some(size);
                }
                continue;
            }
            if place == "%named" {
                mode = arguments.iter().find_map(|part| self.mode(part));
                continue;
            }
            if let Some(which) = place.strip_prefix('%') {
                // `%mode=cbc`: the mode where the call names none, and its
                // settings can name none that the file does not show.
                let (which, without) = which
                    .split_once('=')
                    .map_or((which, None), |(which, without)| (which, Some(without)));
                mode = match self.argument(arguments, which) {
                    Some(part) => self.mode(&part),
                    None => without
                        .filter(|_| {
                            arguments
                                .get(2)
                                .is_none_or(|part| self.leaves_out(part.clone(), which))
                        })
                        .and_then(names::mode),
                };
                continue;
            }
            let silent = place.ends_with('?');
            // Nothing is said of a call without the argument; a variable in
            // its place is one that is chosen at run time.
            let optional = place.ends_with('~');
            let which = place.trim_end_matches(['?', '~']);
            // Web Cryptography takes the name itself or an object with it.
            let value = if which == "named" {
                self.named_by_itself(arguments, depth)
            } else {
                let mut part = self.argument(arguments, which);
                if let Some((_, by_name)) = which.split_once('|') {
                    if part
                        .as_ref()
                        .is_some_and(|part| self.is_sign(self.next(part.start), "{"))
                    {
                        part = self.named(arguments, by_name);
                    }
                }
                part.map_or(Value::Missing, |part| self.value(part, depth))
            };
            match value {
                Value::Name(mut text) => {
                    // The number behind `rijndael` is the size of the block
                    // in mcrypt: with 128 bits it is AES, and nothing is said
                    // of the key. With others it is not AES.
                    if self.language == Language::Php && text.eq_ignore_ascii_case("rijndael-128") {
                        text = "AES".to_string();
                    }
                    if self.language == Language::Python {
                        if let Some(whole) = python_more::blake2_without_a_size(&text) {
                            text = whole.to_string();
                        }
                    }
                    // `Signature.getInstance("1.2.840.113549.1.1.11")`
                    if let Some(known) = jca::of_identifier(&name, &text) {
                        text = known;
                    }
                    if let Some(whole) = meanings::sha_without_a_number(self.language, &text) {
                        text = whole.to_string();
                    }
                    let read = format!("{name}{text}{rest}");
                    let whole = read.split('{').next().unwrap_or("");
                    if names::parse(whole).is_some() {
                        name.push_str(&text);
                        continue;
                    }
                    if let Some(hash) = meanings::with_digest_named(&name, &text) {
                        name.push_str(&hash);
                        continue;
                    }
                    // A text that names nothing this tool knows.
                    let fixed = name.trim_end_matches('-').to_string();
                    if let Some(spec) = names::parse(&fixed) {
                        return Outcome::Known(spec);
                    }
                    if silent {
                        return Outcome::Nothing;
                    }
                    return match said(&text) {
                        Some(label) => Outcome::Known(AlgorithmSpec::unknown(label)),
                        None => Outcome::AtRunTime,
                    };
                }
                Value::Number(size) if !name.is_empty() => {
                    name.push_str(&size.to_string());
                }
                other => {
                    let fixed = name.trim_end_matches('-').to_string();
                    if let Some(spec) = names::parse(&fixed) {
                        return Outcome::Known(spec);
                    }
                    return if silent || (optional && other == Value::Missing) {
                        Outcome::Nothing
                    } else {
                        Outcome::AtRunTime
                    };
                }
            }
        }
        name.push_str(rest);
        let Some(mut spec) = names::parse(&name) else {
            return Outcome::Known(AlgorithmSpec::unknown(name));
        };
        if let Some(size) = bits.filter(|size| (40..=16_384).contains(size)) {
            if spec.key_bits.is_none() {
                spec = spec.bits(size);
            }
        }
        if let Some(mode) = mode {
            if spec.mode.is_none() {
                spec = spec.mode(mode);
            }
        }
        Outcome::Known(spec)
    }

    // ---- finding the calls

    fn look(&mut self) {
        self.name_the_classes_of_static_imports();
        self.follow_other_names();
        match self.language {
            Language::Shell => self.commands(),
            Language::Cobol => self.calls_of_cobol(),
            Language::Rpg => self.calls_of_rpg(),
            Language::Pli => self.calls_of_pli(),
            Language::Rexx => self.calls_of_rexx(),
            Language::Assembler => self.calls_of_assembler(),
            Language::Tcl => self.calls_of_tcl(),
            Language::Haskell => self.calls_of_haskell(),
            Language::Abap => self.calls_of_abap(),
            Language::Erlang | Language::Elixir => {
                self.calls_of_code();
                self.versions_of_erlang();
            }
            Language::Sql => {
                self.calls_of_code();
                self.constants_of_sql();
            }
            Language::Dart => {
                self.calls_of_code();
                self.parameters_alone_in_dart();
                self.tokens_in_code();
                self.post_quantum_in_code();
            }
            _ => {
                self.calls_of_code();
                if self.language == Language::Rust {
                    self.calls_of_rust();
                }
                if self.language == Language::C {
                    self.fields_of_structures();
                }
                self.tokens_in_code();
                self.post_quantum_in_code();
            }
        }
        if self.language == Language::Python || self.is_dotnet() {
            self.settle_python();
        }
        self.settle_constants();
        self.settle_steps();
    }

    /// The words that can be the last name of a call of the tables.
    fn words_to_look_at(&self) -> Vec<usize> {
        // What a name stands for is said by the file: every call is looked at.
        if self.language == Language::JavaScript {
            return (0..self.tokens.len())
                .filter(|at| self.kind(*at) == Some(Kind::Word))
                .filter(|at| {
                    self.is_sign(at + 1, "(")
                        || (self.is_sign(at + 1, ")") && self.is_sign(at + 2, "("))
                })
                .collect();
        }
        let Some(names) = NAMES.get(&self.language) else {
            return Vec::new();
        };
        let any_case = self.language.any_case();
        let calls_c = self.language.calls_c();
        let macros = self.language == Language::C
            && crate::parse::pem::find(self.data, b"define").is_some()
            && crate::parse::pem::find(self.data, b"EVP_").is_some()
            && crate::parse::pem::find(self.data, b"undef").is_none();
        (0..self.tokens.len())
            .filter(|at| self.kind(*at) == Some(Kind::Word))
            .filter(|at| {
                let word = self.bytes(*at);
                names.has(word, any_case)
                    || (self.bouncy && self.is_sign(at + 1, "("))
                    || (self.language == Language::C && word.starts_with(b"CKM_"))
                    || (macros && self.is_sign(at + 1, "(") && self.is_sign(at + 2, ")"))
                    || (!self.custom.is_empty() && self.custom.candidate(self.text(*at)))
                    || match self.language {
                        // Any name may be one that the file imports.
                        Language::Python => true,
                        language if more::is_one(language) => {
                            self.imports.contains_key(&self.folded(self.text(*at)))
                        }
                        Language::Php => word.starts_with(b"sodium_"),
                        // `new H()`, and `H` another name of a class.
                        Language::CSharp | Language::Basic => {
                            dotnet_tables::is_parameter_set(word)
                                || at
                                    .checked_sub(1)
                                    .is_some_and(|before| self.is_word(before, "new"))
                        }
                        _ => false,
                    }
                    || (calls_c
                        && matches!(
                            word.first(),
                            Some(
                                b'B' | b'C' | b'G' | b'H' | b'M' | b'N' | b'P' | b'W' | b'k' | b's'
                            )
                        )
                        && (word.starts_with(b"PK11_") || is_constant(word)))
            })
            .collect()
    }

    /// The brackets of the file and what it says about its names, read once.
    fn prepare(&mut self) {
        if !self.other_bracket.is_empty() {
            return;
        }
        self.match_brackets();
        if self.language == Language::Php {
            self.names_of_php();
        }
        self.collect();
        match self.language {
            Language::JavaScript => self.names_of_javascript(),
            Language::Python => self.names_of_python(),
            Language::Rust => self.rust = self.names_of_rust(),
            _ if self.is_dotnet() => self.names_of_dotnet(),
            _ => {}
        }
    }

    fn calls_of_code(&mut self) {
        self.bouncy = self.has_classes() && self.uses_bouncy_castle();
        let mut words = self.words_to_look_at();
        let own_names = more::is_one(self.language) || self.has_names_of_php();
        if words.is_empty() && !own_names {
            return;
        }
        self.prepare();
        if own_names {
            // Now with the names that the file gives to those of a library.
            words = self.words_to_look_at();
        }
        let mut depth = 0u32;
        let mut directive = false;
        let mut text_until = 0;
        let mut seen = 0;
        for at in words {
            if self.stopped {
                break;
            }
            // Where in the program this is: only C asks for it.
            while self.language == Language::C && seen < at {
                match self.kind(seen) {
                    Some(Kind::Sign) => match self.bytes(seen) {
                        b"{" => depth = depth.saturating_add(1),
                        b"}" => depth = depth.saturating_sub(1),
                        b"#" => directive = true,
                        _ => {}
                    },
                    Some(Kind::LineEnd) => directive = false,
                    _ => {}
                }
                seen += 1;
            }
            // The entries of an `enum` in Rust, its attributes and its lines
            // with `use` call nothing.
            while self.language == Language::Rust && seen < at {
                if let Some(end) = self.skipped_in_rust(seen) {
                    text_until = text_until.max(end.saturating_sub(1));
                }
                seen += 1;
            }
            if directive || at <= text_until && text_until > 0 {
                continue;
            }
            // `stringify!(...)` of Rust makes a text of code.
            if self.is_sign(at + 1, "!") && self.bytes(at) == b"stringify" {
                text_until = text_until.max(self.closes(at + 2).unwrap_or(at));
                continue;
            }
            self.word_in_code(at, depth);
        }
    }

    /// A call that goes on with a use counts where none begins one, and an
    /// algorithm once on each line.
    fn settle_steps(&mut self) {
        let begun: BTreeSet<String> = self
            .finds
            .iter()
            .filter(|find| !find.step && find.constant.is_none())
            .map(|find| find.spec.slug())
            .collect();
        self.finds.retain(|find| {
            !find.step
                || !(begun.contains(&find.spec.slug()) || meanings::has_begun(&find.spec, &begun))
        });
        ssh_lists::say_what_a_line_says(&mut self.finds);
        // One find for each algorithm of a line. What another call of the line
        // says about its work stays with it.
        let mut said = HashMap::new();
        let mut open = BTreeSet::new();
        let mut signed = HashMap::new();
        for find in &mut self.finds {
            if find.hash_is_open {
                open.insert((find.spec.slug(), find.line));
            }
            // `md = EVP_sha1(); X509_sign(x, k, md);`
            if meanings::note_of_a_signature(find).is_some() {
                let place = (find.spec.slug(), find.line);
                signed.entry(place).or_insert(find.function);
            }
            if let Some(note) = find.note.take() {
                said.entry((find.spec.slug(), find.line))
                    .or_insert((note, find.rounds));
            }
        }
        let mut seen = BTreeSet::new();
        self.finds
            .retain(|find| seen.insert((find.spec.slug(), find.line)));
        if said.is_empty() && open.is_empty() && signed.is_empty() {
            return;
        }
        for find in &mut self.finds {
            let place = (find.spec.slug(), find.line);
            if let Some(function) = signed.remove(&place) {
                find.function = function;
            }
            if let Some((note, rounds)) = said.remove(&place) {
                find.note = Some(note);
                find.rounds = rounds;
            }
            find.hash_is_open = open.contains(&place);
        }
    }

    /// Whether a name is declared or defined here and not called.
    fn is_declared(&self, start: usize, last: usize, depth: u32) -> bool {
        if more::is_one(self.language) {
            return self.before(start).is_some_and(|word| self.declares(word));
        }
        let Some(previous) = self.before_in_code(start) else {
            // The first word of the file.
            return self.language == Language::C;
        };
        if self.language == Language::Go && start == last && self.is_method_of_go(start) {
            return true;
        }
        let word = self.word(previous).map(str::to_ascii_lowercase);
        if let Some(word) = &word {
            if matches!(
                word.as_str(),
                "def"
                    | "function"
                    | "func"
                    | "fn"
                    | "sub"
                    | "class"
                    | "struct"
                    | "procedure"
                    | "declare"
                    | "trigger"
            ) {
                return true;
            }
            // `KEY md5 (md5)`, `INSERT INTO sha1 (id)`: a name of a table or
            // of a column.
            if self.language == Language::Sql
                && matches!(
                    word.as_str(),
                    "table"
                        | "key"
                        | "index"
                        | "unique"
                        | "constraint"
                        | "fulltext"
                        | "spatial"
                        | "into"
                        | "references"
                        | "on"
                        | "join"
                        | "exists"
                        | "view"
                        | "with"
                )
            {
                return true;
            }
        }
        // `createHash(name: string): string;` in an interface.
        if self.language == Language::JavaScript {
            let first = last + 2;
            let typed = self.word(first).is_some()
                && (self.is_sign(first + 1, ":")
                    || (self.is_sign(first + 1, "?") && self.is_sign(first + 2, ":")));
            if typed && self.is_sign(last + 1, "(") {
                return true;
            }
        }
        // A body behind the brackets: a definition.
        if matches!(
            self.language,
            Language::C | Language::Java | Language::JavaScript | Language::CSharp | Language::Php
        ) && start == last
            && self
                .closes(last + 1)
                .is_some_and(|close| self.is_sign(close + 1, "{"))
            && word.as_deref() != Some("new")
        {
            return true;
        }
        if !matches!(
            self.language,
            Language::C | Language::CSharp | Language::Java
        ) {
            return false;
        }
        match self.kind(previous) {
            // Kotlin, Scala and Groovy end a statement with the line: what
            // stands in the line above is no type of this name.
            Some(Kind::Word)
                if self.language == Language::Java && self.line(previous) != self.line(start) =>
            {
                false
            }
            // `int MD5_Init(...)`: a type in front of the name.
            Some(Kind::Word) => !matches!(
                word.as_deref(),
                Some(
                    "return"
                        | "else"
                        | "do"
                        | "case"
                        | "goto"
                        | "throw"
                        | "new"
                        | "and"
                        | "or"
                        | "not"
                        | "in"
                        | "await"
                        | "yield"
                        | "sizeof"
                        | "co_return"
                        | "co_await"
                        | "co_yield"
                        | "is"
                        | "as"
                        | "when"
                        | "by"
                        | "elvis"
                )
            ),
            // `const EVP_MD *EVP_md5(void)`
            Some(Kind::Sign) if self.language == Language::C => match self.text(previous) {
                "*" => true,
                "&" => !previous
                    .checked_sub(1)
                    .is_some_and(|before| self.is_sign(before, "&") || self.is_sign(before, "(")),
                // Outside a function: a definition without a type.
                ";" | "}" => depth == 0,
                _ => false,
            },
            _ => false,
        }
    }

    fn word_in_code(&mut self, at: usize, depth: u32) {
        self.scopes.followed.borrow_mut().clear();
        if self.used.contains(&at) {
            return;
        }
        let word = self.text(at);
        if word.is_empty() {
            return;
        }
        if self.language == Language::Sql && self.word_in_sql(at) {
            return;
        }
        if self.language == Language::Pascal && self.word_in_pascal(at) {
            return;
        }
        if self.language == Language::Swift && self.hash_in_signs(at) {
            return;
        }
        let called = self.is_sign(at + 1, "(");
        if self.language == Language::C {
            self.value_of_c(at, called);
        }
        if !called && self.language.calls_c() && is_constant(word.as_bytes()) {
            if self.language != Language::Rust || self.is_of_c_in_rust(self.path(at).1) {
                self.constant_of_library(at);
            }
            return;
        }
        let (parts, start) = self.path(at);
        // A name goes on: its last part is looked at.
        if !called && (self.is_joint(at + 1)) {
            return;
        }
        if self.begins_with_an_own_type(&parts, at) {
            return;
        }
        if self.is_dotnet() && self.word_of_dotnet(at, start, &parts, called) {
            return;
        }
        if self.is_class_of_its_own(&parts) {
            return;
        }
        if more::is_one(self.language) {
            self.word_of_more(at, &parts, start, called);
            return;
        }
        if self.language == Language::JavaScript {
            self.word_of_javascript(at, &parts, start);
            return;
        }
        let creates = self
            .before(start)
            .is_some_and(|before| self.is_word(before, "new"))
            && self.language != Language::Ruby;
        let object = self.language == Language::PowerShell && self.object_of_powershell(start);
        // `Crypt::CBC->new(...)`, `new Crypt::CBC(...)`
        if self.language == Language::Perl
            && called
            && (parts == ["Crypt", "CBC", "new"] || (creates && parts == ["Crypt", "CBC"]))
        {
            self.chained_cipher_of_perl(at);
            return;
        }
        if self.bouncy && (called || creates) {
            let made = creates || self.is_made_without_new(at, &parts, start, depth);
            if self.class_of_bouncy_castle(at, &parts, made) {
                return;
            }
        }
        if (creates || object) && self.created(at, &parts) {
            return;
        }
        if self.language == Language::Basic && self.same(word, "CreateObject") {
            self.object_of_script(at);
            return;
        }
        if self.language == Language::PowerShell && self.same(word, "New-Object") {
            // The class as a text: `New-Object "System...AesManaged"`.
            if let Some(name) = self.plain_text(at + 1) {
                self.class_as_text(at, name, "New-Object");
            }
            return;
        }
        if self.language == Language::PowerShell && self.same(word, "Get-FileHash") {
            self.hash_of_powershell(at);
            return;
        }
        if self.language == Language::PowerShell && self.same(word, "New-SelfSignedCertificate") {
            self.certificate_of_powershell(at);
            return;
        }
        let full = if self.language == Language::Python {
            self.full_name_at(&parts, start)
        } else {
            self.full_name(&parts)
        };
        let reference = !called
            && match self.language {
                // `digest = SHA1` behind `from Crypto.Hash import SHA1`
                Language::Python => parts.len() > 1 || self.is_imported(word, at),
                Language::Go | Language::Ruby => parts.len() > 1,
                _ => false,
            };
        let without = !called && self.language.without_brackets();
        if !(called || reference || without) {
            return;
        }
        if called && self.is_declared(start, at, depth) {
            return;
        }
        if parts.len() == 1 && self.own.contains(&self.folded(word)) && !self.is_from_outside(start)
        {
            return;
        }
        if matches!(self.language, Language::Ruby | Language::Perl)
            && self.digest_constructor(at, &parts, called)
        {
            return;
        }
        let of_c = self.language.calls_c()
            && called
            && (self.language != Language::Rust || self.is_of_c_in_rust(start));
        if self.language == Language::C && called && parts.len() == 1 && self.lookup_nid(at, word) {
            return;
        }
        if of_c && self.call_of_library(at, &parts) {
            return;
        }
        // `CryptDeriveKey hProv, CALG_RC4, hHash, 0, hKey` in Visual Basic,
        // and not `Declare Function CryptDeriveKey Lib "advapi32.dll"`.
        if self.language == Language::Basic
            && without
            && windows::is_call(word)
            && !self.is_joint_before(at)
            && !self
                .word(at + 1)
                .is_some_and(|next| next.eq_ignore_ascii_case("lib"))
        {
            let arguments = self.arguments(at);
            self.call_of_cryptoapi(at, &arguments);
            return;
        }
        if called && self.custom.candidate(word) && parts.iter().all(|p| p.len() <= 128) {
            let name = parts.join(".");
            if let Some(spec) = self.custom.get(&name).cloned() {
                self.add(at, spec, None, name, false);
                return;
            }
        }
        if self.language == Language::Php && called {
            if self.call_of_php(at) {
                return;
            }
            if let Some(name) = word.strip_prefix("sodium_") {
                if let Some(row) = functions::function(name) {
                    self.add(at, row.spec(), row.function, name.to_string(), false);
                    return;
                }
            }
        }
        if self.language == Language::Python {
            if self.call_of_python(at, start, &parts, &full, called) {
                return;
            }
            // `if kind == hashlib.md5`, `from hashlib import (md5, sha1)`
            if reference && !self.is_given(start, at) {
                return;
            }
            // A name that the file does not import is one of its own:
            // `hmac.digest()` of a variable `hmac`.
            let first = parts.first().copied().unwrap_or_default();
            let known = self.imports_all || !self.has_imports;
            if !self.is_imported(first, start) && (!known || self.is_hidden(first, start)) {
                return;
            }
        }
        if let Some((class, algorithm)) = self.class_of(&full) {
            if called || parts.len() > 1 {
                let algorithm = algorithm.to_string();
                let spec = names::parse(&algorithm)
                    .unwrap_or_else(|| AlgorithmSpec::unknown(algorithm.clone()));
                let symbol = if self.is_joint_before(at) {
                    format!("{class}.{}", self.canonical_call(word))
                } else {
                    class.to_string()
                };
                let function = functions_of(&spec);
                self.add(at, spec, function, symbol, false);
                return;
            }
        }
        if let (Language::Go, true, ["crypto", hash, "New"]) =
            (self.language, called, parts.as_slice())
        {
            // `crypto.MD5.New()`: the hash by its number in the package.
            if let Some(spec) = names::parse(&hash.replace('_', "-")) {
                let symbol = format!("crypto.{}.New", spec.name());
                self.add(at, spec, Some(Function::Digest), symbol, false);
                return;
            }
        }
        let Some((rule, matched)) = self.rule(&full) else {
            return;
        };
        if self.language == Language::Go && !self.go_package(&parts) {
            return;
        }
        if self.language == Language::Perl && !self.perl_hash(at, rule, called) {
            return;
        }
        // A function without brackets: only where something to work on
        // follows, or where the name says all.
        if !called && matched == 1 && self.language != Language::Perl {
            return;
        }
        let arguments = if called || without {
            self.arguments(at)
        } else {
            Vec::new()
        };
        // A name alone gives no algorithm where the call takes one; in Ruby
        // the arguments may stand without brackets.
        let given = self.language == Language::Ruby && !arguments.is_empty();
        if reference && rule.algorithm.contains('{') && !given {
            return;
        }
        // `crypt()` in PHP and Perl, `md5()` in SQL and PHP: a call has at
        // least one argument.
        if called && arguments.is_empty() && matched == 1 {
            return;
        }
        let mut outcome = self.fill(rule.algorithm, &arguments, 0);
        let mut open = self.hash_from_a_variable(rule.algorithm, &arguments, &mut outcome);
        if self.language == Language::Java {
            outcome = self.size_given_later(at, start, rule, outcome);
            open = self.hash_behind_a_text(rule.name, &arguments, &mut outcome);
        }
        self.settle(at, outcome, rule.function, rule.name.to_string());
        if open {
            self.hash_is_open();
        }
    }

    /// A constant of a library that stands by itself or is given to a
    /// function that the tables do not know.
    fn constant_of_library(&mut self, at: usize) {
        let word = self.text(at);
        let (from, end) = self.with_its_types(at);
        let given = self.function_given(from, end);
        if !given
            && self
                .taker_of_a_constant(from, end)
                .is_none_or(|taker| self.is_never_taken(taker))
        {
            return;
        }
        let Some(mut spec) = functions::constant(word) else {
            return;
        };
        if let (true, None) = (given, spec.mode) {
            // The mode stands beside the cipher in the same call.
            let close = self.open_at(from).and_then(|open| self.closes(open));
            let end = close.unwrap_or(self.tokens.len()).min(at + 12);
            let mode = (at + 1..end).find_map(|at| {
                let at = self.stands_for(at);
                functions::mode(self.word(at)?)
            });
            spec = spec.maybe_mode(mode);
        }
        let held = self.finds.len();
        self.add(at, spec, None, word.to_string(), false);
        if !given {
            for find in self.finds.iter_mut().skip(held) {
                find.constant = Some(at);
            }
        }
    }

    /// The token of an argument behind the types in front of it:
    /// `(enum wc_HashType)kind`.
    fn behind_casts(&self, part: &Range<usize>) -> usize {
        let mut at = self.next(part.start);
        for _ in 0..4 {
            let Some(close) = self
                .is_sign(at, "(")
                .then(|| self.closes(at))
                .flatten()
                .filter(|close| close + 1 < part.end)
            else {
                break;
            };
            at = self.next(close + 1);
        }
        at
    }

    /// The size of the key that an argument of a function gives.
    fn with_size(
        &mut self,
        name: &str,
        arguments: &[Range<usize>],
        spec: AlgorithmSpec,
    ) -> AlgorithmSpec {
        let Some((place, bits)) = functions::size_at(name) else {
            return spec;
        };
        let size = arguments
            .get(place)
            .cloned()
            .map(|part| self.value(part, 0));
        match size {
            Some(Value::Number(size)) if spec.key_bits.is_none() && size <= 16_384 => {
                let size = size * bits;
                if (40..=16_384).contains(&size) {
                    spec.bits(size)
                } else {
                    spec
                }
            }
            _ => spec,
        }
    }

    /// Whether an expression with a constant is an argument of a function that
    /// is not in the tables. One that is there reads its arguments itself.
    fn function_given(&self, from: usize, end: usize) -> bool {
        if !self.is_sign(end, ",") && !self.is_sign(end, ")") {
            return false;
        }
        let Some(mut place) = self.in_front_of_an_argument(from) else {
            return false;
        };
        let first = place;
        for _ in 0..200 {
            if self.kind(place) == Some(Kind::Sign) {
                match self.bytes(place) {
                    b"(" => {
                        let name = place.checked_sub(1).and_then(|name| self.word(name));
                        return name.is_some_and(|name| {
                            functions::function(name).is_none()
                                && functions::text_at(name).is_none()
                                && functions::constant_at(name).is_none()
                                && !windows::is_call(name)
                                && !constants::is_number_type(self.language, name)
                                && takes_constants(name)
                        });
                    }
                    b")" | b"]" | b"}" => match self.opens(place) {
                        Some(open) => place = open,
                        None => return false,
                    },
                    // In front of it an expression, a list or a statement.
                    b"{" | b";" | b"[" => return false,
                    _ if place == first && self.bytes(place) != b"," => return false,
                    _ => {}
                }
            }
            match place.checked_sub(1) {
                Some(before) => place = before,
                None => return false,
            }
        }
        false
    }

    fn is_joint(&self, at: usize) -> bool {
        self.is_sign(at, ".") && !self.is_sign(at + 1, ".") && self.kind(at + 1) == Some(Kind::Word)
            || (self.is_sign(at, ":") && self.is_sign(at + 1, ":"))
            || (self.is_sign(at, "-") && self.is_sign(at + 1, ">"))
    }

    fn is_joint_before(&self, at: usize) -> bool {
        self.joined(at).is_some()
    }

    /// The name of a call as the libraries write it.
    fn canonical_call(&self, word: &str) -> String {
        ["Create", "HashData", "new", "TryHashData"]
            .iter()
            .find(|known| self.language.any_case() && known.eq_ignore_ascii_case(word))
            .map_or_else(|| word.to_string(), |known| (*known).to_string())
    }

    fn settle(&mut self, at: usize, outcome: Outcome, function: Option<Function>, symbol: String) {
        match outcome {
            Outcome::Known(spec) => self.add(at, spec, function, symbol, false),
            Outcome::AtRunTime => self.add(
                at,
                AlgorithmSpec::unknown(AT_RUN_TIME),
                function,
                symbol,
                false,
            ),
            Outcome::Nothing => {}
        }
    }

    fn add(
        &mut self,
        at: usize,
        spec: AlgorithmSpec,
        function: Option<Function>,
        symbol: String,
        step: bool,
    ) {
        if self.finds.len() + self.allowed.len() >= MOST_FINDS {
            self.stopped = true;
            return;
        }
        let Some(spec) = self.meant(at, spec, function) else {
            return;
        };
        // The constants that the names in the call stand for: this is their
        // use, and not the line where a name is given one.
        let followed = self.scopes.followed.take();
        if spec.label.as_deref() != Some(AT_RUN_TIME) {
            self.used.extend(followed);
        }
        // `EVP_md5_sha1` is two hash functions, one behind the other, and
        // `EVP_rc4_hmac_md5` a cipher and a code for its messages.
        let second = functions::second(&symbol).map(|spec| Find {
            function: functions_of(&spec).or(function),
            spec,
            line: self.line(at),
            symbol: symbol.clone(),
            step,
            rounds: None,
            note: None,
            hash_is_open: false,
            constant: None,
        });
        self.finds.push(Find {
            spec,
            function,
            line: self.line(at),
            symbol,
            step,
            rounds: None,
            note: None,
            hash_is_open: false,
            constant: None,
        });
        self.finds.extend(second);
        self.costs_of_call(at);
    }

    /// Whether the first part of a name is a package of the tables of Go. A
    /// file with no import at all is a part of one.
    fn go_package(&self, parts: &[&str]) -> bool {
        parts
            .first()
            .is_some_and(|first| self.imports.contains_key(*first))
            || matches!(parts, [name] if self.package_without_name(name).is_some())
            || !self.has_imports
    }

    /// Whether a short name of Perl stands for a hash: the program names the
    /// module it is from.
    fn perl_hash(&self, at: usize, rule: &Rule, called: bool) -> bool {
        if rule.name.contains('.') {
            return true;
        }
        let works_on = called
            || self.kind(at + 1) == Some(Kind::Text)
            || self.word(at + 1).is_some_and(|next| next.starts_with('$'));
        if rule.name == "crypt" {
            // With brackets and two arguments, so that the word in a text of
            // another kind is not taken for it.
            return called && self.arguments(at).len() == 2;
        }
        works_on && crate::parse::pem::find(self.data, b"Digest").is_some()
    }

    /// `new X(...)` and `New-Object X`.
    fn created(&mut self, at: usize, parts: &[&str]) -> bool {
        let Some(last) = parts.last() else {
            return false;
        };
        // `using H = System.Security.Cryptography.MD5CryptoServiceProvider;`
        let name = &self
            .imports
            .get(*last)
            .filter(|_| parts.len() == 1)
            .map_or_else(|| (*last).to_string(), String::clone);
        let arguments = if self.is_sign(at + 1, "(") {
            self.arguments(at)
        } else {
            Vec::new()
        };
        let key = self.folded(&format!("new {name}"));
        let rule = RULES.get(&self.language).and_then(|rules| rules.get(&key));
        if let Some(rule) = rule {
            let outcome = self.fill(rule.algorithm, &arguments, 0);
            self.settle(at, outcome, rule.function, rule.name.to_string());
            return true;
        }
        if !matches!(
            self.language,
            Language::CSharp | Language::Basic | Language::PowerShell
        ) || self.own.contains(&self.folded(name))
        {
            return false;
        }
        let class = calls::DOTNET_CLASSES
            .iter()
            .find(|(class, _)| self.same(class, name));
        if let Some((class, algorithm)) = class {
            if let Some(spec) = names::parse(algorithm) {
                let spec = self.settings_of_dotnet(at, spec);
                let function = functions_of(&spec);
                self.add(at, spec, function, format!("new {class}"), false);
            }
            return true;
        }
        false
    }

    /// `New-Object System.Security...MD5CryptoServiceProvider`, also behind
    /// `-TypeName`.
    fn object_of_powershell(&self, start: usize) -> bool {
        let Some(mut before) = self.before(start) else {
            return false;
        };
        if self.is_word(before, "TypeName") {
            // The hyphen in front, and the command.
            let Some(command) = before.checked_sub(2) else {
                return false;
            };
            before = command;
        }
        self.is_word(before, "New-Object")
    }

    /// `CreateObject("System.Security.Cryptography.MD5CryptoServiceProvider")`.
    fn object_of_script(&mut self, at: usize) {
        let arguments = self.arguments(at);
        let Some(Value::Name(name)) = arguments.first().cloned().map(|part| self.value(part, 0))
        else {
            return;
        };
        self.class_as_text(at, &name, "CreateObject");
    }

    /// A class of .NET whose name stands in a text.
    fn class_as_text(&mut self, at: usize, name: &str, call: &str) {
        let Some(class) = name.strip_prefix("System.Security.Cryptography.") else {
            return;
        };
        let known = calls::DOTNET_CLASSES
            .iter()
            .find(|(known, _)| self.same(known, class));
        if let Some((known, spec)) =
            known.and_then(|(known, algorithm)| Some((known, names::parse(algorithm)?)))
        {
            let function = functions_of(&spec);
            self.add(at, spec, function, format!("{call} {known}"), false);
        }
    }

    /// `kpg.initialize(1024)` behind `kpg = KeyPairGenerator.getInstance`:
    /// the size of the key.
    fn size_given_later(
        &mut self,
        at: usize,
        start: usize,
        rule: &Rule,
        outcome: Outcome,
    ) -> Outcome {
        let Outcome::Known(mut spec) = outcome else {
            return outcome;
        };
        if !matches!(
            rule.name,
            "KeyPairGenerator.getInstance"
                | "KeyGenerator.getInstance"
                | "AlgorithmParameterGenerator.getInstance"
        ) || spec.key_bits.is_some()
        {
            return Outcome::Known(spec);
        }
        // `getInstance("RSA").apply { initialize(1024) }`
        let behind = self.closes(at + 1).unwrap_or(at) + 1;
        let chained = self.is_joint(behind)
            && self
                .word(behind + 1)
                .is_some_and(|word| matches!(word, "apply" | "also" | "initialize" | "init"));
        if chained {
            let sets = (behind + 1..behind + 9).find(|place| {
                self.word(*place)
                    .is_some_and(|word| matches!(word, "initialize" | "init"))
                    && self.is_sign(place + 1, "(")
            });
            if let Some(Value::Number(size)) = sets
                .and_then(|sets| self.arguments(sets).first().cloned())
                .map(|part| self.value(part, 0))
            {
                if sizes_of_a_key(&spec).contains(&size) {
                    spec = spec.bits(size);
                }
            }
            return Outcome::Known(spec);
        }
        let name = self
            .before(start)
            .filter(|sign| self.is_sign(*sign, "="))
            .and_then(|sign| self.before(sign))
            .and_then(|name| self.word(name));
        let Some(name) = name else {
            return Outcome::Known(spec);
        };
        for place in at + 1..self.tokens.len().min(at + 400) {
            if self.word(place) != Some(name) {
                continue;
            }
            if self.is_sign(place + 1, "=") {
                break;
            }
            let sets = self.is_sign(place + 1, ".")
                && self
                    .word(place + 2)
                    .is_some_and(|word| matches!(word, "initialize" | "init"))
                && self.is_sign(place + 3, "(");
            if !sets {
                continue;
            }
            let arguments = self.arguments(place + 2);
            let size = arguments.first().cloned().map(|part| self.value(part, 0));
            if let Some(Value::Number(size)) = size {
                if sizes_of_a_key(&spec).contains(&size) {
                    return Outcome::Known(spec.bits(size));
                }
            }
            break;
        }
        Outcome::Known(spec)
    }

    // ---- the functions of C libraries

    /// A call of a function of a C library. Whether it was one.
    fn call_of_library(&mut self, at: usize, parts: &[&str]) -> bool {
        let name = self.text(at);
        // `C.MD5_Init` in Go, `Net::SSLeay::EVP_md5` in Perl, `::MD5_Init` in
        // C++: the function itself. A method of an object is another one.
        // A short name (`MD5`) behind an object in the other languages too.
        let of_a_library = name.contains('_') || name.contains("Crypt");
        let own_object = parts.len() > 1
            && match self.language {
                Language::C => parts.first() != Some(&""),
                // Rust: `is_of_c_in_rust` has looked at it.
                Language::Go | Language::Perl | Language::Rust => false,
                _ => !of_a_library,
            };
        let package = match self.language {
            Language::Go => Some("C"),
            Language::Perl => Some("Net"),
            _ => None,
        };
        if own_object || package.is_some_and(|package| parts.first() != Some(&package)) {
            return false;
        }
        if let Some(service) = mainframe_services::service_named(name) {
            let arguments = self.arguments(at);
            let rules = self.rules_of_c(at, &arguments, service);
            self.settle_service(at, service, &rules, name.to_string());
            return true;
        }
        if let Some(called) = mainframe_services::system_call(name) {
            let arguments = self.arguments(at);
            if let Some(spec) = self.system_call_of_c(at, called, &arguments) {
                self.settle(at, Outcome::Known(spec), called.function, name.to_string());
            }
            return true;
        }
        if libraries::NAMES.contains(&name) {
            let arguments = self.arguments(at);
            let name = name.to_string();
            return self.call_with_parts(at, &name, &arguments);
        }
        if native::NAMES.contains(&name) {
            let arguments = self.arguments(at);
            return self.call_of_native(at, &arguments);
        }
        if self.call_by_its_arguments(at) {
            return true;
        }
        let row = functions::function(name).or_else(|| {
            // nettle's headers give its functions shorter names.
            (self.language == Language::C)
                .then(|| functions::function(&format!("nettle_{name}")))
                .flatten()
        });
        let arguments = self.arguments(at);
        if self.call_of_cryptoapi(at, &arguments) {
            return true;
        }
        if self.language == Language::C
            && matches!(
                (name, arguments.len()),
                ("crypt", 2) | ("crypt_r", 3) | ("crypt_ra" | "crypt_rn", 4)
            )
        {
            self.settle(
                at,
                Outcome::AtRunTime,
                Some(Function::Digest),
                name.to_string(),
            );
            return true;
        }
        if let Some(row) = row {
            let mut spec = row.spec();
            let mut open = false;
            if matches!(
                row.algorithm,
                "HMAC" | "PBKDF1" | "PBKDF2" | "HKDF" | "RSA-PSS" | "RSA-OAEP"
            ) {
                let mut hash = arguments
                    .iter()
                    .cloned()
                    .find_map(|part| self.hash_in(part));
                if hash.is_none() {
                    (hash, open) = self.hash_at_its_place(name, &arguments);
                }
                if let Some(with) =
                    hash.and_then(|hash| names::parse(&format!("{}-{hash}", row.algorithm)))
                {
                    spec = with;
                }
            }
            if matches!(name, "RSA_sign" | "RSA_verify") {
                let hash = arguments
                    .first()
                    .cloned()
                    .and_then(|part| self.hash_in(part));
                if let Some(with) = hash.and_then(|hash| names::parse(&format!("RSA-{hash}"))) {
                    spec = with;
                }
            }
            spec = self.with_size(name, &arguments, spec);
            self.add(
                at,
                spec,
                row.function,
                name.to_string(),
                functions::goes_on(name),
            );
            if open {
                self.hash_is_open();
            }
            return true;
        }
        if let Some(place) = functions::text_at(name) {
            // `EVP_get_digestbyname("RSA-SHA1")`: the hash of that name.
            let digest = matches!(
                name,
                "EVP_get_digestbyname" | "EVP_MD_fetch" | "EVP_Q_digest"
            );
            let read = |text: &str| {
                names::parse(text)
                    .filter(|spec| !digest || spec.class() == crate::model::Class::Hash)
                    .or_else(|| meanings::digest_named(text).filter(|_| digest))
                    .or_else(|| names::parse(text))
            };
            let outcome = match arguments.get(place).cloned() {
                Some(part) => match self.value(part, 0) {
                    Value::Name(text) => match read(&text) {
                        Some(spec) => Outcome::Known(spec),
                        None => said(&text).map_or(Outcome::AtRunTime, |label| {
                            Outcome::Known(AlgorithmSpec::unknown(label))
                        }),
                    },
                    _ => Outcome::AtRunTime,
                },
                None => Outcome::Nothing,
            };
            self.settle(at, outcome, None, name.to_string());
            return true;
        }
        let place = functions::constant_at(name);
        if name.starts_with("g_") && place == Some(0) {
            self.glib_digest(at, name);
            return true;
        }
        // The functions that take the identifiers of OpenSSL, NSS and
        // PKCS #11.
        let by_number = name.starts_with("PK11_")
            || matches!(
                name,
                "EC_KEY_new_by_curve_name"
                    | "EVP_PKEY_CTX_set_ec_paramgen_curve_nid"
                    | "EVP_PKEY_CTX_new_id"
                    | "EVP_PKEY_assign"
            );
        if place.is_none() && !by_number {
            return false;
        }
        let mut found = false;
        for (n, part) in arguments.iter().enumerate() {
            if place.is_some_and(|place| place != n) {
                continue;
            }
            let from = self.constant_of_an_argument(part);
            let Some(resolved) = self.word(from) else {
                continue;
            };
            // `GCRY_MD_CRC32`: a constant of the library, and no cipher.
            if meanings::is_constant_of_a_checksum(resolved) {
                return true;
            }
            let Some(mut spec) = functions::constant(resolved) else {
                continue;
            };
            let (own, does) = self.with_a_flag(name, &arguments, spec);
            spec = own;
            let mode = arguments.iter().find_map(|part| {
                let at = self.constant_of_an_argument(part);
                functions::mode(self.word(at)?)
            });
            // "Enable cipher text stealing (CTS) for the CBC mode."
            let steals = arguments
                .iter()
                .flat_map(|part| part.clone())
                .any(|at| self.is_word(at, "GCRY_CIPHER_CBC_CTS"));
            if let (Some(mode), None) = (mode, spec.mode) {
                spec = spec.mode(if steals && mode == Mode::Cbc {
                    Mode::Cts
                } else {
                    mode
                });
            }
            let symbol = resolved.to_string();
            let spec = self.with_size(name, &arguments, spec);
            self.add(at, spec, does, symbol, false);
            found = true;
        }
        if let (Some(place), false) = (place, found) {
            // A function that takes an algorithm, and it is a variable.
            let variable = arguments
                .get(place)
                .is_some_and(|part| self.word(self.behind_casts(part)).is_some());
            if variable {
                self.settle(at, Outcome::AtRunTime, None, name.to_string());
            }
            return true;
        }
        found
    }

    // ---- shell

    /// The commands of a script: the first word, and the words behind it.
    fn commands(&mut self) {
        self.go_over_the_script();
        let mut at = 0;
        // Each command behind `env` or `xargs` goes over the same line again.
        let most_words = self
            .tokens
            .len()
            .saturating_mul(4)
            .max(MOST_ARGUMENT_TOKENS);
        while at < self.tokens.len() && !self.stopped {
            let begins = at.checked_sub(1).is_none_or(|before| {
                self.kind(before) == Some(Kind::LineEnd)
                    || (self.kind(before) == Some(Kind::Sign)
                        && matches!(self.text(before), ";" | "|" | "&" | "(" | "{" | "`" | ")"))
                    || self.behind_a_wrapper(before)
                    || self.word(before).is_some_and(|word| {
                        matches!(
                            word,
                            "then"
                                | "do"
                                | "else"
                                | "elif"
                                | "if"
                                | "while"
                                | "until"
                                | "!"
                                | "time"
                                | "exec"
                                | "sudo"
                                | "nohup"
                                | "command"
                                | "env"
                                | "eval"
                                | "xargs"
                        ) || (word.contains('=') && !word.starts_with('-'))
                    })
            });
            let known = begins
                && !self.is_in_a_list(at)
                && (self.word(at).is_some() || self.text(at).starts_with('$'))
                && {
                    let name = self.name_of_command(at);
                    let name = name.as_str();
                    calls::COMMANDS.contains(&name)
                        || tls::is_command(name)
                        || ssh_lists::is_command(name)
                };
            if known {
                let words = self.words_behind(at);
                self.command_words = self.command_words.saturating_add(words.len());
                self.stopped |= self.command_words > most_words;
                self.command(at, &words);
                self.command_of_ssh(at, &words);
                self.keep_for_tls(at, words);
            }
            at += 1;
        }
        self.keys_by_parameters();
        if self.script.is_cut() {
            self.cut.set(true);
        }
    }

    /// Whether a word is an option of a command that starts another one:
    /// `xargs -0 md5sum`, `find . -exec md5sum`.
    fn behind_a_wrapper(&self, option: usize) -> bool {
        if matches!(self.text(option), "-exec" | "-execdir" | "-ok") {
            return true;
        }
        let mut at = option;
        for _ in 0..6 {
            let Some(word) = self.word(at) else {
                return false;
            };
            if matches!(word, "xargs" | "sudo" | "env" | "nice" | "timeout" | "time") {
                return true;
            }
            let option = word.starts_with('-') || word.starts_with(|c: char| c.is_ascii_digit());
            let Some(before) = at.checked_sub(1).filter(|_| option) else {
                return false;
            };
            at = before;
        }
        false
    }

    fn command(&mut self, at: usize, words: &[usize]) {
        // `SSL="openssl dgst"` and `$SSL -md5 file`: what stands behind the name
        // in the variable is in front of the other words.
        let mut given = self.given_to_a_command(&[at]);
        given.extend(self.given_to_a_command(words));
        let mut given = given.iter().map(String::as_str);
        let name = shell::without_folder(given.next().unwrap_or_default());
        let arguments: Vec<&str> = given.collect();
        let behind = |option: &[&str]| {
            arguments
                .iter()
                .position(|word| option.contains(word))
                .and_then(|n| arguments.get(n + 1))
                .copied()
        };
        let digest = Some(Function::Digest);
        match name {
            "md5sum" | "md5" | "sha1sum" | "sha224sum" | "sha256sum" | "sha384sum"
            | "sha512sum" => {
                let hash = name.trim_end_matches("sum");
                if let Some(spec) = names::parse(hash) {
                    self.add(at, spec, digest, name.to_string(), false);
                }
            }
            "openssl" => self.openssl(at, &arguments),
            "ssh-keygen" => self.ssh_keygen(at, &arguments),
            "keytool" => {
                let size = behind(&["-keysize"]).and_then(commands::number);
                if let Some(kind) = behind(&["-keyalg"]) {
                    let mut outcome = commands::named(kind);
                    if let (Some(size), Outcome::Known(spec)) = (size, &mut outcome) {
                        if spec.key_bits.is_none() {
                            *spec = spec.clone().bits(size);
                        }
                    }
                    let what = Some(Function::Keygen);
                    self.settle(at, outcome, what, "keytool -keyalg".to_string());
                }
                if let Some(kind) = behind(&["-sigalg"]) {
                    let what = Some(Function::Sign);
                    let symbol = "keytool -sigalg".to_string();
                    self.settle(at, commands::named(kind), what, symbol);
                }
            }
            "gpg" | "gpg2" => self.gpg(at, &arguments),
            _ => {}
        }
    }

    /// The commands of the program `openssl` that name an algorithm.
    fn openssl(&mut self, at: usize, arguments: &[&str]) {
        let Some(command) = arguments.first().copied() else {
            return;
        };
        let rest = openssl_keys::words_of_openssl(arguments.get(1..).unwrap_or_default());
        let rest = rest.as_slice();
        if self.openssl_with_a_key(at, command, rest)
            || self.openssl_with_options(at, command, rest)
        {
            return;
        }
        if matches!(command, "genrsa" | "gendsa") {
            self.open_cipher(at, command, rest);
        }
        let options = || rest.iter().filter_map(|word| word.strip_prefix('-'));
        let function = |command: &str| match command {
            "genrsa" | "gendsa" | "dhparam" | "dsaparam" | "ecparam" => Some(Function::Keygen),
            _ => None,
        };
        let mut found = Vec::new();
        match command {
            "passwd" => {
                let kind = options().find_map(|option| match option {
                    "1" | "apr1" | "aixmd5" => Some("md5crypt"),
                    "5" => Some("sha256crypt"),
                    "6" => Some("sha512crypt"),
                    "crypt" => Some("descrypt"),
                    _ => None,
                });
                found.extend(kind.and_then(names::parse));
            }
            "genrsa" | "gendsa" | "dhparam" | "dsaparam" => {
                let family = match command {
                    "genrsa" => "RSA",
                    "dhparam" => "DH",
                    _ => "DSA",
                };
                let size = rest.iter().rev().find_map(|word| commands::number(word));
                if let Some(mut spec) = names::parse(family) {
                    if let Some(size) = size {
                        spec = spec.bits(size);
                    }
                    found.push(spec);
                }
                found.extend(options().filter_map(algorithm_of_openssl));
            }
            "ecparam" => {
                let curve = rest
                    .windows(2)
                    .find(|pair| pair.first() == Some(&"-name"))
                    .and_then(|pair| names::parse(pair.last()?));
                found.extend(curve);
            }
            // The name of a hash or a cipher as the command itself.
            _ => found.extend(algorithm_of_openssl(command)),
        }
        for spec in found {
            let what = function(command).or_else(|| match spec.class() {
                // `openssl sha1 -sign key.pem file`
                crate::model::Class::Hash => commands::what_a_hash_does(rest),
                _ => functions_of(&spec),
            });
            let symbol = if algorithm_of_openssl(command).is_some() {
                "openssl".to_string()
            } else {
                format!("openssl {command}")
            };
            self.add(at, spec, what, symbol, false);
        }
    }
}

/// Whether a word begins like a constant of a library that names an
/// algorithm.
fn is_constant(word: &[u8]) -> bool {
    CONSTANTS
        .iter()
        .any(|label| word.starts_with(label.as_bytes()))
}

/// Whether a function that is given a constant uses its algorithm. One that
/// asks for a name, a size or a test of it does not, and `if (` is none.
fn takes_constants(function: &str) -> bool {
    !matches!(
        function,
        "if" | "while" | "for" | "switch" | "return" | "sizeof" | "defined" | "assert"
    ) && ![
        "name",
        "Name",
        "info",
        "size",
        "Size",
        "len",
        "Len",
        "supported",
        "test",
        "Test",
        "cmp",
        "Compare",
        "OIDInfo",
    ]
    .iter()
    .any(|word| function.contains(word))
}

/// What a call names.
#[derive(Debug)]
enum Outcome {
    /// An algorithm
    Known(AlgorithmSpec),
    /// One that a variable holds
    AtRunTime,
    /// None that is worth saying
    Nothing,
}

/// The algorithm that an option of the program `openssl` names (`des3`,
/// `md5`, `aes-128-cbc`). Its other options have names of other kinds.
fn algorithm_of_openssl(option: &str) -> Option<AlgorithmSpec> {
    // It takes them in capital letters too (`-SHA1`).
    let option = option.to_ascii_lowercase();
    // The short names of openssl-enc(1).
    let option = match option.as_str() {
        "des" => "des-cbc",
        "des3" => "des-ede3-cbc",
        "bf" | "blowfish" => "bf-cbc",
        "cast" | "cast-cbc" => "cast5-cbc",
        "idea" => "idea-cbc",
        "rc2" => "rc2-cbc",
        "rc5" => "rc5-cbc",
        "seed" => "seed-cbc",
        "des-ede" => "des-ede-ecb",
        "des-ede3" => "des-ede3-ecb",
        "aes128" => "aes-128-cbc",
        "aes192" => "aes-192-cbc",
        "aes256" => "aes-256-cbc",
        "x509" | "pkcs7" | "pkcs8" | "pkcs12" | "v1" | "v2" => return None,
        other => other,
    };
    let cipher = ["bf-", "des-", "idea-", "seed-", "cast5-"]
        .iter()
        .any(|start| option.starts_with(start));
    let known = cipher
        || option.contains(|c: char| c.is_ascii_digit())
        || matches!(option, "desx" | "sha" | "whirlpool");
    (known && option.starts_with(|c: char| c.is_ascii_lowercase()))
        .then(|| names::parse(option))
        .flatten()
}

/// A number as a language writes it (`1024`, `1_024`, `1024L`, `0x400`,
/// `1024usize` in Rust, `$400` in Delphi, `&H400&` in Visual Basic).
fn number(text: &str) -> Option<u32> {
    let digits = [
        "usize", "isize", "u8", "u16", "u32", "u64", "u128", "i8", "i16", "i32", "i64", "i128",
    ]
    .iter()
    .find_map(|of_rust| text.strip_suffix(of_rust))
    .unwrap_or(text);
    let digits: String = digits
        .trim_end_matches(['u', 'U', 'l', 'L', '&'])
        .chars()
        .filter(|c| !matches!(c, '_' | '\''))
        .collect();
    ["0x", "0X", "$", "&H", "&h"]
        .iter()
        .find_map(|sign| digits.strip_prefix(sign))
        .map_or_else(
            || digits.parse().ok(),
            |digits| {
                let digits = digits.trim_end_matches(['U', 'u', 'I', 'i', 'S', 's']);
                u32::from_str_radix(digits, 16).ok()
            },
        )
}

/// What a class or a type does, by its algorithm.
fn functions_of(spec: &AlgorithmSpec) -> Option<Function> {
    use crate::model::Class;
    match spec.class() {
        Class::Hash => Some(Function::Digest),
        Class::Mac => Some(Function::Tag),
        _ => None,
    }
}

/// A text that stands where the name of an algorithm belongs, made fit to be
/// shown. `None` for one that does not look like a name: what stands there
/// may be anything, a password too.
fn said(text: &str) -> Option<String> {
    let text = text.trim();
    // `tiger192,3`, `haval128,5`: PHP has the rounds behind a comma.
    let name = [",3", ",4", ",5"]
        .iter()
        .find_map(|rounds| text.strip_suffix(rounds))
        .unwrap_or(text);
    let fits = (2..=32).contains(&name.len())
        && name.starts_with(|c: char| c.is_ascii_alphabetic())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '/' | '.' | '+'))
        && name.chars().filter(char::is_ascii_digit).count() * 2 <= name.len();
    fits.then(|| text.to_string())
}

/// The sizes of a key in bits that a call may give an algorithm.
/// `BlowfishKeyGenerator.java` of the JDK for Blowfish: "Keysize must be
/// multiple of 8, and can only range from 32 to 448 (inclusive)".
fn sizes_of_a_key(spec: &AlgorithmSpec) -> std::ops::RangeInclusive<u32> {
    if spec.family == Family::Blowfish {
        32..=448
    } else {
        40..=16_384
    }
}

#[cfg(test)]
mod bound_tests;
#[cfg(test)]
mod commands_tests;
#[cfg(test)]
mod constants_tests;
#[cfg(test)]
mod dotnet_tests;
#[cfg(test)]
mod given_tests;
#[cfg(test)]
mod gpg_tests;
#[cfg(test)]
mod host_tests;
#[cfg(test)]
mod javascript_tests;
#[cfg(test)]
mod meanings_tests;
#[cfg(test)]
mod more_tests;
#[cfg(test)]
mod never_taken_tests;
#[cfg(test)]
mod own_names_tests;
#[cfg(test)]
mod postquantum_tests;
#[cfg(test)]
mod python_tests;
#[cfg(test)]
mod rust_tests;
#[cfg(test)]
mod scopes_tests;
#[cfg(test)]
mod silence_calls;
#[cfg(test)]
mod sql_tests;
#[cfg(test)]
mod static_import_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod token_tests;
#[cfg(test)]
mod tricky_tests;
