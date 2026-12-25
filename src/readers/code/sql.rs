//! What SQL says of cryptography other than by the name of a function: the
//! types of Oracle's `DBMS_CRYPTO`, the keys of SQL Server, the texts of
//! PostgreSQL's pgcrypto and the mode of MySQL.
//!
//! Sources of the names and of their meaning:
//!
//! - Oracle, "Database PL/SQL Packages and Types Reference", `DBMS_CRYPTO`:
//!   <https://docs.oracle.com/en/database/oracle/oracle-database/19/arpls/DBMS_CRYPTO.html>
//!   and, for release 10g, `DBMS_OBFUSCATION_TOOLKIT`:
//!   <https://docs.oracle.com/cd/B13789_01/appdev.101/b10802/d_obtool.htm>
//! - Microsoft, "Transact-SQL reference": the pages of `CREATE SYMMETRIC KEY`,
//!   `CREATE ASYMMETRIC KEY`, `CREATE CERTIFICATE`, `CREATE DATABASE
//!   ENCRYPTION KEY`, `HASHBYTES` and `ENCRYPTBY...` below
//!   <https://learn.microsoft.com/en-us/sql/t-sql/>
//! - PostgreSQL, "pgcrypto":
//!   <https://www.postgresql.org/docs/current/pgcrypto.html>
//! - MySQL 8.0, "Encryption and Compression Functions":
//!   <https://docs.oracle.com/cd/E17952_01/mysql-8.0-en/encryption-functions.html>
//!   and `mysys/my_kdf.cc` of MySQL 8.4 for the hash of its key derivations
//! - PostgreSQL, `contrib/pgcrypto/pgp-pgsql.c` and `pgp.c`: the options of
//!   the OpenPGP functions are read in small letters, one after the other, so
//!   that the last of two counts
//! - MariaDB, "PASSWORD", "ENCRYPT", "ENCODE", "AES_ENCRYPT" and
//!   "Authentication Plugin - mysql_native_password"; `sql/item_strfunc.cc`
//!   of MariaDB 11.8
//! - Apache Spark, `aes_encrypt`, `aes_decrypt` and `try_aes_decrypt`
//!   (`misc.scala`): the third argument is the name of a mode, and "The default
//!   mode is GCM"
//! - Apache Hive, `aes_encrypt` (`GenericUDFAesBase.java`): two arguments, and
//!   always `AES/ECB/PKCS5Padding`

use std::collections::HashMap;
use std::ops::Range;

use super::split::Kind;
use super::{said, Code, Outcome, Value};
use crate::knowledge::names;
use crate::model::{AlgorithmSpec, Family, Function, Mode};

/// The constants of `DBMS_CRYPTO` that name an algorithm.
const TYPES: &[(&str, &str)] = &[
    ("hash_md4", "MD4"),
    ("hash_md5", "MD5"),
    ("hash_sh1", "SHA-1"),
    ("hash_sh256", "SHA-256"),
    ("hash_sh384", "SHA-384"),
    ("hash_sh512", "SHA-512"),
    ("hmac_md5", "HMAC-MD5"),
    ("hmac_sh1", "HMAC-SHA-1"),
    ("hmac_sh256", "HMAC-SHA-256"),
    ("hmac_sh384", "HMAC-SHA-384"),
    ("hmac_sh512", "HMAC-SHA-512"),
    ("encrypt_des", "DES"),
    ("encrypt_3des_2key", "3DES"),
    ("encrypt_3des", "3DES"),
    ("encrypt_aes128", "AES-128"),
    ("encrypt_aes192", "AES-192"),
    ("encrypt_aes256", "AES-256"),
    ("encrypt_rc4", "RC4"),
    ("des_cbc_pkcs5", "DES-CBC"),
    ("des3_cbc_pkcs5", "3DES-CBC"),
    ("pkencrypt_rsa_pkcs1_oaep", "RSAES-OAEP"),
    ("sign_sha1_rsa", "RSA-SHA-1"),
    ("sign_sha1_rsa_x931", "RSA-SHA-1"),
    ("sign_sha224_rsa", "RSA-SHA-224"),
    ("sign_sha256_rsa", "RSA-SHA-256"),
    ("sign_sha256_rsa_x931", "RSA-SHA-256"),
    ("sign_sha384_rsa", "RSA-SHA-384"),
    ("sign_sha384_rsa_x931", "RSA-SHA-384"),
    ("sign_sha512_rsa", "RSA-SHA-512"),
    ("sign_sha512_rsa_x931", "RSA-SHA-512"),
];

const CHAINS: &[(&str, Mode)] = &[
    ("chain_ecb", Mode::Ecb),
    ("chain_cbc", Mode::Cbc),
    ("chain_cfb", Mode::Cfb),
    ("chain_ofb", Mode::Ofb),
];

/// The calls of `DBMS_CRYPTO` that take a type, how the names of their types
/// begin, and what they do.
const CALLS: &[(&str, &[&str], Function)] = &[
    ("encrypt", &["encrypt_", "des"], Function::Encrypt),
    ("decrypt", &["encrypt_", "des"], Function::Decrypt),
    ("hash", &["hash_"], Function::Digest),
    ("mac", &["hmac_"], Function::Tag),
    ("pkencrypt", &["pkencrypt_"], Function::Encrypt),
    ("pkdecrypt", &["pkencrypt_"], Function::Decrypt),
    ("sign", &["sign_"], Function::Sign),
    ("verify", &["sign_"], Function::Verify),
];

/// The algorithms of the keys of SQL Server. "DESX was incorrectly named ...
/// actually use the TRIPLE DES cipher with a 192-bit key."
const KEYS: &[(&str, &str)] = &[
    ("DES", "DES"),
    ("TRIPLE_DES", "3DES"),
    ("TRIPLE_DES_3KEY", "3DES"),
    ("DESX", "3DES"),
    ("RC2", "RC2"),
    ("RC4", "RC4"),
    ("RC4_128", "RC4-128"),
    ("AES_128", "AES-128"),
    ("AES_192", "AES-192"),
    ("AES_256", "AES-256"),
    ("RSA_512", "RSA-512"),
    ("RSA_1024", "RSA-1024"),
    ("RSA_2048", "RSA-2048"),
    ("RSA_3072", "RSA-3072"),
    ("RSA_4096", "RSA-4096"),
];

/// The names of `gen_salt()` of PostgreSQL.
const SALTS: &[(&str, &str)] = &[
    ("bf", "bcrypt"),
    ("md5", "md5crypt"),
    ("des", "descrypt"),
    ("sha256crypt", "sha256crypt"),
    ("sha512crypt", "sha512crypt"),
];

/// The names of ciphers in pgcrypto.
const CIPHERS: &[(&str, &str)] = &[
    ("bf", "Blowfish"),
    ("aes", "AES"),
    ("aes128", "AES-128"),
    ("aes192", "AES-192"),
    ("aes256", "AES-256"),
    ("3des", "3DES"),
    ("cast5", "CAST5"),
];

/// The names of ciphers in the OpenPGP functions of pgcrypto (`pgp.c`), where
/// "aes" is AES-128.
const CIPHERS_OF_PGP: &[(&str, &str)] = &[
    ("3des", "3DES"),
    ("cast5", "CAST5"),
    ("bf", "Blowfish"),
    ("blowfish", "Blowfish"),
    ("aes", "AES-128"),
    ("aes128", "AES-128"),
    ("aes192", "AES-192"),
    ("aes256", "AES-256"),
    ("twofish", "Twofish"),
];

/// What the second argument of `encode()` is in other databases: a format of
/// PostgreSQL, or a set of characters.
const FORMATS: &[&str] = &[
    "hex",
    "base64",
    "base64url",
    "base32hex",
    "escape",
    "utf",
    "us-ascii",
    "ascii",
    "iso-",
    "iso_",
    "latin",
    "windows-",
    "cp",
];

/// What is said of `ENCRYPT()` where the call does not show the kind.
const CRYPT_OF_MYSQL: &str = "ENCRYPT (crypt() in MySQL)";

/// The words that this module looks at, besides the names of the tables.
pub(super) const WORDS: &[&str] = &[
    "algorithm",
    "certificate",
    "block_encryption_mode",
    "@@block_encryption_mode",
    "old_passwords",
    "@@old_passwords",
    "identified",
    "password",
    "encode",
    "decode",
    "encrypt",
    "decrypt",
    "try_aes_decrypt",
    "encrypt_iv",
    "decrypt_iv",
    "hash",
    "mac",
    "pkencrypt",
    "pkdecrypt",
    "sign",
    "verify",
    "gen_salt",
    "crypt",
    "pgp_sym_encrypt",
    "pgp_sym_encrypt_bytea",
    "pgp_pub_encrypt",
    "pgp_pub_encrypt_bytea",
    "pgp_sym_decrypt",
    "pgp_sym_decrypt_bytea",
    "pgp_pub_decrypt",
    "pgp_pub_decrypt_bytea",
];

/// The names of the constants, for the quick look at a word.
pub(super) fn constants() -> impl Iterator<Item = &'static str> {
    TYPES.iter().map(|(name, _)| *name)
}

/// The most tokens of a statement or of an expression.
const MOST_WORDS: usize = 200;

/// What the file has set `block_encryption_mode` to, up to a call.
#[derive(Clone, Default)]
enum Block {
    /// Nothing: the mode is the one of the server
    #[default]
    NotSet,
    To(AlgorithmSpec),
    /// Something that the file does not settle, or a value for later sessions
    Open,
}

/// Whose SQL a file is written in, as far as its own words tell it. The
/// functions `aes_encrypt` and `aes_decrypt` have the same names in all of
/// them, and another mode where the call names none.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Product {
    /// Nothing says otherwise: MySQL or MariaDB
    MySql,
    /// The file has a word that only Spark has among them
    Spark,
    /// It has one that Spark and Hive share
    SparkOrHive,
}

/// Functions of Spark that neither MySQL nor Hive has.
const OF_SPARK: &[&str] = &["try_aes_decrypt", "to_binary", "try_to_binary"];

/// The forms of a table behind `USING` in Spark.
const TABLES_OF_SPARK: &[&str] = &[
    "avro", "csv", "delta", "hudi", "iceberg", "json", "orc", "parquet",
];

/// Functions that Spark and Hive share and MySQL does not have.
const OF_SPARK_AND_HIVE: &[&str] = &[
    "base64",
    "collect_list",
    "collect_set",
    "explode",
    "get_json_object",
    "posexplode",
    "unbase64",
];

/// The first line of a notebook of Databricks that was saved as SQL.
const NOTEBOOK: &[u8] = b"-- Databricks notebook source";

/// What this module keeps while a file is read.
#[derive(Default)]
pub(super) struct Sql {
    /// Whose SQL it is, once that was asked
    product: Option<Product>,
    /// The mode of `AES_ENCRYPT()` in this session
    block: Block,
    /// Whether the file has set `old_passwords` to something else than 0
    old_passwords: bool,
    /// The two above as they were in front of a `SET STATEMENT ... FOR`, and
    /// the token at which that statement ends
    once: Option<(usize, Block, bool)>,
    /// Constants of `DBMS_CRYPTO` with the token they stand at
    constants: Vec<(usize, AlgorithmSpec, String)>,
    /// The expression that each variable of PL/SQL is given; `None` for one
    /// with several
    expressions: Option<HashMap<String, Option<Range<usize>>>>,
}

fn find(list: &[(&'static str, &'static str)], name: &str) -> Option<&'static str> {
    list.iter()
        .find(|(known, _)| known.eq_ignore_ascii_case(name))
        .map(|(_, algorithm)| *algorithm)
}

impl Code<'_> {
    /// Reads a word that stands for more than the name of a function. Whether
    /// it was one.
    pub(super) fn word_in_sql(&mut self, at: usize) -> bool {
        let word = self.text(at).to_ascii_lowercase();
        match word.as_str() {
            "algorithm" => return self.key_of_sql_server(at),
            "certificate" => return self.certificate_of_sql_server(at),
            "block_encryption_mode" | "@@block_encryption_mode" => return self.mode_of_mysql(at),
            "old_passwords" | "@@old_passwords" => return self.old_passwords_of_mysql(at),
            "identified" => return self.account_of_mysql(at),
            _ => {}
        }
        let (parts, start) = self.path(at);
        let of_crypto = parts
            .len()
            .checked_sub(2)
            .and_then(|number| parts.get(number))
            .is_some_and(|package| package.eq_ignore_ascii_case("dbms_crypto"));
        if of_crypto && find(TYPES, &word).is_some() {
            let range = self.expression_around(at);
            if let Some(spec) = self.type_of_oracle(range, &[""], false) {
                let symbol = self.text(at).to_string();
                self.sql.constants.push((at, spec, symbol));
            }
            return true;
        }
        if !self.is_sign(at + 1, "(") || self.is_declared(start, at, 0) {
            return false;
        }
        if of_crypto {
            return self.call_of_oracle(at, &word);
        }
        if parts.len() > 2 || self.own.contains(&word) {
            return false;
        }
        match word.as_str() {
            "encrypt" | "decrypt" => {
                self.cipher_of_postgres(at, 2)
                    || (word == "encrypt" && parts.len() == 1 && self.crypt_of_mysql(at))
            }
            "hashbytes" => self.sha_of_sql_server(at),
            "aes_encrypt" | "aes_decrypt" | "try_aes_decrypt" => self.aes_of_mysql(at, &word),
            "password" if parts.len() == 1 => self.password_of_mysql(at),
            "encode" | "decode" if parts.len() == 1 => self.encode_of_mysql(at, &word),
            "encrypt_iv" | "decrypt_iv" => self.cipher_of_postgres(at, 3),
            "gen_salt" => self.salt_of_postgres(at),
            "crypt" => self.password_of_postgres(at),
            _ if word.starts_with("pgp_") => self.message_of_postgres(at, &word),
            _ => false,
        }
    }

    /// The constants that no call of the file took up.
    pub(super) fn constants_of_sql(&mut self) {
        let constants = std::mem::take(&mut self.sql.constants);
        let mut some = false;
        for (at, spec, symbol) in constants {
            if !self.used.contains(&at) {
                self.add(at, spec, None, symbol, false);
                some = true;
            }
        }
        if some {
            self.finds.sort_by_key(|find| find.line);
        }
    }

    // ---- Oracle

    /// The expression that a constant is part of.
    fn expression_around(&self, at: usize) -> Range<usize> {
        let ends = |at: usize| {
            matches!(self.kind(at), None | Some(Kind::Text))
                || (self.kind(at) == Some(Kind::Sign)
                    && matches!(self.text(at), ";" | "," | "(" | ")" | "=" | ">"))
        };
        let from = (at.saturating_sub(40)..at)
            .rev()
            .find(|before| ends(*before))
            .map_or(at.saturating_sub(40), |before| before + 1);
        let to = (at..at + 40).find(|next| ends(*next)).unwrap_or(at + 40);
        from..to
    }

    /// The type of `DBMS_CRYPTO` in an expression:
    /// `DBMS_CRYPTO.ENCRYPT_AES256 + DBMS_CRYPTO.CHAIN_CBC`.
    fn type_of_oracle(
        &mut self,
        range: Range<usize>,
        begins: &[&str],
        use_up: bool,
    ) -> Option<AlgorithmSpec> {
        let mut found: Option<AlgorithmSpec> = None;
        let mut mode = None;
        let mut at = range.start;
        while at < range.end.min(range.start + MOST_WORDS) {
            // The brackets of another call say something else.
            if self.is_sign(at, "(") && self.word(at.wrapping_sub(1)).is_some() {
                at = self.closes(at).unwrap_or(at) + 1;
                continue;
            }
            if let Some(word) = self.word(at) {
                let word = word.to_ascii_lowercase();
                let chain = CHAINS.iter().find(|(name, _)| *name == word);
                if let Some((_, chain)) = chain {
                    mode = Some(*chain);
                }
                if let Some(algorithm) = find(TYPES, &word)
                    .filter(|_| begins.iter().any(|begin| word.starts_with(begin)))
                {
                    if found.is_none() {
                        found = names::parse(algorithm);
                    }
                    if use_up {
                        self.used.insert(at);
                    }
                }
            }
            at += 1;
        }
        let spec = found?;
        Some(match mode.filter(|_| spec.mode.is_none()) {
            Some(mode) if spec.class() == crate::model::Class::Symmetric => spec.mode(mode),
            _ => spec,
        })
    }

    fn call_of_oracle(&mut self, at: usize, word: &str) -> bool {
        let Some((_, begins, function)) = CALLS.iter().find(|(name, _, _)| *name == word) else {
            return false;
        };
        let arguments = self.arguments(at);
        let symbol = format!("DBMS_CRYPTO.{}", self.text(at));
        let mut spec = None;
        let mut number = None;
        for (place, part) in arguments.iter().enumerate() {
            spec = self.type_of_oracle(part.clone(), begins, true);
            if spec.is_some() {
                break;
            }
            // A variable or a constant of the program.
            let mut from = part.start;
            if self.is_sign(from + 1, "=") && self.is_sign(from + 2, ">") {
                from += 3;
            }
            let names: Vec<usize> = (from..part.end)
                .filter(|at| self.kind(*at) != Some(Kind::LineEnd))
                .collect();
            if let [only] = names.as_slice() {
                if self.kind(*only) == Some(Kind::Number) && place > 0 {
                    number = number.or(Some(*only));
                }
            }
            let variable = names.last().filter(|_| {
                names
                    .iter()
                    .all(|at| self.word(*at).is_some() || self.is_sign(*at, "."))
            });
            if let Some(range) =
                variable.and_then(|at| self.expression_of(&self.text(*at).to_ascii_lowercase()))
            {
                spec = self.type_of_oracle(range, begins, true);
                if spec.is_some() {
                    break;
                }
            }
        }
        let outcome = match (spec, number) {
            (Some(spec), _) => Outcome::Known(spec),
            // The page of the package gives no numbers for its constants.
            (None, Some(number)) => Outcome::Known(AlgorithmSpec::unknown(format!(
                "type {} of DBMS_CRYPTO",
                self.text(number)
            ))),
            _ => Outcome::AtRunTime,
        };
        self.settle(at, outcome, Some(*function), symbol);
        true
    }

    /// The expression that a variable is given: `x CONSTANT PLS_INTEGER :=
    /// ...;`, `x := ...;`.
    fn expression_of(&mut self, name: &str) -> Option<Range<usize>> {
        if self.sql.expressions.is_none() {
            let mut all: HashMap<String, Option<Range<usize>>> = HashMap::new();
            for at in 0..self.tokens.len() {
                let gives = self.is_sign(at, ":") && self.is_sign(at + 1, "=");
                if !gives && !self.is_word(at, "DEFAULT") {
                    continue;
                }
                let Some(name) = self.given_name(at) else {
                    continue;
                };
                let from = if gives { at + 2 } else { at + 1 };
                let mut to = from;
                while to < from + MOST_WORDS
                    && self.kind(to).is_some()
                    && !self.is_sign(to, ";")
                    && (gives || !(self.is_sign(to, ",") || self.is_sign(to, ")")))
                {
                    to += 1;
                }
                all.entry(name)
                    .and_modify(|have| *have = None)
                    .or_insert(Some(from..to));
            }
            self.sql.expressions = Some(all);
        }
        self.sql.expressions.as_ref()?.get(name)?.clone()
    }

    /// The name in front of `:=`: the first word of its statement.
    fn given_name(&self, sign: usize) -> Option<String> {
        let mut name = None;
        let mut at = sign;
        for _ in 0..24 {
            let Some(before) = self.before(at) else { break };
            at = before;
            if self.is_sign(at, ")") {
                at = self.closes(at)?;
                continue;
            }
            match self.word(at) {
                Some(word) => {
                    let begins = [
                        "begin",
                        "is",
                        "as",
                        "declare",
                        "then",
                        "else",
                        "loop",
                        "exception",
                    ];
                    if begins.iter().any(|begin| begin.eq_ignore_ascii_case(word)) {
                        break;
                    }
                    name = Some(word.to_ascii_lowercase());
                }
                None if self.is_sign(at, ".") || self.is_sign(at, "%") => {}
                None => break,
            }
        }
        name
    }

    // ---- SQL Server

    /// `CREATE SYMMETRIC KEY x WITH ALGORITHM = AES_256`.
    fn key_of_sql_server(&mut self, at: usize) -> bool {
        if !self.is_sign(at + 1, "=") {
            return false;
        }
        let mut begin = None;
        for before in (at.saturating_sub(MOST_WORDS)..at).rev() {
            if self.is_sign(before, ";") || self.is_word(before, "GO") {
                break;
            }
            if self.is_word(before, "CREATE") || self.is_word(before, "ALTER") {
                begin = Some(before);
                break;
            }
        }
        let Some(begin) = begin else { return false };
        let words: Vec<String> = (begin + 1..begin + 4)
            .filter_map(|at| self.word(at))
            .map(str::to_ascii_uppercase)
            .collect();
        let words: Vec<&str> = words.iter().map(String::as_str).collect();
        let kind = match words.as_slice() {
            ["SYMMETRIC", "KEY", ..] => "SYMMETRIC KEY",
            ["ASYMMETRIC", "KEY", ..] => "ASYMMETRIC KEY",
            ["DATABASE", "ENCRYPTION", "KEY"] => "DATABASE ENCRYPTION KEY",
            _ => return false,
        };
        let value = self.next(at + 2);
        let Some(name) = self.word(value) else {
            return false;
        };
        let spec = find(KEYS, name)
            .and_then(names::parse)
            .or_else(|| said(name).map(AlgorithmSpec::unknown));
        let outcome = spec.map_or(Outcome::AtRunTime, Outcome::Known);
        let verb = self.text(begin).to_ascii_uppercase();
        self.settle(
            at,
            outcome,
            Some(Function::Keygen),
            format!("{verb} {kind}"),
        );
        true
    }

    /// `CREATE CERTIFICATE x WITH SUBJECT = '...'`: a new key pair. "In SQL
    /// Server, both certificates and asymmetric keys serve as wrappers over
    /// RSA keys."
    fn certificate_of_sql_server(&mut self, at: usize) -> bool {
        let creates = self
            .before(at)
            .is_some_and(|before| self.is_word(before, "CREATE"));
        if !creates {
            return false;
        }
        for next in at + 1..at + MOST_WORDS {
            let ends = self.kind(next).is_none()
                || self.is_sign(next, ";")
                || ["GO", "FROM", "CREATE"]
                    .iter()
                    .any(|word| self.is_word(next, word));
            if ends {
                break;
            }
            if self.is_word(next, "SUBJECT") && self.is_sign(next + 1, "=") {
                if let Some(spec) = names::parse("RSA") {
                    let symbol = "CREATE CERTIFICATE".to_string();
                    self.add(at, spec, Some(Function::Keygen), symbol, false);
                }
                break;
            }
        }
        true
    }

    /// `HASHBYTES('SHA', x)`: "160 bits (20 bytes) for SHA and SHA1". The other
    /// names are in the tables. Elsewhere `sha` can be another function: in
    /// OpenSSL before 1.1 it was SHA-0.
    fn sha_of_sql_server(&mut self, at: usize) -> bool {
        let Some(part) = self.arguments(at).first().cloned() else {
            return false;
        };
        let is_sha =
            matches!(self.value(part, 0), Value::Name(name) if name.eq_ignore_ascii_case("SHA"));
        if let Some(spec) = names::parse("SHA-1").filter(|_| is_sha) {
            self.add_noted(at, spec, Some(Function::Digest), "hashbytes", None);
        }
        is_sha
    }

    // ---- MySQL and MariaDB

    /// The value that a `SET` gives to the variable at `at`, with `=` or `:=`.
    fn set_to(&self, at: usize) -> Option<usize> {
        let mut sign = self.next(at + 1);
        if self.is_sign(sign, ":") {
            sign += 1;
        }
        if !self.is_sign(sign, "=") {
            return None;
        }
        // `IF @@name = 'x'` and `SELECT @@name = 'x'` compare.
        let sets = (at.saturating_sub(MOST_WORDS)..at).rev().find_map(|at| {
            if self.is_sign(at, ";") {
                return Some(false);
            }
            match self.word(at)?.to_ascii_lowercase().as_str() {
                "set" => Some(true),
                "select" | "where" | "if" | "elseif" | "while" | "until" | "when" | "and"
                | "or" => Some(false),
                _ => None,
            }
        });
        (sets == Some(true)).then(|| self.next(sign + 1))
    }

    /// Keeps what the variables were in front of `SET STATEMENT name = value
    /// FOR statement` of MariaDB, which sets them for that statement alone.
    fn keep_for_one_statement(&mut self, at: usize) {
        self.end_one_statement(at);
        let is_for_one = (at.saturating_sub(MOST_WORDS)..at)
            .rev()
            .take_while(|at| !self.is_sign(*at, ";"))
            .find(|at| self.is_word(*at, "SET"))
            .is_some_and(|set| self.is_word(self.next(set + 1), "STATEMENT"));
        if is_for_one && self.sql.once.is_none() {
            let end = (at..self.tokens.len())
                .find(|at| self.is_sign(*at, ";"))
                .unwrap_or(self.tokens.len());
            self.sql.once = Some((end, self.sql.block.clone(), self.sql.old_passwords));
        }
    }

    /// Sets the variables back where the statement of a `SET STATEMENT` is over.
    fn end_one_statement(&mut self, at: usize) {
        if let Some((_, block, old_passwords)) = self.sql.once.take_if(|(end, ..)| *end <= at) {
            self.sql.block = block;
            self.sql.old_passwords = old_passwords;
        }
    }

    /// Whether a variable is set for the sessions to come and not for this
    /// one: `SET GLOBAL name`, `SET @@global.name`.
    fn is_for_later(&self, at: usize) -> bool {
        let mut before = self.before(at);
        if let Some(dot) = before.filter(|dot| self.is_sign(*dot, ".")) {
            before = self.before(dot);
        }
        before
            .and_then(|at| self.word(at))
            .map(|word| word.trim_start_matches('@').to_ascii_lowercase())
            .is_some_and(|word| matches!(word.as_str(), "global" | "persist" | "persist_only"))
    }

    /// `SET block_encryption_mode = 'aes-256-cbc'`.
    fn mode_of_mysql(&mut self, at: usize) -> bool {
        let Some(value) = self.set_to(at) else {
            return true;
        };
        self.keep_for_one_statement(at);
        let spec = self.plain_text(value).and_then(names::parse);
        self.sql.block = match &spec {
            _ if self.is_for_later(at) => Block::Open,
            Some(spec) => Block::To(spec.clone()),
            None if self.is_word(value, "DEFAULT") => Block::NotSet,
            None => Block::Open,
        };
        if let Some(spec) = spec {
            let symbol = "block_encryption_mode".to_string();
            self.add(at, spec, None, symbol, false);
        }
        true
    }

    /// `SET old_passwords = 1`: `PASSWORD()` makes another hash then.
    fn old_passwords_of_mysql(&mut self, at: usize) -> bool {
        if let Some(value) = self.set_to(at) {
            self.keep_for_one_statement(at);
            let off = matches!(
                self.text(value).to_ascii_lowercase().as_str(),
                "0" | "off" | "false" | "default"
            );
            self.sql.old_passwords = !off;
        }
        true
    }

    /// Adds a find with a note. Whether there was room for it.
    fn add_noted(
        &mut self,
        at: usize,
        spec: AlgorithmSpec,
        function: Option<Function>,
        symbol: &str,
        note: Option<String>,
    ) -> bool {
        let before = self.finds.len();
        self.add(at, spec, function, symbol.to_string(), false);
        if self.finds.len() == before {
            return false;
        }
        if let (Some(find), Some(note)) = (self.finds.last_mut(), note) {
            find.note = Some(note);
        }
        true
    }

    /// Whose SQL this file is written in. A word counts only where it stands as
    /// its statement has it (`USING delta`, `base64(...)`): most of them are
    /// ordinary names elsewhere.
    fn product(&mut self) -> Product {
        if let Some(product) = self.sql.product {
            return product;
        }
        let places = |name: &str| {
            let places = self.places_of_word(name).iter();
            places.filter_map(|at| usize::try_from(*at).ok())
        };
        let called = |name: &&str| places(name).any(|at| self.is_sign(at + 1, "("));
        let followed = |name: &str, by: &[&str]| {
            places(name).any(|at| {
                let behind = self.word(self.next(at + 1)).unwrap_or_default();
                by.iter().any(|word| word.eq_ignore_ascii_case(behind))
            })
        };
        let stands_behind = |at: usize, name: &str| {
            let before = self.before(at).and_then(|before| self.word(before));
            before.is_some_and(|word| word.eq_ignore_ascii_case(name))
        };
        // `secret('scope', 'key')` of Databricks.
        let is_a_secret = |at: usize| {
            let given = self.arguments(at);
            given.len() == 2
                && given
                    .iter()
                    .all(|part| self.first_text(part.clone()).is_some())
        };
        let product = if OF_SPARK.iter().any(called)
            || followed("using", TABLES_OF_SPARK)
            || followed("temporary", &["view"])
            || followed("temp", &["view"])
            || followed("zorder", &["by"])
            || places("spark").any(|at| {
                stands_behind(at, "set") && self.is_sign(at + 1, ".") && self.is_word(at + 2, "sql")
            })
            || places("secret").any(|at| self.is_sign(at + 1, "(") && is_a_secret(at))
            || self.data.starts_with(NOTEBOOK)
        {
            Product::Spark
        } else if OF_SPARK_AND_HIVE.iter().any(called)
            || followed("lateral", &["view"])
            || followed("insert", &["overwrite"])
            || followed("stored", &["as"])
            || places("tblproperties").next().is_some()
            || places("string")
                .any(|at| stands_behind(at, "as") && self.is_sign(self.next(at + 1), ")"))
        {
            Product::SparkOrHive
        } else {
            Product::MySql
        };
        self.sql.product = Some(product);
        product
    }

    /// `AES_ENCRYPT(str, key [, iv [, mode]])` of MariaDB, `AES_ENCRYPT(str,
    /// key [, iv [, kdf_name [, salt [, info | iterations]]]])` of MySQL. The
    /// mode is that of `block_encryption_mode` where the call names none.
    /// Without an initialization vector only ECB encrypts: with another mode
    /// MySQL gives an error, and MariaDB gives NULL. Spark has the functions
    /// too, as `aes_encrypt(expr, key [, mode [, padding ...]])`, and takes GCM
    /// where the call names no mode; Hive has them with two arguments, and
    /// always takes ECB.
    fn aes_of_mysql(&mut self, at: usize, word: &str) -> bool {
        let arguments = self.arguments(at);
        if arguments.len() < 2 {
            return false;
        }
        let function = if word == "aes_encrypt" {
            Function::Encrypt
        } else {
            Function::Decrypt
        };
        let aes = AlgorithmSpec::new(Family::Aes);
        self.end_one_statement(at);
        let mut block = self.sql.block.clone();
        // `aes_encrypt(expr, key, 'GCM')` of Spark. A vector has 16 bytes.
        let named = arguments
            .get(2)
            .and_then(|part| self.first_text(part.clone()))
            .filter(|text| text.len() == 3)
            .and_then(names::mode);
        let mut derives = None;
        if let Some(mode) = named {
            block = Block::To(aes.clone().mode(mode));
        } else if let Some(part) = arguments.get(3) {
            let value = self.value(part.clone(), 0);
            let name = match value {
                Value::Name(name) => name.to_ascii_lowercase(),
                _ => String::new(),
            };
            match name.as_str() {
                "hkdf" => derives = names::parse("HKDF-SHA-512"),
                "pbkdf2_hmac" => derives = names::parse("PBKDF2-HMAC-SHA-512"),
                _ => {
                    block = names::parse(&name)
                        .filter(|spec| spec.mode.is_some())
                        .map_or(Block::Open, Block::To);
                }
            }
        }
        // Only MySQL and MariaDB have `block_encryption_mode`.
        let product = match block {
            Block::NotSet => self.product(),
            Block::To(_) | Block::Open => Product::MySql,
        };
        let (spec, note) = match block {
            _ if product != Product::MySql && arguments.len() > 2 => {
                (aes, Some("the call does not show the mode".to_string()))
            }
            _ if product == Product::Spark => (
                aes.mode(Mode::Gcm),
                Some("Spark encrypts in GCM mode where the call names no mode".to_string()),
            ),
            _ if product == Product::SparkOrHive => (
                aes,
                Some(
                    "the call names no mode: Spark takes GCM then, Hive and MySQL take ECB, and \
                     the file does not say which of them runs it"
                        .to_string(),
                ),
            ),
            Block::To(spec) if arguments.len() > 2 || spec.mode == Some(Mode::Ecb) => (spec, None),
            Block::To(spec) => (
                aes,
                Some(format!(
                    "block_encryption_mode is {} here, and the call gives no initialization vector",
                    spec.name()
                )),
            ),
            _ if arguments.len() == 2 => (
                aes.mode(Mode::Ecb),
                Some(
                    "without an initialization vector MySQL and MariaDB encrypt in ECB mode only"
                        .to_string(),
                ),
            ),
            Block::NotSet => (
                aes,
                Some(
                    "the mode is that of block_encryption_mode, which the file does not set \
                     (aes-128-ecb unless the server has another)"
                        .to_string(),
                ),
            ),
            Block::Open => (aes, Some("the call does not show the mode".to_string())),
        };
        self.add_noted(at, spec, Some(function), word, note);
        if let Some(spec) = derives {
            let repeats = spec.family == Family::Pbkdf2;
            let added = self.add_noted(at, spec, Some(Function::Keyderive), word, None);
            // "The default iteration count is 1000", as a text or a number.
            let rounds = match arguments.get(5) {
                None => Some(1000),
                Some(part) => match self.value(part.clone(), 0) {
                    Value::Number(rounds) => Some(rounds),
                    Value::Name(rounds) => rounds.trim().parse().ok(),
                    _ => None,
                },
            };
            if let Some(rounds) = rounds.filter(|_| added && repeats) {
                self.state_rounds(rounds);
            }
        }
        true
    }

    /// Whether a word with a bracket behind it is a table or a column and no
    /// function: `INSERT password (a)`, `FROM password (NOLOCK)`,
    /// `KEY k (name, password(10))`.
    fn is_no_function(&self, at: usize) -> bool {
        let of_a_table = self
            .before(at)
            .and_then(|before| self.word(before))
            .map(str::to_ascii_lowercase)
            .is_some_and(|word| {
                matches!(
                    word.as_str(),
                    "from" | "insert" | "replace" | "ignore" | "update" | "as" | "column" | "add"
                )
            });
        let is_a_length = self.kind(self.next(at + 2)) == Some(Kind::Number)
            && (at.saturating_sub(MOST_WORDS)..at)
                .rev()
                .take_while(|at| !self.is_sign(*at, ";"))
                .filter_map(|at| self.word(at))
                .any(|word| {
                    ["key", "index", "unique"]
                        .iter()
                        .any(|name| name.eq_ignore_ascii_case(word))
                });
        of_a_table || is_a_length
    }

    /// The plugin in front of a password: `VIA ed25519 USING PASSWORD('x')`.
    fn plugin_before(&self, at: usize) -> Option<String> {
        let using = self
            .before(at)
            .filter(|at| self.is_word(*at, "USING") || self.is_word(*at, "AS"))?;
        let plugin = self.before(using)?;
        let begins = self.before(plugin)?;
        ["VIA", "WITH", "OR"]
            .iter()
            .any(|word| self.is_word(begins, word))
            .then(|| self.text(plugin).to_ascii_lowercase())
    }

    /// `PASSWORD('x')`, with one argument. PASSWORD is also a word of the
    /// language (`SET PASSWORD`) and the name of many columns.
    fn password_of_mysql(&mut self, at: usize) -> bool {
        let arguments = self.arguments(at);
        let [only] = arguments.as_slice() else {
            return false;
        };
        if self.next(only.start) >= only.end {
            return false;
        }
        if let Some(plugin) = self.plugin_before(at) {
            if !self.hash_of_plugin(at, &plugin, "password") {
                let label = format!(
                    "PASSWORD for the plugin {}",
                    said(&plugin).unwrap_or_default()
                );
                let spec = AlgorithmSpec::unknown(label.trim_end());
                self.add_noted(at, spec, Some(Function::Digest), "password", None);
            }
            return true;
        }
        if self.is_no_function(at) {
            return false;
        }
        self.end_one_statement(at);
        if self.sql.old_passwords {
            let spec = AlgorithmSpec::unknown("PASSWORD (MySQL) with old_passwords");
            self.add_noted(at, spec, Some(Function::Digest), "password", None);
            return true;
        }
        self.hash_of_plugin(at, "mysql_native_password", "password")
    }

    /// What an authentication plugin keeps of a password. Whether the plugin
    /// is one that is known here.
    fn hash_of_plugin(&mut self, at: usize, plugin: &str, symbol: &str) -> bool {
        let (spec, function, note) = match plugin {
            "mysql_native_password" => (
                names::parse("SHA-1"),
                Some(Function::Digest),
                "password hash of MySQL and MariaDB (mysql_native_password), based on SHA-1",
            ),
            "mysql_old_password" => (
                Some(AlgorithmSpec::unknown("OLD_PASSWORD (MySQL)")),
                Some(Function::Digest),
                "password hash before MySQL 4.1",
            ),
            "ed25519" => (
                names::parse("Ed25519"),
                None,
                "password of an account of MariaDB (plugin ed25519)",
            ),
            _ => return false,
        };
        if let Some(spec) = spec {
            self.add_noted(at, spec, function, symbol, Some(note.to_string()));
        }
        true
    }

    /// `CREATE USER ... IDENTIFIED WITH mysql_native_password BY 'x'`, and
    /// `IDENTIFIED VIA ed25519 USING 'x' OR mysql_native_password USING 'y'`.
    /// `IDENTIFIED BY PASSWORD '*...'` has a hash, whose length says the plugin:
    /// 16 characters are those of `mysql_old_password`.
    fn account_of_mysql(&mut self, at: usize) -> bool {
        let mut begins = self.next(at + 1);
        let password = self.next(begins + 1);
        if self.is_word(begins, "BY") && self.is_word(password, "PASSWORD") {
            if let Some(hash) = self.plain_text(self.next(password + 1)) {
                let plugin = if hash.len() == 16 {
                    "mysql_old_password"
                } else {
                    "mysql_native_password"
                };
                self.hash_of_plugin(password, plugin, "IDENTIFIED BY PASSWORD");
            }
            return true;
        }
        if !self.is_word(begins, "WITH") && !self.is_word(begins, "VIA") {
            return true;
        }
        for _ in 0..16 {
            let plugin = self.next(begins + 1);
            let name = self.text(plugin).to_ascii_lowercase();
            let mut behind = self.next(plugin + 1);
            let mut by_call = false;
            if ["USING", "AS", "BY"]
                .iter()
                .any(|word| self.is_word(behind, word))
            {
                let value = self.next(behind + 1);
                // The call says what it makes.
                by_call = self.is_word(value, "PASSWORD") && self.is_sign(value + 1, "(");
                behind = match self.closes(value + 1).filter(|_| by_call) {
                    Some(close) => self.next(close + 1),
                    None => self.next(value + 1),
                };
            }
            if !by_call {
                let symbol = format!("IDENTIFIED WITH {name}");
                self.hash_of_plugin(plugin, &name, &symbol);
            }
            if !self.is_word(behind, "OR") {
                break;
            }
            begins = behind;
        }
        true
    }

    /// `ENCRYPT(str [, salt])`: crypt(3) of the system, whose salt says the
    /// kind of the hash. Db2 has another function of this name, so that only
    /// a salt that is one counts.
    fn crypt_of_mysql(&mut self, at: usize) -> bool {
        let arguments = self.arguments(at);
        let first = arguments.first().cloned();
        let is_empty = first.is_none_or(|part| self.next(part.start) >= part.end);
        if is_empty || arguments.len() > 2 || self.is_no_function(at) {
            return false;
        }
        let mut salt = None;
        if let Some(part) = arguments.get(1) {
            let from = self.next(part.start);
            // `CONCAT('$6$', SUBSTRING(SHA(RAND()), -16))`
            if self.is_word(from, "CONCAT") && self.is_sign(from + 1, "(") {
                let begins = self.plain_text(self.next(from + 2));
                salt = begins
                    .filter(|text| text.starts_with('$'))
                    .map(str::to_string);
            } else if let Value::Name(text) = self.value(part.clone(), 0) {
                salt = Some(text);
            }
        }
        let is_plain = |salt: &str| {
            salt.len() == 2
                && salt
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'/'))
        };
        let kind = match salt.as_deref() {
            Some(salt) if salt.starts_with("$1$") => Some("md5crypt"),
            Some(salt) if salt.starts_with("$2") => Some("bcrypt"),
            Some(salt) if salt.starts_with("$5$") => Some("sha256crypt"),
            Some(salt) if salt.starts_with("$6$") => Some("sha512crypt"),
            Some(salt) if is_plain(salt) => Some("descrypt"),
            _ => None,
        };
        let spec = kind
            .and_then(names::parse)
            .unwrap_or_else(|| AlgorithmSpec::unknown(CRYPT_OF_MYSQL));
        self.add_noted(at, spec, Some(Function::Digest), "encrypt", None);
        true
    }

    /// `ENCODE(str, password)`, which "is not considered cryptographically
    /// secure" and has no algorithm in the manual. `encode(x, 'hex')` of
    /// PostgreSQL writes bytes as text.
    fn encode_of_mysql(&mut self, at: usize, word: &str) -> bool {
        let arguments = self.arguments(at);
        let [_, password] = arguments.as_slice() else {
            return false;
        };
        let Value::Name(password) = self.value(password.clone(), 0) else {
            return false;
        };
        let password = password.to_ascii_lowercase();
        if FORMATS.iter().any(|format| password.starts_with(format)) {
            return false;
        }
        let (label, function) = if word == "encode" {
            ("ENCODE (MySQL)", Function::Encrypt)
        } else {
            ("DECODE (MySQL)", Function::Decrypt)
        };
        let note = "the manual names no algorithm and says that it is not secure".to_string();
        let spec = AlgorithmSpec::unknown(label);
        self.add_noted(at, spec, Some(function), word, Some(note));
        true
    }

    // ---- PostgreSQL

    /// `encrypt(data, key, 'aes-cbc/pad:pkcs')`. Other databases have a
    /// function of this name with other arguments: only a text that names a
    /// cipher of pgcrypto counts.
    fn cipher_of_postgres(&mut self, at: usize, place: usize) -> bool {
        let Some(part) = self.arguments(at).get(place).cloned() else {
            return false;
        };
        let Some(text) = self.first_text(part) else {
            return false;
        };
        let text = text.to_ascii_lowercase();
        let name = text.split('/').next().unwrap_or_default().trim();
        let (cipher, mode) = name.split_once('-').unwrap_or((name, "cbc"));
        let Some(cipher) = find(CIPHERS, cipher) else {
            return false;
        };
        let Some(spec) = names::parse(&format!("{cipher}-{mode}")) else {
            return false;
        };
        let symbol = self.text(at).to_string();
        let function = if symbol.to_ascii_lowercase().starts_with("en") {
            Function::Encrypt
        } else {
            Function::Decrypt
        };
        self.add(at, spec, Some(function), symbol, false);
        true
    }

    /// The first token of an argument, where it is a text: `'aes'`,
    /// `'aes'::text`.
    fn first_text(&self, part: Range<usize>) -> Option<&str> {
        self.plain_text(self.next(part.start))
    }

    /// `gen_salt('bf', 8)`: the algorithm of the password hash.
    fn salt_of_postgres(&mut self, at: usize) -> bool {
        let part = self.arguments(at).first().cloned();
        let value = part.map_or(Value::Missing, |part| self.value(part, 0));
        let outcome = match value {
            Value::Name(name) => match find(SALTS, &name).and_then(names::parse) {
                Some(spec) => Outcome::Known(spec),
                None => said(&name).map_or(Outcome::AtRunTime, |label| {
                    Outcome::Known(AlgorithmSpec::unknown(format!("crypt with {label}")))
                }),
            },
            _ => Outcome::AtRunTime,
        };
        let symbol = self.text(at).to_string();
        self.settle(at, outcome, Some(Function::Digest), symbol);
        true
    }

    /// `crypt(password, stored)`: the stored hash says the algorithm. With
    /// `gen_salt()` in it, that call says it.
    fn password_of_postgres(&mut self, at: usize) -> bool {
        let arguments = self.arguments(at);
        let [_, salt] = arguments.as_slice() else {
            return false;
        };
        if salt.clone().any(|at| self.is_word(at, "gen_salt")) {
            return true;
        }
        let symbol = self.text(at).to_string();
        self.settle(at, Outcome::AtRunTime, Some(Function::Digest), symbol);
        true
    }

    /// The OpenPGP functions: "cipher-algo ... Default: aes128", and for a
    /// password "s2k-digest-algo ... Default: sha1" and "s2k-mode ... Default:
    /// 3". When a message is opened, the message says them.
    fn message_of_postgres(&mut self, at: usize, word: &str) -> bool {
        let symbol = self.text(at).to_string();
        if !word.contains("encrypt") {
            self.settle(at, Outcome::AtRunTime, Some(Function::Decrypt), symbol);
            return true;
        }
        let options = match self.arguments(at).get(2) {
            None => Some(String::new()),
            Some(part) => match self.value(part.clone(), 0) {
                Value::Name(options) => Some(options.to_ascii_lowercase()),
                _ => None,
            },
        };
        let Some(options) = options else {
            self.settle(at, Outcome::AtRunTime, Some(Function::Encrypt), symbol);
            return true;
        };
        let option = |wanted: &str| {
            options
                .split(',')
                .filter_map(|option| option.split_once('='))
                .filter(|(name, _)| name.trim() == wanted)
                .map(|(_, value)| value.trim())
                .next_back()
        };
        let cipher = find(CIPHERS_OF_PGP, option("cipher-algo").unwrap_or("aes128"));
        let is_on = |name| option(name).is_some_and(|value| value != "0");
        let note = is_on("disable-mdc")
            .then(|| "disable-mdc is set: changes to the message are not detected".to_string());
        match cipher.and_then(names::parse) {
            Some(spec) => {
                self.add_noted(at, spec, Some(Function::Encrypt), &symbol, note);
            }
            None => self.settle(
                at,
                Outcome::AtRunTime,
                Some(Function::Encrypt),
                symbol.clone(),
            ),
        }
        if !word.starts_with("pgp_sym") {
            return true;
        }
        // Without `sess-key=1` the key from the password encrypts the message.
        let for_the_key = option("s2k-cipher-algo")
            .filter(|_| is_on("sess-key"))
            .and_then(|name| find(CIPHERS_OF_PGP, name))
            .filter(|of_key| cipher != Some(*of_key))
            .and_then(names::parse);
        if let Some(spec) = for_the_key {
            let note = "s2k-cipher-algo: encrypts the key of the message".to_string();
            self.add_noted(at, spec, Some(Function::Encrypt), &symbol, Some(note));
        }
        let mode = match option("s2k-mode").unwrap_or("3") {
            "0" => "simple",
            "1" => "salted",
            "3" => "iterated-salted",
            // The server refuses it.
            _ => return true,
        };
        let count = option("s2k-count").filter(|_| mode == "iterated-salted");
        let note = count
            .and_then(|count| count.parse::<u32>().ok())
            .map(|count| format!("s2k-count {count}"));
        let digest = option("s2k-digest-algo").unwrap_or("sha1");
        let spec = match names::digest(digest) {
            Some(digest) => AlgorithmSpec::new(Family::OpenPgpS2k)
                .set(mode)
                .with_digest(digest),
            None => AlgorithmSpec::unknown(format!("OpenPGP {mode} S2K")),
        };
        self.add_noted(at, spec, Some(Function::Keyderive), &symbol, note);
        true
    }
}
