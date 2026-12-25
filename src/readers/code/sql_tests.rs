//! SQL: the password functions and the modes of MySQL and MariaDB, the
//! OpenPGP functions of PostgreSQL and `HASHBYTES` of SQL Server.

use super::tests::{finds, found, judged, scanned, NOW};
use super::Language;
use crate::model::Severity;
use crate::scan::ScanOptions;

fn all(cases: &[(&str, &[&str])]) {
    for (text, wanted) in cases {
        assert_eq!(finds(Language::Sql, text), *wanted, "{text}");
        // As a file, with the quick look in front.
        let mut sorted = wanted.to_vec();
        sorted.sort_unstable();
        assert_eq!(found("a.sql", text), sorted, "file: {text}");
    }
}

/// The notes of the places of an algorithm.
fn notes(text: &str, name: &str) -> Vec<String> {
    let inv = scanned(&[("a.sql", text)], &ScanOptions::at(NOW));
    let of_name = inv.assets().filter(|asset| asset.name == name);
    of_name
        .flat_map(|asset| &asset.occurrences)
        .filter_map(|place| place.context.clone())
        .map(|note| {
            note.trim_end_matches("call in source code; whether it ever runs is not known")
                .trim_end_matches(": ")
                .to_string()
        })
        .collect()
}

#[test]
fn sha_of_sql_server_is_sha_1() {
    all(&[
        ("SELECT HASHBYTES('SHA', 'hello');", &["SHA-1@1"]),
        ("SET @h = hashbytes(N'sha', @data)", &["SHA-1@1"]),
        ("SELECT HASHBYTES(\n\t'SHA',\n\t@x)", &["SHA-1@1"]),
        ("SET @a = 'SHA';\nSELECT HASHBYTES(@a, x)", &["SHA-1@2"]),
        (
            "SELECT HASHBYTES('SHA1', x), HASHBYTES('SHA2_256', x)",
            &["SHA-1@1", "SHA-256@1"],
        ),
        ("SELECT HASHBYTES('MD2', x)", &["MD2@1"]),
        ("-- SELECT HASHBYTES('SHA', 'hello');", &[]),
        ("/* HASHBYTES('SHA', x) */ SELECT 1", &[]),
        // pgcrypto takes the names of OpenSSL, where it is not said.
        ("SELECT digest(x, 'sha')", &[]),
    ]);
}

#[test]
fn a_password_of_postgres_makes_a_key() {
    let (aes, sha1) = ("AES-128@1", "OpenPGP-S2K-iterated-salted-SHA-1@1");
    all(&[
        ("SELECT pgp_sym_encrypt('x', 'pw')", &[aes, sha1]),
        (
            "SELECT pgp_sym_encrypt('x', 'pw', 's2k-digest-algo=md5');",
            &[aes, "OpenPGP-S2K-iterated-salted-MD5@1"],
        ),
        (
            "SELECT PGP_SYM_ENCRYPT_BYTEA(x, 'pw', 'Cipher-Algo = 3DES, S2K-Digest-Algo = sha1'::text)",
            &["3DES@1", sha1],
        ),
        // Twice: the last one counts.
        (
            "SELECT pgp_sym_encrypt('x', 'pw', 's2k-digest-algo=md5,cipher-algo=3des,cipher-algo=aes256,s2k-digest-algo=sha256')",
            &["AES-256@1", "OpenPGP-S2K-iterated-salted-SHA-256@1"],
        ),
        (
            "SELECT pgp_sym_encrypt('x', 'pw', 's2k-mode=0')",
            &[aes, "OpenPGP-S2K-simple-SHA-1@1"],
        ),
        (
            "SELECT pgp_sym_encrypt('x', 'pw', 's2k-mode=1')",
            &[aes, "OpenPGP-S2K-salted-SHA-1@1"],
        ),
        (
            "SELECT pgp_sym_encrypt('x', 'pw', 'cipher-algo=aes256' || ',s2k-mode=1')",
            &["AES-256@1", "OpenPGP-S2K-salted-SHA-1@1"],
        ),
        // Another cipher for the key of the message, only with a key of its own.
        (
            "SELECT pgp_sym_encrypt('x', 'pw', 'cipher-algo=aes256, sess-key=1, s2k-cipher-algo=3des')",
            &["AES-256@1", "3DES@1", sha1],
        ),
        (
            "SELECT pgp_sym_encrypt('x', 'pw', 'sess-key=0, s2k-cipher-algo=3des')",
            &[aes, sha1],
        ),
        (
            "SELECT pgp_sym_encrypt('x', 'pw', 'sess-key=1, s2k-cipher-algo=aes')",
            &[aes, sha1],
        ),
        // A key and no password.
        ("SELECT pgp_pub_encrypt('x', k, 's2k-mode=0')", &[aes]),
        (
            "SELECT pgp_sym_encrypt('x', 'pw', options)",
            &["Unknown (chosen at run time)@1"],
        ),
        (
            "SELECT pgp_sym_decrypt(x, 'pw')",
            &["Unknown (chosen at run time)@1"],
        ),
        ("-- pgp_sym_encrypt('x', 'pw', 's2k-mode=0')", &[]),
    ]);
    let weak = "SELECT pgp_sym_encrypt('x', 'pw', 's2k-mode=1, s2k-count=2048, disable-mdc=1');\n\
                SELECT pgp_sym_encrypt('x', 'pw', 's2k-count=1024');";
    let inv = scanned(&[("a.sql", weak)], &ScanOptions::at(NOW));
    assert!(
        judged(&inv, "OpenPGP-S2K-salted-SHA-1").contains(&("weak/key-derivation", Severity::High))
    );
    assert_eq!(
        notes(weak, "AES-128"),
        [
            "disable-mdc is set: changes to the message are not detected",
            ""
        ]
    );
    assert_eq!(notes(weak, "OpenPGP-S2K-salted-SHA-1"), [""]);
    assert_eq!(
        notes(weak, "OpenPGP-S2K-iterated-salted-SHA-1"),
        ["s2k-count 1024"]
    );
}

#[test]
fn password_of_mysql_is_a_function_only_with_one_argument() {
    let sha1: &[&str] = &["SHA-1@1"];
    all(&[
        ("SELECT PASSWORD('secret');", sha1),
        ("SET PASSWORD FOR 'a'@'b' = password('x');", sha1),
        ("UPDATE user SET password=PASSWORD(\n'x') WHERE id = 1", sha1),
        ("SELECT OLD_PASSWORD('x')", &["Unknown (OLD_PASSWORD (MySQL))@1"]),
        ("CREATE USER a IDENTIFIED VIA mysql_native_password USING PASSWORD('x')", sha1),
        ("CREATE USER a IDENTIFIED VIA ed25519 USING PASSWORD('x')", &["Ed25519@1"]),
        (
            "CREATE USER a IDENTIFIED VIA ed25519 USING PASSWORD('x')\n  OR mysql_native_password USING PASSWORD('y')",
            &["Ed25519@1", "SHA-1@2"],
        ),
        (
            "CREATE USER a IDENTIFIED VIA parsec USING PASSWORD('x')",
            &["Unknown (PASSWORD for the plugin parsec)@1"],
        ),
        (
            "SET old_passwords = 1;\nSELECT PASSWORD('x');\nSET old_passwords = 0;\nSELECT PASSWORD('x');",
            &["Unknown (PASSWORD (MySQL) with old_passwords)@2", "SHA-1@4"],
        ),
        (
            "SET STATEMENT old_passwords = 1 FOR SELECT PASSWORD('x');\nSELECT PASSWORD('x');",
            &["Unknown (PASSWORD (MySQL) with old_passwords)@1", "SHA-1@2"],
        ),
        // MySQL runs what stands in these comments.
        (
            "/*!40101 SET old_passwords=1 */;\nSELECT PASSWORD('x');",
            &["Unknown (PASSWORD (MySQL) with old_passwords)@2"],
        ),
        ("SELECT /*! PASSWORD('x') */;", sha1),
        // The word of the language, columns and tables.
        ("SET PASSWORD FOR a = 'x'; ALTER ROLE a PASSWORD 'x';", &[]),
        ("ALTER USER a IDENTIFIED BY 'x'", &[]),
        ("CREATE TABLE t (id INT, password VARCHAR(50), KEY k (id, password(10)))", &[]),
        ("INSERT INTO password (a) VALUES (1)", &[]),
        ("INSERT password (a) VALUES (1); SELECT a FROM password (NOLOCK)", &[]),
        ("INSERT INTO t (name, password) VALUES ('md5', 'x')", &[]),
        ("SELECT a.password(x), password(a, b), password()", &[]),
        ("CREATE FUNCTION password(x INT) RETURNS INT RETURN x;\nSELECT password(1)", &[]),
        ("-- PASSWORD('x')\n/* PASSWORD('x') */ SELECT 'PASSWORD(1)'", &[]),
        ("SELECT PASSWORD('x", &[]),
    ]);
    assert_eq!(
        notes("SELECT PASSWORD('x')", "SHA-1"),
        ["password hash of MySQL and MariaDB (mysql_native_password), based on SHA-1"]
    );
}

#[test]
fn accounts_of_mysql_name_their_plugin() {
    all(&[
        (
            "CREATE USER 'a'@'b' IDENTIFIED WITH mysql_native_password BY 'x'",
            &["SHA-1@1"],
        ),
        (
            "ALTER USER a\n  IDENTIFIED WITH 'mysql_native_password'\n  AS '*00'",
            &["SHA-1@2"],
        ),
        (
            "CREATE USER a IDENTIFIED VIA ed25519 USING 'x'\nOR mysql_old_password USING 'y'",
            &["Ed25519@1", "Unknown (OLD_PASSWORD (MySQL))@2"],
        ),
        // The hash itself: its length says which one it is.
        (
            "GRANT ALL ON *.* TO a IDENTIFIED BY\n PASSWORD '*0000000000000000000000000000000000000000'",
            &["SHA-1@2"],
        ),
        (
            "CREATE USER a IDENTIFIED BY PASSWORD '0000000000000000'",
            &["Unknown (OLD_PASSWORD (MySQL))@1"],
        ),
        // A password of Oracle that is this word.
        ("CREATE USER a IDENTIFIED BY password;\nSELECT 'x' FROM dual", &[]),
        ("-- GRANT ALL ON *.* TO a IDENTIFIED BY PASSWORD '*00'", &[]),
        (
            "CREATE USER a IDENTIFIED WITH caching_sha2_password BY 'x'",
            &[],
        ),
        (
            "SELECT * FROM t WHERE plugin = 'mysql_native_password'",
            &[],
        ),
        (
            "-- CREATE USER a IDENTIFIED WITH mysql_native_password BY 'x'",
            &[],
        ),
    ]);
}

#[test]
fn encrypt_and_encode_of_mysql() {
    let unclear = "Unknown (ENCRYPT (crypt() in MySQL))@1";
    all(&[
        ("SELECT ENCRYPT('x', 'ab')", &["descrypt@1"]),
        (
            "SELECT ENCRYPT('x', CONCAT('$6$', SUBSTRING(SHA(RAND()), -16)))",
            &["sha512crypt@1", "SHA-1@1"],
        ),
        ("SELECT ENCRYPT('x', '$1$abc$')", &["md5crypt@1"]),
        ("SELECT ENCRYPT('x'), 1", &[unclear]),
        ("SELECT ENCRYPT(name, salt) FROM t", &[unclear]),
        // Db2 has a password there.
        ("SELECT ENCRYPT('x', 'Pacific')", &[unclear]),
        ("SELECT encrypt(x, k, 'aes-ecb')", &["AES-ECB@1"]),
        ("SELECT encrypt(x, k, kind); SELECT dbo.encrypt(x)", &[]),
        ("SELECT ENCODE('x', 'k')", &["Unknown (ENCODE (MySQL))@1"]),
        ("SELECT DECODE(c, 'k') FROM t", &["Unknown (DECODE (MySQL))@1"]),
        (
            "SELECT encode(md5(x), 'hex'), encode(x, 'base64'), decode(x, 'escape'), encode(x, 'UTF-8')",
            &["MD5@1"],
        ),
        ("SELECT encode(x, format), decode(a, 1, 'x', 'y')", &[]),
        ("-- SELECT ENCRYPT('x', 'ab'), ENCODE('x', 'k')", &[]),
    ]);
}

#[test]
fn a_call_without_a_mode_is_gcm_in_spark_and_ecb_in_mysql() {
    all(&[
        ("SELECT aes_encrypt(x, k)", &["AES-ECB@1"]),
        // Words that only Spark has.
        (
            "CREATE TABLE t USING delta AS SELECT aes_encrypt(x, k)",
            &["AES-GCM@1"],
        ),
        (
            "CREATE OR REPLACE TEMP VIEW v AS\nSELECT aes_decrypt(x, k)",
            &["AES-GCM@2"],
        ),
        (
            "SELECT aes_encrypt(x, secret('scope', 'key'))",
            &["AES-GCM@1"],
        ),
        (
            "SELECT aes_encrypt(x, k);\nSELECT try_aes_decrypt(y, k);",
            &["AES-GCM@1", "AES-GCM@2"],
        ),
        (
            "SET spark.sql.ansi.enabled = true;\nSELECT aes_encrypt(x, k)",
            &["AES-GCM@2"],
        ),
        (
            "-- Databricks notebook source\nSELECT aes_encrypt(x, k)",
            &["AES-GCM@2"],
        ),
        (
            "SELECT aes_encrypt(x, to_binary(k, 'hex'));\nOPTIMIZE t ZORDER BY (a)",
            &["AES-GCM@1"],
        ),
        // The mode that the call names counts, and one it does not show is open.
        ("SELECT try_aes_decrypt(x, k, 'ECB')", &["AES-ECB@1"]),
        (
            "SELECT try_aes_decrypt(x, k, 'cbc', 'PKCS')",
            &["AES-CBC@1"],
        ),
        ("SELECT try_aes_decrypt(x, k, m)", &["AES@1"]),
        // Words that Hive has too: the file does not say which of them runs it.
        ("SELECT base64(aes_encrypt(x, k))", &["AES@1"]),
        ("SELECT aes_encrypt(CAST(x AS STRING), k)", &["AES@1"]),
        (
            "INSERT OVERWRITE TABLE t SELECT aes_encrypt(x, k) FROM s",
            &["AES@1"],
        ),
        // The same words where they are ordinary names.
        (
            "SELECT to_base64(aes_encrypt(x, k)) AS string FROM secret JOIN delta USING (id)",
            &["AES-ECB@1"],
        ),
        (
            "INSERT INTO secret (a, b) SELECT aes_encrypt(x, k), spark.sql FROM temp",
            &["AES-ECB@1"],
        ),
        // `block_encryption_mode` is a word of MySQL, whatever else is there.
        (
            "SET block_encryption_mode = 'aes-256-ecb';\nSELECT base64(AES_ENCRYPT('x', 'k'));",
            &["AES-256-ECB@1", "AES-256-ECB@2"],
        ),
    ]);
    let spark = "CREATE TABLE t USING delta AS SELECT aes_encrypt(x, k)";
    assert_eq!(
        notes(spark, "AES-GCM"),
        ["Spark encrypts in GCM mode where the call names no mode"]
    );
    let both = notes("SELECT base64(aes_encrypt(x, k))", "AES");
    assert!(
        both.iter()
            .any(|note| note.starts_with("the call names no mode: Spark takes GCM then")),
        "{both:?}"
    );
    let inv = scanned(&[("a.sql", spark)], &ScanOptions::at(NOW));
    assert!(!judged(&inv, "AES-GCM")
        .iter()
        .any(|(rule, _)| *rule == "weak/ecb"));
}

#[test]
fn hostile_texts_with_words_of_spark_are_read_in_time() {
    let many = 20_000;
    for text in [
        "SELECT aes_encrypt(x, k);\n".repeat(many),
        format!("SELECT aes_encrypt(x, k), {}", "secret(".repeat(many)),
        format!(
            "SELECT aes_encrypt(x, k), {}'b'{}",
            "secret('a',".repeat(many),
            ")".repeat(many)
        ),
        format!("SELECT aes_encrypt(x, k), {}", "using ".repeat(many)),
        format!(
            "SELECT aes_encrypt(x, k), {}",
            "AS string\n\n\n".repeat(many)
        ),
    ] {
        let start = std::time::Instant::now();
        finds(Language::Sql, &text);
        let head: String = text.chars().take(60).collect();
        assert!(start.elapsed().as_secs() < 5, "{head}");
    }
}

#[test]
fn the_mode_of_mysql_is_said_at_the_call() {
    all(&[
        (
            "SET block_encryption_mode = 'aes-256-cbc';\nSELECT AES_ENCRYPT('x', 'k', 'iv');",
            &["AES-256-CBC@1", "AES-256-CBC@2"],
        ),
        // Twice: the one before the call counts.
        (
            "SET @@session.block_encryption_mode := 'aes-256-ecb';\nSELECT AES_ENCRYPT('x', 'k', 'iv');\n\
             SET @@block_encryption_mode = 'aes-192-cbc';\nSELECT AES_DECRYPT('x', 'k', 'iv');",
            &["AES-256-ECB@1", "AES-256-ECB@2", "AES-192-CBC@3", "AES-192-CBC@4"],
        ),
        (
            "-- SET block_encryption_mode = 'aes-256-cbc';\nSELECT AES_ENCRYPT('x', 'k', iv);",
            &["AES@2"],
        ),
        (
            "SET block_encryption_mode = 'aes-256-cbc';\nSET block_encryption_mode = @old;\nSELECT AES_ENCRYPT('x', 'k', iv);",
            &["AES-256-CBC@1", "AES@3"],
        ),
        (
            "SET GLOBAL block_encryption_mode = 'aes-256-cbc';\nSELECT AES_ENCRYPT('x', 'k', iv);",
            &["AES-256-CBC@1", "AES@2"],
        ),
        (
            "SELECT @@block_encryption_mode = 'aes-256-cbc';\nSELECT AES_ENCRYPT('x', 'k', iv);",
            &["AES@2"],
        ),
        // For one statement of MariaDB, and back.
        (
            "SET block_encryption_mode = 'aes-128-ctr';\n\
             SET STATEMENT max_statement_time=1, block_encryption_mode='aes-256-cbc' FOR\nSELECT AES_ENCRYPT('x', 'k', iv);\n\
             SELECT AES_ENCRYPT('x', 'k', iv);",
            &["AES-128-CTR@1", "AES-256-CBC@2", "AES-256-CBC@3", "AES-128-CTR@4"],
        ),
        (
            "/*!50617 SET block_encryption_mode = \"aes-256-ecb\" */;\nSELECT AES_ENCRYPT('x', 'k', iv);",
            &["AES-256-ECB@1", "AES-256-ECB@2"],
        ),
        // Only ECB works without a vector.
        ("SELECT AES_ENCRYPT('x', 'k')", &["AES-ECB@1"]),
        (
            "SET block_encryption_mode = 'aes-256-cbc';\nSELECT AES_ENCRYPT('x', 'k')",
            &["AES-256-CBC@1", "AES@2"],
        ),
        // The mode in the call, of MariaDB and of Spark.
        (
            "SET block_encryption_mode = 'aes-256-cbc';\nSELECT AES_ENCRYPT('foo', 'bar', '0123456789abcdef', 'aes-256-ecb')",
            &["AES-256-CBC@1", "AES-256-ECB@2"],
        ),
        ("SELECT AES_ENCRYPT('foo', 'bar', iv, @mode)", &["AES@1"]),
        ("SELECT aes_encrypt(x, k, 'GCM')", &["AES-GCM@1"]),
        // A key from a password, of MySQL.
        (
            "SELECT AES_ENCRYPT('t', 'k', '', 'pbkdf2_hmac', 'salt', '2000')",
            &["AES@1", "PBKDF2-SHA-512@1"],
        ),
        (
            "SELECT AES_ENCRYPT('t', 'k', '', 'hkdf', 'salt', 'info')",
            &["AES@1", "HKDF-SHA-512@1"],
        ),
        // Cut off: a call without its end is none, as in every language.
        ("SELECT AES_ENCRYPT('t', 'k'", &[]),
    ]);
    let ecb = scanned(
        &[("a.sql", "SELECT AES_ENCRYPT('x', 'k')")],
        &ScanOptions::at(NOW),
    );
    assert!(judged(&ecb, "AES-ECB")
        .iter()
        .any(|(rule, _)| *rule == "weak/ecb"));
    let rounds = |last: &str| {
        let text = format!("SELECT AES_ENCRYPT('t', 'k', '', 'pbkdf2_hmac', 'salt'{last})");
        notes(&text, "PBKDF2-SHA-512")
    };
    assert_eq!(rounds(", '2000'"), ["2000 iterations"]);
    assert_eq!(rounds(", 3000"), ["3000 iterations"]);
    assert_eq!(rounds(""), ["1000 iterations"]);
    assert_eq!(rounds(", @n"), [""]);
}
