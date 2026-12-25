//! The commands of GnuPG in a script: how a passphrase is hashed, the ciphers
//! and hashes that the user likes best, the keys that are made, and the
//! parameters for an unattended generation.

use std::time::{Duration, Instant};

use super::commands_tests::{all, said, said_of};
use super::tests::{found, judged, scanned, NOW};
use crate::model::Severity;
use crate::scan::ScanOptions;

#[test]
fn how_a_passphrase_is_hashed_by_gpg() {
    let aes = "AES-256@1";
    let simple = "OpenPGP-S2K-simple@1";
    all(&[
        (
            "gpg --batch --symmetric --s2k-mode 0 --cipher-algo AES256 a\n",
            &[aes, simple],
        ),
        (
            "gpg --batch --symmetric --s2k-digest-algo MD5 --cipher-algo AES256 a\n",
            &[aes, "OpenPGP-S2K-iterated-salted-MD5@1"],
        ),
        (
            "gpg --batch --symmetric --s2k-count 1024 --cipher-algo AES256 a\n",
            &[aes, "OpenPGP-S2K-iterated-salted@1 (s2k-count 1024)"],
        ),
        (
            "gpg --s2k-mode 1 --s2k-cipher-algo 3DES -c a\n",
            &["3DES@1", "OpenPGP-S2K-salted@1"],
        ),
        (
            "gpg2 --s2k-mode 3 --s2k-digest-algo SHA512 --s2k-count 65011712 -c a\n",
            &["OpenPGP-S2K-iterated-salted-SHA-512@1 (s2k-count 65011712)"],
        ),
        // The count says something in the mode 3 alone.
        ("gpg --s2k-mode 0 --s2k-count 1024 -c a\n", &[simple]),
        // The names that OpenPGP gives them by number.
        (
            "gpg --s2k-digest-algo H1 --cipher-algo S9 -c a\n",
            &[aes, "OpenPGP-S2K-iterated-salted-MD5@1"],
        ),
        // The last one of a kind counts.
        (
            "gpg --s2k-mode 0 --s2k-mode 3 -c a\n",
            &["OpenPGP-S2K-iterated-salted@1"],
        ),
        (
            "gpg --s2k-digest-algo MD5 --s2k-digest-algo SHA256 -c a\n",
            &["OpenPGP-S2K-iterated-salted-SHA-256@1"],
        ),
        ("gpg --cipher-algo 3DES --cipher-algo AES256 -c a\n", &[aes]),
        // A standard sets back the mode that stands in front of it, and no
        // name of a cipher or a hash.
        (
            "gpg --s2k-mode 0 --cipher-algo AES256 --rfc4880 -c a\n",
            &[aes],
        ),
        ("gpg --s2k-mode 0 --compliance openpgp -c a\n", &[]),
        (
            "gpg --s2k-mode 0 --s2k-digest-algo MD5 --openpgp -c a\n",
            &["OpenPGP-S2K-iterated-salted-MD5@1"],
        ),
        ("gpg --rfc4880 --s2k-mode 0 -c a\n", &[simple]),
        ("gpg --s2k-mode 0 --compliance gnupg -c a\n", &[simple]),
        // Another way to write the number.
        ("gpg --s2k-mode 00 -c a\n", &[simple]),
        ("gpg --s2k-mode 01 -c a\n", &["OpenPGP-S2K-salted@1"]),
        // GnuPG refuses these.
        ("gpg --s2k-mode 2 -c a\n", &[]),
        ("gpg --s2k-mode simple -c a\n", &[]),
        // The other forms of an option.
        (
            "gpg --s2k-mode=0 --cipher-algo=AES256 -c a\n",
            &[aes, simple],
        ),
        ("gpg --s2k-m 0 --ci AES256 --sy a\n", &[aes, simple]),
        ("gpg -co b --s2k-mode 0 a\n", &[simple]),
        // Who opens a file hashes in the way that the file says.
        ("gpg -d --s2k-mode 0 a\n", &[]),
        ("gpg --cipher-algo 3DES -d a\n", &[]),
        ("gpg --verify --digest-algo MD5 a.sig a\n", &[]),
        ("gpg --cipher-algo 3DES \"$@\"\n", &["3DES@1"]),
        // A file and no command: gpg decrypts it, checks it or lists it. Where
        // a command may stand, or no file does, the cipher is said.
        ("gpg --cipher-algo 3DES a.gpg\n", &[]),
        ("gpg --batch -q --digest-algo MD5 -o b a.sig\n", &[]),
        ("gpg --cipher-algo 3DES a.gpg -c\n", &["3DES@1"]),
        ("gpg --cipher-algo 3DES --made-up a\n", &["3DES@1"]),
        ("gpg --cipher-algo 3DES $MODE a\n", &["3DES@1"]),
        ("gpg --cipher-algo 3DES\n", &["3DES@1"]),
        ("gpg --decrypt --s2k-digest-algo MD5 a\n", &[]),
        ("gpg --dec --s2k-digest-algo MD5 a\n", &[]),
        ("gpg --s2k-mode 0 --s2k-cipher-algo 3DES --list-keys\n", &[]),
        ("gpg --s2k-mode 0 --list-secret a\n", &[]),
        ("gpg --s2k-mode 0 --export-secret-keys a\n", &[]),
        // No passphrase is hashed by them for a key or a signature either.
        ("gpg --s2k-mode 0 --s2k-cipher-algo 3DES --sign a\n", &[]),
        ("gpg --s2k-mode 0 -e -r b a\n", &[]),
        (
            "gpg --s2k-count 1024 --quick-gen-key a rsa2048\n",
            &["RSA-2048@1"],
        ),
        ("gpg --s2k-mode 0 --gen-key\n", &[]),
        ("gpg --s2k-mode 1 -s -c a\n", &["OpenPGP-S2K-salted@1"]),
        // The command may stand in the variable.
        ("gpg --s2k-mode 0 \"$@\"\n", &[simple]),
        // A value that only shows at run time.
        ("gpg --s2k-mode \"$1\" -c a\n", &["OpenPGP-S2K@1"]),
        (
            "gpg --s2k-digest-algo $1 -c a\n",
            &["OpenPGP-S2K-iterated-salted@1 (hash open)"],
        ),
        (
            "MODE=0\ngpg --s2k-mode $MODE -c a\n",
            &["OpenPGP-S2K-simple@2"],
        ),
    ]);
}

#[test]
fn options_of_gpg_that_do_not_count() {
    let simple = "OpenPGP-S2K-simple@1";
    all(&[
        ("gpg -c a\n", &[]),
        ("# gpg --s2k-mode 0 -c a\n", &[]),
        ("gpg -c a # --s2k-mode 0\n", &[]),
        ("gpg -c a; echo --s2k-mode 0\n", &[]),
        ("echo 'gpg --s2k-mode 0 -c a'\n", &[]),
        ("cat <<EOF\ngpg --s2k-mode 0 -c a\nEOF\n", &[]),
        // A value that looks like an option.
        ("gpg --output --s2k-mode 0 -c a\n", &[]),
        ("gpg -o --s2k-mode -c a\n", &[]),
        ("gpg --outp --s2k-mode 0 -c a\n", &[]),
        ("gpg --options --s2k-mode 0 -c a\n", &[]),
        ("gpg -c -- --s2k-mode 0\n", &[]),
        // Cut off.
        ("gpg --batch -c --s2k-mode", &[]),
        ("gpg --s2k-mode 0 -c --cipher-algo", &[simple]),
        ("gpg --s2k-mode 0 -c --cipher-algo=\n", &[simple]),
        ("gpg --s2k-mode 0 -c 'a", &[simple]),
        ("gpg --s2k-mode", &[]),
        ("gpg", &[]),
        // No name of a cipher or a hash.
        (
            "gpg --cipher-algo made-up --digest-algo AES --sign a\n",
            &[],
        ),
    ]);
}

#[test]
fn the_ciphers_and_hashes_that_a_user_of_gpg_likes_best() {
    all(&[
        // The first one of the list is taken for a passphrase.
        (
            "gpg --personal-cipher-preferences \"3DES CAST5\" -c a\n",
            &["3DES@1"],
        ),
        ("gpg --personal-cipher-prefs AES256,3DES -c a\n", &["AES-256@1"]),
        (
            "gpg --personal-cipher-preferences 'Z2 S2 S9' -c a\n",
            &["3DES@1"],
        ),
        // For a key that others have made any of them can be taken.
        (
            "gpg --personal-cipher-preferences '3DES CAST5' -e -r b a\n",
            &["3DES@1", "CAST5@1"],
        ),
        // A cipher that stands there twice, also by its number, counts once.
        (
            "gpg --personal-cipher-preferences '3DES 3DES S9 AES256 S2' -e -r b a\n",
            &["3DES@1", "AES-256@1"],
        ),
        // The cipher that is named comes first, wherever it stands.
        (
            "gpg --cipher-algo AES256 --personal-cipher-preferences 3DES --s2k-cipher-algo CAST5 -c a\n",
            &["AES-256@1"],
        ),
        (
            "gpg --personal-cipher-preferences 3DES --s2k-cipher-algo CAST5 -c a\n",
            &["3DES@1"],
        ),
        // The list of hashes is for signatures.
        (
            "gpg --personal-digest-preferences \"SHA1 H1\" --sign a\n",
            &["SHA-1@1", "MD5@1"],
        ),
        ("gpg --personal-digest-preferences SHA1 -c a\n", &[]),
        ("gpg --personal-digest-preferences SHA1 -e -r b a\n", &[]),
        (
            "gpg --digest-algo sha1 --cert-digest-algo=MD5 -s a\n",
            &["SHA-1@1", "MD5@1"],
        ),
        (
            "L='3DES AES'\ngpg --personal-cipher-preferences \"$L\" -c a\n",
            &["3DES@2"],
        ),
        ("gpg --personal-cipher-preferences \"$1\" -c a\n", &[]),
    ]);
}

#[test]
fn keys_that_a_command_of_gpg_makes() {
    let cases: &[(&str, &[&str])] = &[
        ("'A <a@example.test>' rsa1024 sign never", &["RSA-1024@1"]),
        ("'A <a@example.test>' ed25519 sign never", &["Ed25519@1"]),
        ("a dsa1024", &["DSA-1024@1"]),
        ("a RSA2048", &["RSA-2048@1"]),
        ("a rsa", &["RSA@1"]),
        ("a cv25519", &["x25519@1"]),
        ("a ed448", &["Ed448@1"]),
        ("a nistp256", &["ECDSA-P-256@1"]),
        ("a nistp256 encr", &["ECDH-P-256@1"]),
        ("a nistp384/encrypt", &["ECDH-P-384@1"]),
        ("a nistp521/cert,sign -", &["ECDSA-P-521@1"]),
        ("a brainpoolP256r1 default", &["ECDSA-brainpoolP256r1@1"]),
        ("a kyber768", &["Kyber768@1"]),
        ("a ky1024_cv448", &["Kyber1024@1"]),
        // Only the first part, since the command names an algorithm.
        ("a rsa2048/cert+elg1024/encr", &["RSA-2048@1"]),
        // GnuPG makes no key as short as this one, and takes a size of its own.
        ("a rsa512", &["RSA@1"]),
        ("a rsa8192", &["RSA@1"]),
        ("a rsa1030", &["RSA@1"]),
        ("a dsa768", &["DSA-768@1"]),
        ("a dsa1500", &["DSA@1"]),
        // What the program takes then depends on its version.
        ("a", &[]),
        ("a default", &[]),
        ("a - sign", &[]),
        ("a future-default", &[]),
        ("a card", &[]),
        // A key that is there already.
        ("a '&0123' sign", &[]),
        ("a \"$1\"", &["Unknown (chosen at run time)@1"]),
        ("a rsa$1", &["RSA@1"]),
        (
            "a made-up",
            &["Unknown (key algorithm of GnuPG not recognised)@1"],
        ),
        ("", &[]),
        ("'a rsa1024", &[]),
    ];
    for (words, want) in cases {
        for command in ["--quick-generate-key", "--quick-gen-key", "--quick-g"] {
            let text = format!("gpg --batch {command} {words}\n");
            assert_eq!(said(&text), *want, "{text}");
        }
    }
    all(&[
        ("gpg --quick-add-key 0123 elg1024\n", &["ElGamal-1024@1"]),
        ("gpg --quick-add-key 0123 nistp384\n", &["ECDH-P-384@1"]),
        (
            "gpg --quick-addkey 0123 nistp384 sign\n",
            &["ECDSA-P-384@1"],
        ),
        ("gpg --quick-add-key 0123\n", &[]),
        (
            "gpg --quick-gen-key a --homed /b rsa1024\n",
            &["RSA-1024@1"],
        ),
        // The option in front of the command, and behind the words.
        (
            "gpg --quick-gen-key --batch a rsa1024 --yes\n",
            &["RSA-1024@1"],
        ),
        (
            "gpg --default-new-key-algo rsa1024 --quick-gen-key a\n",
            &["RSA-1024@1"],
        ),
        (
            "gpg --default-new-key-algo rsa1024/cert,sign+elg1024/encr --gen-key\n",
            &["RSA-1024@1", "ElGamal-1024@1"],
        ),
        (
            "gpg --default-new-key-algo rsa2048+elg1024 --quick-add-key 0123\n",
            &["ElGamal-1024@1"],
        ),
        // It makes no key.
        ("gpg --default-new-key-algo rsa1024 --sign a\n", &[]),
        ("# gpg --quick-gen-key a rsa1024\n", &[]),
        ("gpg --quick-gen-key a # rsa1024\n", &[]),
        (
            "BITS=1024\ngpg --quick-gen-key a rsa$BITS\n",
            &["RSA-1024@2"],
        ),
        // Without a passphrase.
        (
            "gpg --batch --passphrase '' --quick-gen-key a rsa1024\n",
            &["RSA-1024@1 (the key gets no passphrase)"],
        ),
        (
            "gpg --batch --passphrase --quick-gen-key a rsa1024\n",
            &["RSA-1024@1 (the key gets no passphrase)"],
        ),
        (
            "gpg --batch --passphrase \"$1\" --quick-gen-key a rsa1024\n",
            &["RSA-1024@1"],
        ),
        (
            "gpg --batch --passphrase-fd 0 --quick-gen-key a rsa1024\n",
            &["RSA-1024@1"],
        ),
    ]);
}

#[test]
fn parameters_for_a_key_in_a_here_document() {
    let rsa: &[&str] = &["RSA-1024@2"];
    let head = "gpg --batch --gen-key <<EOF\n";
    all(&[
        (
            "gpg --batch --gen-key <<'EOF'\nKey-Type: RSA\nKey-Length: 1024\nName-Real: A\n%no-protection\n%commit\nEOF\n",
            &["RSA-1024@2 (the key gets no passphrase)"],
        ),
        (
            "gpg --batch --gen-key <<-EOF\n\tKey-Type: RSA\n\tKey-Length: 1024\n\tEOF\n",
            rsa,
        ),
        // The text goes to a file first.
        (
            "cat > p <<EOF\n key-type:rsa  \r\n KEY-LENGTH:\t1024\nEOF\ngpg --batch --gen-key p\n",
            rsa,
        ),
        // Without the end.
        (
            "gpg --batch --gen-key <<EOF\nKey-Type: RSA\nKey-Length: 1024",
            rsa,
        ),
        ("gpg --gen-key <<EOF\nKey-Type: RSA\nKey-Len", &["RSA@2"]),
        // The command is not in this file.
        ("cat <<EOF\nKey-Type: 1\nKey-Length: 1024\nEOF\n", rsa),
        // Inside a script for another shell.
        (
            "ssh a sh <<'END'\ngpg --batch --gen-key <<EOF\nKey-Type: DSA\nKey-Length: 1024\nEOF\nEND\n",
            &["DSA-1024@3"],
        ),
    ]);
    let cases: &[(&str, &[&str])] = &[
        (
            "Key-Type: DSA\nKey-Length: 1024\nSubkey-Type: ELG-E\nSubkey-Length: 1024\n",
            &["DSA-1024@2", "ElGamal-1024@4"],
        ),
        (
            "Key-Type: EDDSA\nKey-Curve: ed25519\nSubkey-Type: ECDH\nSubkey-Curve: cv25519\n",
            &["Ed25519@2", "x25519@4"],
        ),
        (
            "Key-Type: 19\nKey-Curve: NIST P-256\nKey-Usage: sign\nSubkey-Type: 18\nSubkey-Curve: nistp384\n",
            &["ECDSA-P-256@2", "ECDH-P-384@5"],
        ),
        // The subkey comes first, and there are two keys.
        (
            "Key-Type: RSA\nSubkey-Length: 1024\nSubkey-Type: RSA\nKey-Length: 2048\n%commit\nKey-Type: DSA\nKey-Length: 1024\n",
            &["RSA-2048@2", "RSA-1024@4", "DSA-1024@7"],
        ),
        // Comments, and another case of what looks like one.
        (
            "# Key-Type: DSA\nKey-Type: RSA\n# Key-Length: 1024\nKey-Length: 3072\n",
            &["RSA-3072@3"],
        ),
        // `%no-protection` counts for what is not made yet.
        (
            "Key-Type: RSA\n%commit\n%no-protection\nKey-Type: DSA\n",
            &["RSA@2", "DSA@5 (the key gets no passphrase)"],
        ),
        // GnuPG stops at a word that is set twice, and has made what stands in
        // front of it.
        ("Key-Type: RSA\nKey-Length: 1024\nKey-Length: 2048\n", &[]),
        (
            "Key-Type: DSA\n%commit\nKey-Type: RSA\nSubkey-Type: RSA\nSubkey-Type: ELG\nKey-Type: RSA\n",
            &["DSA@2"],
        ),
        ("Key-Type: RSA-S\nKey-Length: 1024\n", &["Unknown (key algorithm of GnuPG not recognised)@2"]),
        // No key is made.
        ("Key-Type: 3\nKey-Length: 1024\n", &[]),
        ("Key-Type: RSA\nKey-Length: 1024\n%dry-run\n", &[]),
        ("Key-Type: RSA\nKey-Grip: 0123\n", &[]),
        ("Key-Type: default\nSubkey-Type: default\n", &[]),
        // The text is for another program.
        ("Key-Type: primary\nName: a\n", &[]),
        ("Subkey-Type: RSA\nSubkey-Length: 1024\n", &[]),
        (
            "Key-Type: made-up\nKey-Length: 5\n",
            &["Unknown (key algorithm of GnuPG not recognised)@2"],
        ),
        ("Key-Type: $1\n", &["Unknown (chosen at run time)@2"]),
        ("Key-Type: RSA\nKey-Length: $1\n", &["RSA@2"]),
        ("Key-Type: RSA\nKey-Length: 512\n", &["RSA@2"]),
    ];
    for (parameters, want) in cases {
        let text = format!("{head}{parameters}EOF\n");
        assert_eq!(said(&text), *want, "{text}");
    }
    // The values of variables, where the shell puts them in.
    all(&[
        (
            "BITS=1024 KIND=RSA\ngpg --gen-key <<EOF\nKey-Type: $KIND\nKey-Length: ${BITS}\nEOF\n",
            &["RSA-1024@3"],
        ),
        (
            "BITS=1024\ngpg --gen-key <<'EOF'\nKey-Type: RSA\nKey-Length: $BITS\nEOF\n",
            &["RSA@3"],
        ),
        // How a script comments a part of itself out.
        (": <<'EOF'\nKey-Type: RSA\nKey-Length: 1024\nEOF\n", &[]),
        ("#gpg --gen-key <<EOF\n#Key-Type: RSA\n#EOF\n", &[]),
    ]);
    // A name in an older set of letters.
    let text = b"gpg --gen-key <<EOF\nKey-Type: RSA\nName-Real: Jos\xe9\nKey-Length: 1024\nEOF\n";
    assert_eq!(said_of(text), rsa);
}

#[test]
fn parameters_for_a_key_in_other_texts_of_a_script() {
    all(&[
        (
            "echo \"Key-Type: RSA\" > p\necho 'Key-Length: 1024' >> p\ngpg --batch --gen-key p\n",
            &["RSA-1024@1"],
        ),
        (
            "printf 'Key-Type: RSA\\nKey-Length: 1024\\n%%no-protection\\n' | gpg --batch --gen-key\n",
            &["RSA-1024@1 (the key gets no passphrase)"],
        ),
        (
            "printf '%s\\n' 'Key-Type: RSA' \"Key-Length: 1024\" | gpg --batch --gen-key\n",
            &["RSA-1024@1"],
        ),
        (
            "P=\"Key-Type: RSA\nKey-Length: 1024\"\necho \"$P\" | gpg --batch --gen-key\n",
            &["RSA-1024@1"],
        ),
        (
            "gpg --batch --gen-key <<< \"Key-Type: DSA\nKey-Length: 1024\"\n",
            &["DSA-1024@1"],
        ),
        // One of the two, and which one only shows at run time.
        (
            "echo 'Key-Type: RSA' > p\nif a; then echo 'Key-Length: 1024' >> p\nelse echo 'Key-Length: 2048' >> p; fi\ngpg --gen-key p\n",
            &["RSA@1"],
        ),
        // No program of GnuPG in the script: it may be a message.
        ("echo \"Key-Type: RSA\"\nmd5sum a\n", &["MD5@2"]),
        // Another text between them.
        (
            "echo 'Key-Type: RSA' > p; echo \"made $USER up\"; echo 'Key-Length: 1024' >> p; gpg --gen-key p\n",
            &["RSA-1024@1"],
        ),
    ]);
    // The word behind three of them is a text, and no end of one.
    let text = "cat <<< a\nopenssl md5 b\na\n";
    assert_eq!(said(text), ["MD5@2"]);
}

#[test]
fn what_gpg_is_told_leads_to_a_finding() {
    let judge = |text: &str, name: &str| {
        let text = format!("#!/bin/sh\n{text}\n");
        judged(&scanned(&[("a.sh", text)], &ScanOptions::at(NOW)), name)
    };
    let high = Severity::High;
    let once = judge("gpg --s2k-mode 0 -c a", "OpenPGP-S2K-simple");
    assert_eq!(once, [("weak/key-derivation", high)]);
    let once = judge("gpg --s2k-mode 1 -c a", "OpenPGP-S2K-salted");
    assert_eq!(once, [("weak/key-derivation", high)]);
    let md5 = "OpenPGP-S2K-iterated-salted-MD5";
    assert_eq!(
        judge("gpg --s2k-digest-algo MD5 -c a", md5),
        [("weak/broken-hash", Severity::Medium)]
    );
    // The count is no number of rounds.
    let count = "gpg --s2k-count 1024 -c a";
    assert_eq!(judge(count, "OpenPGP-S2K-iterated-salted"), []);
    let short = judge("gpg --quick-gen-key a rsa1024", "RSA-1024");
    assert!(short.contains(&("weak/key-size", high)), "{short:?}");
    let short = judge(
        "gpg --gen-key <<E\nKey-Type: DSA\nKey-Length: 1024\nE",
        "DSA-1024",
    );
    assert!(short.contains(&("weak/key-size", high)), "{short:?}");
}

#[test]
fn commands_of_gpg_inside_other_files() {
    let keys = "Key-Type: RSA\nKey-Length: 1024\n";
    for (name, text, want) in [
        (
            "Dockerfile",
            format!("FROM a\nRUN gpg --batch --gen-key <<EOF\n{keys}Name-Real: O'Neil\nEOF\nRUN md5sum a\n"),
            vec!["RSA-1024@3", "MD5@7"],
        ),
        (
            "Dockerfile",
            format!("FROM a\nCOPY <<-\"EOF\" /p\n{keys}EOF\nRUN gpg --batch --gen-key /p\n"),
            vec!["RSA-1024@3"],
        ),
        (
            "Dockerfile",
            format!("FROM a\nRUN <<EOF\ngpg --batch --gen-key <<KEY\n{keys}KEY\nEOF\n"),
            vec!["RSA-1024@4"],
        ),
        (
            "Dockerfile",
            "FROM a\nRUN printf \"Key-Type: RSA\\n\\\nKey-Length: 1024\\n\" > p \\\n && gpg --gen-key p\n"
                .to_string(),
            vec!["RSA-1024@2"],
        ),
        (
            "Makefile",
            "a:\n\tgpg --batch --s2k-mode 0 --cipher-algo 3DES -c a\n".to_string(),
            vec!["3DES@2", "OpenPGP-S2K-simple@2"],
        ),
        (
            ".gitlab-ci.yml",
            "a:\n  script:\n    - |\n      gpg --batch --gen-key <<EOF\n      Key-Type: RSA\n      Key-Length: 1024\n      EOF\n"
                .to_string(),
            vec!["RSA-1024@5"],
        ),
    ] {
        let mut have = found(name, &text);
        let mut want: Vec<_> = want.into_iter().map(str::to_string).collect();
        have.sort();
        want.sort();
        assert_eq!(have, want, "{name}: {text}");
    }
}

#[test]
fn no_secret_of_gpg_reaches_an_output() {
    let secret = "zqx7made9up";
    let text = format!(
        "#!/bin/sh\nWORD={secret}\n\
         gpg --batch --passphrase {secret} --s2k-mode 0 -c a\n\
         gpg --batch --passphrase={secret} --quick-gen-key {secret} rsa1024\n\
         gpg --batch --quick-gen-key a {secret}\n\
         gpg --batch --quick-gen-key a \"$WORD\"\n\
         gpg --s2k-digest-algo {secret} --cipher-algo {secret} -c a\n\
         gpg --default-new-key-algo {secret} --gen-key\n\
         gpg --batch --gen-key <<EOF\n\
         Key-Type: RSA\n\
         Key-Length: {secret}\n\
         Name-Real: {secret}\n\
         Passphrase: {secret}\n\
         %commit\n\
         Key-Type: $WORD\n\
         Key-Length: 9\n\
         EOF\n"
    );
    let inv = scanned(&[("a.sh", &text)], &ScanOptions::at(NOW));
    let shown = format!("{inv:?}").to_ascii_lowercase();
    // Two ways of hashing, RSA with a size and without, and a key of a kind
    // that is not known.
    assert_eq!(inv.assets().count(), 5, "{shown}");
    assert!(!shown.contains(secret), "{shown}");
}

#[test]
fn hostile_texts_for_gpg_are_read_in_time() {
    let many = 20_000;
    for text in [
        "gpg --gen-key <<A\nKey-Type: RSA\n".repeat(many),
        format!("gpg --gen-key <<A\n{}A\n", "Key-Type: RSA\n".repeat(many)),
        format!(
            "gpg --gen-key <<A\nKey-Type: RSA{}\nA\n",
            "\\n".repeat(many)
        ),
        format!("gpg --gen-key <<A\nKey-Type: {}\nA\n", "$A".repeat(many)),
        format!("A=x\n{}", "echo \"Key-Type: $A$A$A\"; gpg\n".repeat(many)),
        format!("gpg <<A <<B\nKey-Type: a\n{}", "key-type:\n".repeat(many)),
        format!("gpg {}", "--s2k-mode 0 ".repeat(many)),
        format!("gpg --quick-gen-key a rsa{}\n", "1".repeat(many)),
        format!("gpg -{}\n", "c".repeat(many)),
        format!(
            "gpg --personal-cipher-preferences '{}'\n",
            "S2 ".repeat(many)
        ),
        format!("KEY='Key-Type: RSA\n{}", "\"'".repeat(many)),
    ] {
        let start = Instant::now();
        said(&text);
        let head: String = text.chars().take(60).collect();
        assert!(start.elapsed() < Duration::from_secs(5), "{head}");
    }
}
