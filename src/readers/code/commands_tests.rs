//! The commands of `openssl` in a script: the options that name an algorithm,
//! how a key comes out of a passphrase, and the values that a script gives its
//! variables.

use std::time::{Duration, Instant};

use super::split::split;
use super::tests::{judged, scanned, NOW};
use super::{Code, Language};
use crate::model::Severity;
use crate::scan::ScanOptions;

/// The calls of a script as `algorithm@line`, in the order of the reader, with
/// what each one says about its work in brackets behind it.
pub(super) fn said(text: &str) -> Vec<String> {
    said_of(text.as_bytes())
}

/// The same for the bytes of a script.
pub(super) fn said_of(data: &[u8]) -> Vec<String> {
    let mut code = Code::new(Language::Shell, data, split(Language::Shell, data));
    code.look();
    code.finds
        .iter()
        .map(|find| {
            let open = find.hash_is_open.then_some("hash open");
            let notes: Vec<&str> = find.note.as_deref().into_iter().chain(open).collect();
            let mut said = format!("{}@{}", find.spec.name(), find.line);
            if !notes.is_empty() {
                said.push_str(&format!(" ({})", notes.join(", ")));
            }
            said
        })
        .collect()
}

/// Each script with what is said of it.
pub(super) fn all(cases: &[(&str, &[&str])]) {
    let wrong: Vec<_> = cases
        .iter()
        .map(|(text, want)| (text, want, said(text)))
        .filter(|(_, want, have)| have != *want)
        .collect();
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn a_key_of_openssl_enc_with_its_hash_and_rounds() {
    let aes = "AES-256-CBC@1";
    all(&[
        (
            "openssl enc -aes-256-cbc -pbkdf2 -iter 500 -md sha256 -in a -out b\n",
            &["PBKDF2-SHA-256@1 (500 iterations)", aes],
        ),
        // Both options came after SHA-256 had become the hash that is taken
        // without `-md`.
        (
            "openssl enc -aes-256-cbc -pbkdf2 -iter 100 -in a -out b\n",
            &["PBKDF2-SHA-256@1 (100 iterations)", aes],
        ),
        (
            "openssl enc -aes-256-cbc -iter 100 -in a -out b\n",
            &["PBKDF2-SHA-256@1 (100 iterations)", aes],
        ),
        (
            "openssl enc -aes-256-cbc -pbkdf2 -in a -out b\n",
            &["PBKDF2-SHA-256@1 (10000 iterations by default)", aes],
        ),
        (
            "openssl enc -d -md md5 -iter 1 -aes-256-cbc -in a\n",
            &["PBKDF2-MD5@1 (1 iteration)", aes],
        ),
        // Without them the hash hangs on the version, and is said when it is
        // named.
        ("openssl enc -aes-256-cbc -salt -in a -out b\n", &[aes]),
        ("openssl enc -aes-256-cbc -md md5 -in a\n", &["MD5@1", aes]),
        // One dash or two, and an equal sign.
        (
            "openssl enc --aes-256-cbc --pbkdf2 --iter 600000 --md sha512 -in x\n",
            &["PBKDF2-SHA-512@1 (600000 iterations)", aes],
        ),
        (
            "openssl enc -aes-256-cbc -pbkdf2 --iter=100 -md=sha1 -in x\n",
            &["PBKDF2-SHA-1@1 (100 iterations)", aes],
        ),
        ("openssl enc -AES-256-CBC -in x\n", &[aes]),
        // The cipher in the place of the command.
        (
            "openssl aes-256-cbc -pbkdf2 -iter 200 -salt -in a -out b\n",
            &["PBKDF2-SHA-256@1 (200 iterations)", aes],
        ),
        (
            "openssl des3 -md md5 -in a -out b\n",
            &["MD5@1", "3DES-CBC@1"],
        ),
        ("openssl rc4 -in a -out b\n", &["RC4@1"]),
    ]);
}

#[test]
fn options_of_openssl_enc_that_are_given_twice_or_do_nothing() {
    let aes = "AES-256-CBC@1";
    all(&[
        // The last one counts.
        (
            "openssl enc -aes-256-cbc -iter 100 -iter 600000 -md md5 -md sha512 -in a\n",
            &["PBKDF2-SHA-512@1 (600000 iterations)", aes],
        ),
        ("openssl aes-256-cbc -des3 -in a\n", &["3DES-CBC@1"]),
        // strtol(3) with base 0.
        (
            "openssl enc -aes-256-cbc -iter 0x64 -in a\n",
            &["PBKDF2-SHA-256@1 (100 iterations)", aes],
        ),
        (
            "openssl enc -aes-256-cbc -iter 0144 -in a\n",
            &["PBKDF2-SHA-256@1 (100 iterations)", aes],
        ),
        // No number that the program takes, or none at all.
        (
            "openssl enc -aes-256-cbc -iter 10k -in a\n",
            &["PBKDF2-SHA-256@1", aes],
        ),
        (
            "openssl enc -aes-256-cbc -pbkdf2 -iter",
            &["PBKDF2-SHA-256@1", aes],
        ),
        (
            "openssl enc -aes-256-cbc -pbkdf2 -iter 0\n",
            &["PBKDF2-SHA-256@1", aes],
        ),
        // A key that is given as it is: no derivation. With a password too
        // the initial value comes from it.
        (
            "openssl enc -aes-256-cbc -K 00 -iv 00 -pbkdf2 -md md5\n",
            &[aes],
        ),
        (
            "openssl enc -aes-256-cbc -K 00 -k made-up -iter 9\n",
            &["PBKDF2-SHA-256@1 (9 iterations)", aes],
        ),
        // Base64 without a cipher has no key.
        ("openssl enc -base64 -md md5 -in a\n", &[]),
        ("openssl enc -a -pbkdf2 -in a\n", &[]),
        // A value that looks like an option.
        ("openssl enc -aes-256-cbc -k -pbkdf2 -in a\n", &[aes]),
        ("openssl enc -aes-256-cbc -in -iter -out -des3\n", &[aes]),
        // In a comment, and behind the command.
        ("# openssl enc -aes-256-cbc -pbkdf2 -iter 1\n", &[]),
        ("openssl enc -aes-256-cbc -in a # -pbkdf2 -iter 1\n", &[aes]),
        ("openssl enc -aes-256-cbc -in a; echo -iter 1\n", &[aes]),
        ("echo 'openssl enc -aes-256-cbc -iter 1'\n", &[]),
        ("openssl no-md5\nopenssl list -digest-algorithms\n", &[]),
    ]);
}

#[test]
fn words_of_a_command_behind_a_value_from_another_command_or_a_file() {
    let mut wrong = Vec::new();
    for middle in [
        "-pass \"pass:$(cat made-up)\"",
        "-pass pass:$(cat made-up)",
        "-k `cat made-up`",
        "-k \"`cat made-up`\"",
        "-pass \"pass:`cat made-up`\"",
        "-k \"`cat $(ls | head -1)`\"",
        "-k \"$(tr -d '\\n' < made-up | cut -c1-8)\"",
        "-in \"$(dirname \"$(pwd)\")/a\"",
        "-out \"$2\"",
        "<a >b",
        "< a >> b 2>/dev/null",
        "2>&1 >b",
        "&>b",
        "&>>b",
        "<(openssl version)",
        "-in <(cat a) 2>/dev/null",
        "-in <(cat <(cat a; date) $((4 * 2)))",
        "<<<\"$TEXT\"",
        "-saltlen $((4 * 2))",
        "-saltlen \"$((4 * 2))\"",
        "\\\n  -salt",
    ] {
        let text = format!("openssl enc -aes-256-cbc {middle} -pbkdf2 -iter 100\n");
        let have = said(&text);
        if have != ["PBKDF2-SHA-256@1 (100 iterations)", "AES-256-CBC@1"] {
            wrong.push((text, have));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    // The command inside the value is read too, and gets no word of the one
    // around it.
    all(&[
        (
            "openssl enc -des3 -k `openssl dgst -md5 a` -iter 9\n",
            &["PBKDF2-SHA-256@1 (9 iterations)", "3DES-CBC@1", "MD5@1"],
        ),
        ("x=`openssl enc -des3 -k a` -iter 9\n", &["3DES-CBC@1"]),
        ("openssl enc -des3 -k `", &["3DES-CBC@1"]),
        (
            "openssl enc -des3 -k \"$(openssl dgst -md5 a)\" -iter 9\n",
            &["PBKDF2-SHA-256@1 (9 iterations)", "3DES-CBC@1", "MD5@1"],
        ),
        ("x=$(openssl enc -des3 -k a) -iter 9\n", &["3DES-CBC@1"]),
        ("cat a | openssl enc -des3 | tee -iter 9\n", &["3DES-CBC@1"]),
        ("(openssl enc -des3 -in a) -iter 9\n", &["3DES-CBC@1"]),
        ("openssl enc -des3 -in a 2", &["3DES-CBC@1"]),
        ("openssl enc -des3 -k \"$(", &["3DES-CBC@1"]),
        ("openssl enc -des3 >", &["3DES-CBC@1"]),
    ]);
}

#[test]
fn a_variable_with_one_value_in_the_script() {
    let aes = "AES-256-CBC@9";
    let with = |before: &str, options: &str| {
        let blank = "\n".repeat(8 - before.matches('\n').count());
        said(&format!(
            "{before}{blank}openssl enc -aes-256-cbc {options} -in a\n"
        ))
    };
    let mut wrong = Vec::new();
    for (before, value) in [
        ("ROUNDS=300", "$ROUNDS"),
        ("ROUNDS=300", "\"$ROUNDS\""),
        ("ROUNDS=300", "${ROUNDS}"),
        ("ROUNDS='300'", "\"${ROUNDS}\""),
        ("ROUNDS=\"300\"; other=1", "$ROUNDS"),
        ("export ROUNDS=300", "$ROUNDS"),
        ("readonly -- ROUNDS=300 A=1", "$ROUNDS"),
        ("f() { local -i ROUNDS=300; }", "$ROUNDS"),
        ("if true; then ROUNDS=300; fi", "$ROUNDS"),
        ("test -f a && ROUNDS=300", "$ROUNDS"),
        ("ROUNDS=300\nROUNDS=\"300\"", "$ROUNDS"),
        ("ONE=300\nTWO=$ONE\nROUNDS=\"${TWO}\"", "$ROUNDS"),
        ("ROUNDS=$ONE\nONE=300", "$ROUNDS"),
        ("ROUNDS=300 # not 5", "$ROUNDS"),
        ("ROUNDS=300 made=up", "$ROUNDS"),
        ("PART=3", "${PART}00"),
        // What stands in for it counts only where there is no value.
        ("ROUNDS=300", "${ROUNDS:-5}"),
        ("ROUNDS=300", "\"${ROUNDS-5}\""),
        ("ROUNDS=300", "${ROUNDS:-${OTHER:-5}}"),
        // A calculation that has a number alone.
        ("let ROUNDS=300", "$ROUNDS"),
        ("((ROUNDS=300))", "$ROUNDS"),
        (
            "ROUNDS=300\nif ((ROUNDS == 5)) || [ $ROUNDS = 5 ]; then",
            "$ROUNDS",
        ),
        // For the command behind it alone, which is another program.
        ("ROUNDS=300\nROUNDS=5 ./other", "$ROUNDS"),
    ] {
        let have = with(before, &format!("-iter {value}"));
        if have != ["PBKDF2-SHA-256@9 (300 iterations)", aes] {
            wrong.push((before, value, have));
        }
    }
    for (before, value) in [
        ("", "$ROUNDS"),
        ("ROUNDS=300\nROUNDS=500", "$ROUNDS"),
        ("ROUNDS=300\nif true; then ROUNDS=9; fi", "$ROUNDS"),
        ("ROUNDS=300\nread -r ROUNDS", "$ROUNDS"),
        ("ROUNDS=300\nfor ROUNDS in 1 2; do", "$ROUNDS"),
        ("ROUNDS=300\nwhile getopts i: ROUNDS; do", "$ROUNDS"),
        ("ROUNDS=300\nprintf -v ROUNDS '%s' 5", "$ROUNDS"),
        ("ROUNDS=300\nunset ROUNDS", "$ROUNDS"),
        ("ROUNDS=300\nROUNDS+=0", "$ROUNDS"),
        ("ROUNDS=$1", "$ROUNDS"),
        ("ROUNDS=${1:-300}", "$ROUNDS"),
        ("ROUNDS=\"${ROUNDS:-300}\"", "$ROUNDS"),
        ("ROUNDS=$(cat a)", "$ROUNDS"),
        ("ROUNDS=`cat a`", "$ROUNDS"),
        ("ROUNDS=$OTHER", "$ROUNDS"),
        ("ROUNDS=$ROUNDS", "$ROUNDS"),
        ("A=$B\nB=$A", "$A"),
        // Only for the command behind it.
        ("ROUNDS=300 made-up", "$ROUNDS"),
        ("# ROUNDS=300", "$ROUNDS"),
        ("echo ROUNDS=300", "$ROUNDS"),
        ("ROUNDS=300", "'$ROUNDS'"),
        ("ROUNDS=300", "\\$ROUNDS"),
        ("ROUNDS=(300 1)", "${#ROUNDS}"),
        ("ROUNDS=", "${ROUNDS:-5}"),
        // The caller may have set it.
        ("[ -z \"$ROUNDS\" ] && ROUNDS=300", "$ROUNDS"),
        ("[[ -n ${ROUNDS} ]] || ROUNDS=300", "$ROUNDS"),
        ("if test \"x$ROUNDS\" = x; then ROUNDS=300; fi", "$ROUNDS"),
        ("case \"$ROUNDS\" in \"\") ROUNDS=300;; esac", "$ROUNDS"),
        ("((ROUNDS)) || ROUNDS=300", "$ROUNDS"),
        (": \"${ROUNDS:=300}\"", "$ROUNDS"),
        ("ROUNDS=300\n: ${ROUNDS:=5}", "$ROUNDS"),
        // A calculation that would have to be worked out.
        ("ROUNDS=300\n((ROUNDS++))", "$ROUNDS"),
        ("ROUNDS=300\n((ROUNDS *= 2))", "$ROUNDS"),
        ("ROUNDS=300\n(( i = 1, ROUNDS = 5 ))", "$ROUNDS"),
        ("ROUNDS=300\nlet ROUNDS+=5", "$ROUNDS"),
        ("ROUNDS=300\nlet \"ROUNDS = ROUNDS * 2\"", "$ROUNDS"),
        ("ROUNDS=300\nROUNDS=$((ROUNDS * 2))", "$ROUNDS"),
        // A function of the script, and what the script reads in, get the
        // value in front of them too.
        ("work() { :; }\nROUNDS=300\nROUNDS=5 work", "$ROUNDS"),
        (
            "function work {\n:; }\nROUNDS=300; ROUNDS=5 work",
            "$ROUNDS",
        ),
        ("ROUNDS=300\nROUNDS=5 . ./other", "$ROUNDS"),
        // A command inside a word does not end the one around it.
        ("ROUNDS=300 DAY=$(date) ./other", "$ROUNDS"),
    ] {
        let have = with(before, &format!("-iter {value}"));
        if have != ["PBKDF2-SHA-256@9", aes] {
            wrong.push((before, value, have));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    // A hash that stays open is said to be.
    assert_eq!(
        with("HASH=$1", "-pbkdf2 -md $HASH -iter 9"),
        ["PBKDF2@9 (9 iterations, hash open)", aes]
    );
    assert_eq!(
        with("HASH=sha512", "-pbkdf2 -md \"$HASH\" -iter 9"),
        ["PBKDF2-SHA-512@9 (9 iterations)", aes]
    );
}

#[test]
fn options_and_ciphers_that_stand_in_a_variable() {
    let mut wrong = Vec::new();
    for (before, options) in [
        ("OPTS='-aes-256-cbc -pbkdf2 -iter 100'", "$OPTS"),
        (
            "OPTS=\"-aes-256-cbc -pbkdf2 -iter 100\"",
            "-e ${OPTS} -salt",
        ),
        ("OPTS=(-aes-256-cbc -pbkdf2 -iter 100)", "\"${OPTS[@]}\""),
        ("OPTS=(-aes-256-cbc \"-pbkdf2\" -iter 100)", "${OPTS[*]}"),
        (
            "declare -a OPTS=(-aes-256-cbc -pbkdf2 -iter 100)",
            "\"${OPTS[@]}\"",
        ),
        ("CIPHER=aes-256-cbc", "-$CIPHER -iter 100"),
        ("CIPHER=aes-256-cbc", "\"-${CIPHER}\" -iter 100"),
        ("MODE=cbc", "-aes-256-$MODE -iter 100"),
        ("CIPHER=-aes-256-cbc", "$CIPHER -iter 100"),
    ] {
        let text = format!("{before}\nopenssl enc {options} -in a\n");
        let have = said(&text);
        if have != ["PBKDF2-SHA-256@2 (100 iterations)", "AES-256-CBC@2"] {
            wrong.push((text, have));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    all(&[
        ("HASH=md5\nopenssl dgst -$HASH a\n", &["MD5@2"]),
        ("HASH=md5\nopenssl $HASH a\n", &["MD5@2"]),
        ("BITS=1024\nopenssl genrsa -out k $BITS\n", &["RSA-1024@2"]),
        // The name of the program, and the first words behind it.
        ("SSL=\"openssl dgst\"\n$SSL -md5 a\n", &["MD5@2"]),
        ("SSL=\"openssl dgst\"\n\"$SSL\" -md5 a\n", &[]),
        // A cipher that stays open is said to be, and what stands beside it is
        // read.
        (
            "openssl enc \"-$1\" -pbkdf2 -iter 9 -in a\n",
            &[
                "PBKDF2-SHA-256@1 (9 iterations)",
                "Unknown (chosen at run time)@1",
            ],
        ),
        ("openssl enc $OPTS -md md5 -in a\n", &["MD5@1"]),
        (
            "OPTS=(-in a)\nOPTS+=(-des3)\nopenssl enc \"${OPTS[@]}\"\n",
            &[],
        ),
    ]);
}

#[test]
fn the_words_of_a_list_are_no_commands() {
    all(&[
        ("NAMES=(md5 sha1)\n", &[]),
        ("NAMES+=(md5)\ndeclare -a MORE=(sha1sum)\n", &[]),
        (
            "NAMES=(\n  md5sum # one\n  sha1sum\n)\nopenssl dgst -sha256 a\n",
            &["SHA-256@5"],
        ),
        // What another command gives a list is one.
        ("NAMES=($(openssl dgst -md5 a) sha1sum)\n", &["MD5@1"]),
        (
            "NAMES=(\n$(openssl dgst -md5 a)\nsha1sum\n)\nsha224sum a\n",
            &["MD5@2", "SHA-224@5"],
        ),
        // The list has no end.
        ("NAMES=(md5sum", &[]),
        ("(md5sum a)\n", &["MD5@1"]),
    ]);
}

#[test]
fn a_code_under_a_key_is_no_plain_hash() {
    all(&[
        (
            "openssl dgst -sha1 -mac HMAC -macopt key:made-up a\n",
            &["HMAC-SHA-1@1"],
        ),
        (
            "openssl dgst -mac hmac -macopt hexkey:00 -md5 a\n",
            &["HMAC-MD5@1"],
        ),
        (
            "openssl dgst -hmac made-up -SHA256 a\n",
            &["HMAC-SHA-256@1"],
        ),
        ("openssl md5 -hmac made-up a\n", &["HMAC-MD5@1"]),
        ("openssl dgst -hmac made-up a\n", &["HMAC@1"]),
        (
            "openssl dgst -$1 -hmac made-up a\n",
            &["HMAC@1 (hash open)"],
        ),
        (
            "openssl dgst -mac CMAC -macopt cipher:aes-128-cbc -macopt hexkey:00 a\n",
            &["CMAC-AES-128@1"],
        ),
        (
            "openssl dgst -mac poly1305 -macopt hexkey:00 a\n",
            &["Poly1305@1"],
        ),
        // A plain hash, as before.
        ("openssl dgst -sha1 a\n", &["SHA-1@1"]),
        ("openssl sha1 a\n", &["SHA-1@1"]),
        ("openssl SHA1 a\n", &["SHA-1@1"]),
        ("openssl dgst --md5 a\n", &["MD5@1"]),
        ("openssl dgst -sha1 -out -hmac a\n", &["SHA-1@1"]),
        // `openssl mac`: the name of the function is the last word.
        (
            "openssl mac -digest SHA1 -macopt key:made-up -in a HMAC\n",
            &["HMAC-SHA-1@1"],
        ),
        (
            "openssl mac -cipher DES-EDE3-CBC -macopt hexkey:00 -in a CMAC\n",
            &["CMAC-3DES@1"],
        ),
        (
            "openssl mac -macopt digest:MD5 -macopt digest:SHA256 -in a hmac\n",
            &["HMAC-MD5@1"],
        ),
        (
            "openssl mac -cipher AES-128-GCM -macopt hexkey:00 GMAC\n",
            &["AES-128-GMAC@1"],
        ),
        (
            "openssl mac -macopt hexkey:00 -in a SIPHASH\n",
            &["SipHash@1"],
        ),
        (
            "openssl mac -macopt hexkey:00 -in a KMAC-128\n",
            &["Unknown (KMAC128)@1"],
        ),
        ("openssl mac -digest \"$1\" HMAC\n", &["HMAC@1 (hash open)"]),
        (
            "openssl mac -digest SHA1 \"$1\"\n",
            &["Unknown (chosen at run time)@1"],
        ),
        ("openssl mac -digest SHA1", &[]),
    ]);
}

#[test]
fn functions_of_openssl_kdf() {
    let start = "openssl kdf -keylen 32 -kdfopt pass:made-up -kdfopt salt:a";
    let mut wrong = Vec::new();
    for (options, want) in [
        (
            "-kdfopt digest:SHA256 -kdfopt iter:100 PBKDF2",
            &["PBKDF2-SHA-256@1 (100 iterations)"] as &[&str],
        ),
        // What it does when it is told nothing else.
        ("PBKDF2", &["PBKDF2-SHA-1@1 (2048 iterations by default)"]),
        // The first value counts.
        (
            "-digest MD5 -kdfopt digest:SHA1 -kdfopt iter:5 -kdfopt iter:9 pbkdf2",
            &["PBKDF2-MD5@1 (5 iterations)"],
        ),
        (
            "-kdfopt digest:$1 -kdfopt iter:$2 PBKDF2",
            &["PBKDF2@1 (hash open)"],
        ),
        ("-kdfopt digest:MD5 -kdfopt info:z HKDF", &["HKDF-MD5@1"]),
        (
            "-digest SHA2-256 -kdfopt mode:EXTRACT_ONLY TLS13-KDF",
            &["HKDF-SHA-256@1"],
        ),
        (
            "-kdfopt n:1024 -kdfopt r:8 -kdfopt p:1 SCRYPT",
            &["scrypt@1 (N 1024, r 8, p 1)"],
        ),
        (
            "-kdfopt iter:1 -kdfopt memcost:64 -kdfopt lanes:1 ARGON2ID",
            &["Argon2id@1 (memory in KiB 64, passes 1, lanes 1)"],
        ),
        (
            "-kdfopt digest:SHA1 -kdfopt id:3 -kdfopt iter:1 PKCS12KDF",
            &["PKCS12-KDF-SHA-1@1 (1 iteration)"],
        ),
        // The tables have no entry for these: what they rest on is said.
        (
            "-kdfopt digest:MD5-SHA1 -kdfopt seed:a TLS1-PRF",
            &["MD5@1", "SHA-1@1"],
        ),
        ("-kdfopt digest:SHA1 SSKDF", &["SHA-1@1"]),
        (
            "-kdfopt mac:HMAC -kdfopt digest:SHA1 KBKDF",
            &["HMAC-SHA-1@1"],
        ),
        (
            "-kdfopt mac:CMAC -kdfopt cipher:AES-128-CBC KBKDF",
            &["CMAC-AES-128@1"],
        ),
        ("X963KDF", &["Unknown (X963KDF)@1"]),
        ("\"$1\"", &["Unknown (chosen at run time)@1"]),
        ("-kdfopt", &[]),
    ] {
        let text = format!("{start} {options}\n");
        let have = said(&text);
        if have != want {
            wrong.push((text, want, have));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    // A password that stands in the place of the name is not shown.
    let cut = said("openssl kdf -keylen 32 -pass made-up1");
    assert_eq!(cut, ["Unknown (function of openssl not recognised)@1"]);
}

#[test]
fn few_rounds_in_a_script_lead_to_a_finding() {
    let judge = |file: &str, text: &str, name: &str| {
        let inv = scanned(&[(file, text)], &ScanOptions::at(NOW));
        let asset = inv.assets().find(|asset| asset.name == name);
        let rounds = asset.and_then(|asset| asset.properties.get("protection.kdf.iterations"));
        (rounds.cloned().unwrap_or_default(), judged(&inv, name))
    };
    let few = "protection/low-iteration-count";
    let name = "PBKDF2-SHA-256";
    for (options, rounds, want) in [
        ("-pbkdf2 -iter 500", "500", Some(Severity::Medium)),
        ("-iter 100", "100", Some(Severity::Medium)),
        ("-pbkdf2 -iter 5000", "5000", Some(Severity::Low)),
        ("-pbkdf2 -iter 600000", "600000", None),
        ("-pbkdf2", "10000", None),
    ] {
        let command = format!("openssl enc -aes-256-cbc {options} -in a -out b -k made-up\n");
        let want: Vec<_> = want.map(|severity| (few, severity)).into_iter().collect();
        for (file, text) in [
            ("a.sh", format!("#!/bin/sh\n{command}")),
            ("Dockerfile", format!("FROM a\nRUN {command}")),
            ("Makefile", format!("all:\n\t{command}")),
        ] {
            let have = judge(file, &text, name);
            assert_eq!(
                have,
                (rounds.to_string(), want.clone()),
                "{file}: {options}"
            );
        }
    }
    let kdf = "#!/bin/sh\nopenssl kdf -keylen 32 -kdfopt digest:SHA256 -kdfopt iter:100 PBKDF2\n";
    let want = ("100".to_string(), vec![(few, Severity::Medium)]);
    assert_eq!(judge("b.sh", kdf, name), want);
}

#[test]
fn no_secret_of_a_command_reaches_an_output() {
    let secret = "zqx7made9up";
    let text = format!(
        "#!/bin/sh\nWORD={secret}\n\
         openssl enc -aes-256-cbc -pbkdf2 -k {secret} -in a\n\
         openssl enc -aes-256-cbc -pbkdf2 -pass pass:$WORD -in a\n\
         openssl dgst -sha1 -hmac \"$WORD\" a\n\
         openssl dgst -sha1 -mac HMAC -macopt key:{secret} a\n\
         openssl dgst -mac {secret} a\n\
         openssl mac -digest SHA1 -macopt key:{secret} HMAC\n\
         openssl mac {secret}\n\
         openssl kdf -kdfopt pass:{secret} -kdfopt digest:SHA1 PBKDF2\n\
         openssl kdf -kdfopt pass:{secret} $WORD\n\
         openssl {secret}\n"
    );
    let inv = scanned(&[("a.sh", text)], &ScanOptions::at(NOW));
    let shown = format!("{inv:?}").to_ascii_lowercase();
    // AES, two kinds of PBKDF2, HMAC, and a function that is not known.
    assert_eq!(inv.assets().count(), 5, "{shown}");
    assert!(!shown.contains(secret), "{shown}");
}

#[test]
fn hostile_scripts_are_read_in_time() {
    let many = 20_000;
    let twice: String = (1..40)
        .map(|n| format!("A{n}=$A{0}$A{0}\n", n - 1))
        .collect();
    let empty: String = (1..40)
        .map(|n| format!("B{n}=$B{0}$B{0}$B{0}$B{0}\n", n - 1))
        .collect();
    let long = "x ".repeat(1_900);
    for text in [
        format!("A0=x\n{twice}{}", "openssl enc -$A39 $A9\n".repeat(many)),
        format!("B0=\n{empty}{}", "openssl enc -$B39 $B5\n".repeat(many)),
        format!("C=\"{long}\"\n{}", "openssl enc $C\n".repeat(many)),
        format!("D=({long})\n{}", "openssl enc \"${D[@]}\"\n".repeat(many)),
        "openssl enc $(".repeat(many),
        "openssl enc `".repeat(many),
        "openssl enc \"$(".repeat(many),
        "openssl enc $((".repeat(many),
        "openssl enc ${".repeat(many),
        "openssl enc >".repeat(many),
        "openssl enc <<<".repeat(many),
        format!("openssl enc {}", "$(a) ".repeat(many)),
        format!("openssl enc {}", "$(".repeat(many)),
        "A=(".repeat(many),
        "A=(a\n".repeat(many),
        format!("openssl enc \"{}\"", "$A".repeat(many)),
        format!("xargs {}", "openssl xargs ".repeat(many)),
    ] {
        let start = Instant::now();
        said(&text);
        let head: String = text.chars().take(60).collect();
        assert!(start.elapsed() < Duration::from_secs(5), "{head}");
    }
}
