//! A secret that a list of names ran into.
//!
//! The readers write down the names of algorithms that they do not know, as
//! they stand in the file. In a file whose lines lost their ends, or whose
//! quotes or brackets are broken, such a list goes on into the next setting:
//! `proposals = aes128-md5 psk=...`. What stands behind the name of a secret
//! is left out here, for every reader at once, before anything else sees it.

use crate::knowledge::vocabulary;
use crate::model::{Asset, AssetKind, Found};
use std::collections::{BTreeMap, BTreeSet};

/// What stands in the place of what was left out.
const WITHHELD: &str = "[withheld: a secret or its name stands here]";

/// Names of settings whose value is a secret, in the small letters that files
/// use. A keyword such as `PSK` of a list of cipher suites is not meant.
const SECRETS: &[&str] = &[
    "ascii-text",
    "authorization",
    "bearer",
    "community",
    "key-string",
    "pre-shared-key",
    "pre_shared_key",
    "presharedkey",
    "pwd",
    "token",
];

/// How the name of a setting for a secret ends: `ssl.keystore.password`,
/// `psksecret`, `wpa_psk`, `aws_secret_key`.
const ENDS: &[&str] = &[
    "access-key",
    "access_key",
    "accesskey",
    "api-key",
    "api_key",
    "apikey",
    "auth-key",
    "auth_key",
    "authkey",
    "authentication-key",
    "authentication_key",
    "encryption-key",
    "encryption_key",
    "encryptionkey",
    "master-key",
    "master_key",
    "masterkey",
    "passphrase",
    "passwd",
    "password",
    "passwords",
    "private-key",
    "private_key",
    "privatekey",
    "psk",
    "secret",
    "secret-key",
    "secret_key",
    "secretkey",
    "secrets",
    "session-key",
    "session_key",
    "sessionkey",
    "shared-key",
    "shared_key",
    "sharedkey",
    "signing-key",
    "signing_key",
    "signingkey",
];

/// Whether a word is the name of a setting for a secret.
fn is_a_secret(word: &str) -> bool {
    // `Authorization` and `Password` begin with a capital letter in some
    // files. A word with capital letters alone behind its first one is a
    // keyword: `PSK`, and `kPSK` and `aPSK` of OpenSSL.
    if !word.chars().skip(1).any(char::is_lowercase) {
        return false;
    }
    let word = word.to_ascii_lowercase();
    SECRETS.contains(&word.as_str()) || ENDS.iter().any(|end| word.ends_with(end))
}

/// The words of a text with their ends. A dash, a dot and an underscore belong
/// to a word, and so does the colon of a list of cipher suites to none.
fn words(text: &str) -> impl Iterator<Item = (usize, &str)> {
    text.split(|c: char| !(c.is_alphanumeric() || matches!(c, '-' | '_' | '.')))
        .filter(|word| !word.is_empty())
        .map(|word| {
            (
                word.as_ptr() as usize - text.as_ptr() as usize + word.len(),
                word,
            )
        })
}

/// What stands in the place of a word that is no name.
const NO_NAME: &str = "[withheld: it has the form of a key]";

/// Leave out what can be a key: a line that lost its end has a piece of a key
/// where the name of a cipher belongs. A run of the letters of Base64 or of its
/// form for addresses that is as long as a key of 16 bytes is shown only when
/// all of it is made of words. How seldom a key passes, and why, stands with
/// the rule ([`vocabulary`]).
fn without_keys(value: &mut String) {
    let keys: Vec<String> = vocabulary::keys_in(value)
        .into_iter()
        // A joined key exchange has the name of all its groups.
        .filter(|run| !super::ipsec::are_keywords(run))
        .map(str::to_string)
        .collect();
    for key in keys {
        *value = value.replace(&key, NO_NAME);
    }
}

/// Whether nothing in a text can be a key.
fn holds_no_key(text: &str) -> bool {
    vocabulary::keys_in(text).is_empty()
}

/// The end of the first name of a secret behind which something stands.
fn runs_into(text: &str) -> Option<usize> {
    let end = words(text).find(|(_, word)| is_a_secret(word))?.0;
    text.get(end..)
        .is_some_and(|rest| rest.contains(char::is_alphanumeric))
        .then_some(end)
}

/// A property that repeats a list of names as the file has it.
fn is_a_list(name: &str) -> bool {
    (name.contains(".setting.") && !name.ends_with("notInEffect"))
        || [
            "ipsec.proposals",
            "openvpn.dataCiphers",
            "ssh.",
            "tls.cipherList",
            "tls.groups",
            "tls.versions",
        ]
        .iter()
        .any(|start| name.starts_with(start))
}

/// Whether the reader of IPsec knows each word of the proposals of an entry, so
/// that they are shown as they stand. A long list with `+` between its names is
/// one run of the letters of Base64, and it costs more than a name may. A key
/// would have to be made of these keywords from its first letter to its last.
fn knows_the_proposals(asset: &Asset) -> bool {
    !asset
        .properties
        .contains_key("ipsec.keywords.notRecognised")
}

/// Leave out what a list of one entry holds behind the name of a secret.
fn clean_one(asset: &mut Asset) {
    // What stands beside the names that were not recognised is the list itself.
    let lists: BTreeSet<String> = asset
        .properties
        .keys()
        .filter_map(|name| name.strip_suffix(".notRecognised"))
        .map(str::to_string)
        .collect();
    // The proposals of IPsec are cut at every dash before their words are
    // looked up, so what is left of a key or of the name of a secret shows in
    // the whole proposal only.
    let of_proposals = asset.properties.get("ipsec.proposals").is_some_and(|list| {
        let mut rest = list.clone();
        without_keys(&mut rest);
        rest != *list || runs_into(list).is_some()
    });
    let known = knows_the_proposals(asset);
    for (name, value) in &mut asset.properties {
        if is_public(name) || (known && name == "ipsec.proposals") {
            continue;
        }
        if of_proposals && name == "ipsec.keywords.notRecognised" {
            *value = WITHHELD.to_string();
            continue;
        }
        // These names are sorted, so the secret can stand in front of the
        // word that names it: nothing of such a list is shown.
        if name.ends_with("notRecognised") || name == "server.notKnown" {
            if words(value).nth(1).is_some() && words(value).any(|(_, word)| is_a_secret(word)) {
                *value = WITHHELD.to_string();
            }
            without_keys(value);
            // A reader that splits names at a sign has cut a key there.
            let words = value.replace(NO_NAME, " ").replace(WITHHELD, " ");
            let words: Vec<&str> = words.split(|c| !vocabulary::is_of_base64(c)).collect();
            if value.contains(NO_NAME) || !vocabulary::are_words(&words) {
                *value = NO_NAME.to_string();
            }
        } else if lists.contains(name) || is_a_list(name) {
            if let Some(end) = runs_into(value) {
                value.truncate(end);
                value.push(' ');
                value.push_str(WITHHELD);
            }
            without_keys(value);
        }
    }
}

/// Words in the name of a property whose value is a fingerprint, or the name or
/// the place of a thing: it can look like a key and is none.
const PUBLIC: &[&str] = &[
    "fingerprint",
    "sha256",
    "thumbprint",
    "keygrip",
    "serial",
    "subject",
    "issuer",
    "file",
    "path",
    "url",
];

/// Whether the value of a property is public by its meaning.
fn is_public(name: &str) -> bool {
    let small = name.to_ascii_lowercase();
    // `key.id`, `ssh.keyId`, and a pin of a public key.
    small.ends_with(".id")
        || name.ends_with("Id")
        || small.ends_with("pin")
        || small.ends_with("pins")
        || PUBLIC.iter().any(|word| small.contains(word))
}

/// Leave a key out of the texts beside what was found: its places and what is
/// said of it.
fn without_keys_beside(asset: &mut Asset) {
    for place in &mut asset.occurrences {
        place.symbol.iter_mut().for_each(without_keys);
        place.context.iter_mut().for_each(without_keys);
    }
    asset.description.iter_mut().for_each(without_keys);
    let known = knows_the_proposals(asset);
    for (name, value) in &mut asset.properties {
        if !is_public(name) && !(known && name == "ipsec.proposals") {
            without_keys(value);
        }
    }
}

/// Leave a key out of the name of what was found. The name of the file that
/// stands in it stays: a file is named by its place anyway.
fn without_keys_in_name(asset: &mut Asset) {
    let place = asset.occurrences.first().map(|place| &place.location);
    let file = place.and_then(|place| place.rsplit('/').next());
    let file = file.unwrap_or_default().to_string();
    match asset.name.split_once(&file).filter(|_| !file.is_empty()) {
        Some((before, behind)) => {
            let [mut before, mut behind] = [before, behind].map(str::to_string);
            without_keys(&mut before);
            without_keys(&mut behind);
            asset.name = format!("{before}{file}{behind}");
        }
        None => without_keys(&mut asset.name),
    }
}

/// Leave a key out of the names of the suites and transforms of a protocol.
fn without_keys_in_protocol(asset: &mut Asset) {
    if let AssetKind::Protocol(protocol) = &mut asset.kind {
        for suite in &mut protocol.cipher_suites {
            suite.name.iter_mut().for_each(without_keys);
            suite.groups.iter_mut().for_each(without_keys);
            suite.signature_schemes.iter_mut().for_each(without_keys);
        }
        if let Some(ike) = &mut protocol.ikev2 {
            let lists = [
                &mut ike.encr,
                &mut ike.prf,
                &mut ike.integ,
                &mut ike.ke,
                &mut ike.auth,
            ];
            for transform in lists.into_iter().flatten() {
                without_keys(&mut transform.name);
            }
        }
    }
}

/// Leave a key out of an algorithm that was not identified. Its identifier
/// repeats its name, so both change; returns the old and the one that takes its
/// place.
fn without_keys_in_algorithm(asset: &mut Asset) -> Option<(String, String)> {
    let AssetKind::Algorithm(algorithm) = &mut asset.kind else {
        return None;
    };
    let mut label = algorithm.spec.label.clone()?;
    without_keys(&mut label);
    if algorithm.spec.label.as_ref() == Some(&label) {
        return None;
    }
    let (name, slug) = (algorithm.spec.name(), algorithm.spec.slug());
    algorithm.spec.label = Some(label);
    algorithm.spec.pieces = None;
    let old = asset.bom_ref.clone();
    asset.bom_ref = old.replace(&slug, &algorithm.spec.slug());
    asset.name = asset.name.replace(&name, &algorithm.spec.name());
    Some((old, asset.bom_ref.clone()))
}

/// Leave out of what was found in a file what stands behind the name of a
/// secret, and what can be a key.
pub(super) fn clean(found: &mut Found) {
    let mut renamed: BTreeMap<String, String> = BTreeMap::new();
    for asset in &mut found.assets {
        clean_one(asset);
        renamed.extend(without_keys_in_algorithm(asset));
        without_keys_in_protocol(asset);
        // The name of a certificate is that of its owner. A library has its
        // version there, and that of a Go module ends in the hash of a commit.
        if !matches!(
            asset.kind,
            AssetKind::Certificate(_) | AssetKind::Library(_)
        ) {
            without_keys_in_name(asset);
        }
        if !matches!(asset.kind, AssetKind::Library(_)) {
            without_keys_beside(asset);
        }
    }
    if renamed.is_empty() {
        return;
    }
    let of_assets = found.assets.iter_mut().flat_map(Asset::references_mut);
    let of_relations = found
        .relations
        .iter_mut()
        .flat_map(|relation| [&mut relation.from, &mut relation.to]);
    for reference in of_assets.chain(of_relations) {
        if let Some(name) = renamed.get(reference) {
            reference.clone_from(name);
        }
    }
}

/// The name of an algorithm in the head of a key or of an encrypted text, when
/// it has the form of one: words of letters and digits, none longer than 16,
/// with a dash, a dot, an underscore or an `@` between them. In a file that is
/// broken the rest of the line, or the key itself, can stand there, and that
/// is not shown.
pub(super) fn name_only(text: &str) -> Option<&str> {
    let text = text.trim();
    let is_a_name = text.len() <= 64
        && text.split(['-', '.', '_', '@']).all(|word| {
            (1..=16).contains(&word.len()) && word.bytes().all(|b| b.is_ascii_alphanumeric())
        })
        && holds_no_key(text);
    is_a_name.then_some(text)
}

/// The label of a PEM block as it may be shown. When the dashes behind it are
/// broken, the label goes on into the block; no word of a label is that long.
pub(super) fn label(text: &str) -> String {
    let word = |word: &str| {
        let long = word
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|run| run.len() > 16);
        if long || !holds_no_key(word) {
            "..."
        } else {
            word
        }
        .to_string()
    };
    text.split(' ').map(word).collect::<Vec<_>>().join(" ")
}

/// The words for a name that [`name_only`] does not take.
pub(super) const NOT_SHOWN: &str =
    "with a name that is not shown, because it has not the form of one";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsio::FileView;
    use crate::limits::Limits;
    use crate::model::Inventory;
    use crate::readers::Ctx;

    /// A secret that no list of names knows. It is put together here, so that
    /// no text of this file looks like one.
    fn secret() -> String {
        ["Zq7", "AbCdEfGh", "1234567890", "xYz"].concat()
    }

    /// Every output of a file.
    fn every_output(name: &str, text: &str) -> String {
        let limits = Limits::default();
        let mut view = FileView::from_bytes(name, text.as_bytes().to_vec(), &limits);
        let cx = Ctx {
            limits: &limits,
            now_unix: 1_800_000_000,
        };
        let (found, _) = crate::readers::read_file(&mut view, &cx);
        let mut inventory = Inventory::new(20);
        inventory.absorb(found);
        inventory.finish();
        crate::assess::assess(&mut inventory);
        let mut all = format!("{inventory:?}");
        all.push_str(&crate::output::text::report(&inventory));
        all
    }

    /// The same in small letters.
    fn all_outputs(name: &str, text: &str) -> String {
        every_output(name, text).to_lowercase()
    }

    #[test]
    fn a_list_that_runs_into_a_secret_does_not_show_it() {
        let secret = secret();
        for (name, text) in [
            ("ipsec.conf", "conn a\n ike=3des-md5-modp1024 psk=SECRET\n"),
            ("ipsec.conf", "conn a\n ike=3des-md5-modp1024\\n psk = \"SECRET\"\n"),
            ("swanctl.conf", "connections { a { proposals = 3des-md5-modp1024  secrets { ike-1 { secret = SECRET } }\n"),
            ("fortigate.conf", "#config-version=FGT\nconfig vpn ipsec phase1-interface\n edit \"a\"\n set proposal des-md5 set psksecret ENC SECRET\n next\nend\n"),
            ("nginx.conf", "server { listen 443 ssl; ssl_ciphers RC4-SHA proxy_set_header Authorization Bearer SECRET; }"),
            ("sshd_config", "Ciphers 3des-cbc password SECRET\n"),
            ("krb5.conf", "[libdefaults]\n default_tkt_enctypes = des-cbc-crc password = SECRET\n"),
            ("my.cnf", "[client]\nssl-cipher=RC4-SHA password=SECRET\n"),
            ("postgresql.conf", "ssl = on\nssl_ciphers = 'RC4 password=SECRET'\n"),
            ("httpd.conf", "SSLEngine on\nSSLCipherSuite RC4-SHA password SECRET\n"),
            ("main.cf", "smtpd_tls_security_level = may\nsmtpd_tls_ciphers = low password SECRET\n"),
        ] {
            let all = all_outputs(name, &text.replace("SECRET", &secret));
            assert!(!all.contains(&secret.to_lowercase()), "{name}: {text}");
            // The settings themselves are still reported.
            assert!(all.contains("protocol"), "{name}: {text}");
        }
    }

    #[test]
    fn the_head_of_a_key_that_is_broken_does_not_show_the_key() {
        let secret = secret();
        let blob = secret.repeat(3);
        let ppk = |start: &str| {
            format!("{start}: ssh-rsa Encryption: none Comment: x Private-Lines: 1 {blob}\n")
        };
        for (name, text) in [
            ("a.ppk", ppk("PuTTY-User-Key-File-2")),
            ("a.ppk", ppk("PuTTY-User-Key-File-3")),
            ("a.ppk", format!("PuTTY-User-Key-File-2: ssh-rsa\nEncryption: {blob}\n")),
            ("a.ppk", format!("PuTTY-User-Key-File-3: {blob}\nEncryption: aes256-cbc\nKey-Derivation: {blob}\n")),
            ("a.pem", format!("-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: {blob}\n\nAAAA\n-----END RSA PRIVATE KEY-----\n")),
            ("a.pem", format!("-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC {blob}\n\nAAAA\n-----END RSA PRIVATE KEY-----\n")),
            ("a.yml", format!("$ANSIBLE_VAULT;1.1;{blob}\n6162\n")),
            ("a.yml", format!("$ANSIBLE_VAULT;1.1;AES256 {blob}\n6162\n")),
        ] {
            let all = all_outputs(name, &text);
            assert!(!all.contains(&secret.to_lowercase()), "{name}: {all}");
            assert!(all.contains("not shown"), "{name}: {all}");
        }
    }

    #[test]
    fn a_word_as_long_as_a_key_is_no_name() {
        let key = secret().repeat(2);
        for (name, text) in [
            ("sshd_config", format!("Ciphers 3des-cbc,{key}\n")),
            (
                "server.conf",
                format!("client\ncipher BF-CBC\nauth {key}\n"),
            ),
            (
                "server.conf",
                format!("client\ndata-ciphers BF-CBC:{key}\n"),
            ),
        ] {
            let all = all_outputs(name, &text);
            assert!(!all.contains(&key.to_lowercase()), "{name}: {all}");
            assert!(all.contains("the form of a key"), "{name}: {all}");
        }
        let all = all_outputs(
            "sshd_config",
            "Ciphers 3des-cbc,new-cipher256@example.org\n",
        );
        assert!(all.contains("new-cipher256@example.org"));
    }

    #[test]
    fn a_key_with_signs_in_it_is_no_name() {
        // Base64 as OpenSSL writes a line of a key, and the form for
        // addresses: no run between two signs is longer than a name.
        for sign in [["+", "/"], ["-", "_"]] {
            let [one, two] = sign;
            let key = [
                "MIi7Ev",
                one,
                "ADaNBgKqhKiG9w",
                two,
                "QeFaAsCb",
                one,
                "cWgGsJaGe",
                two,
                "AoIbQ",
            ]
            .concat();
            for (name, text) in [
                ("sshd_config", format!("Ciphers 3des-cbc,{key}\n")),
                (
                    "ipsec.conf",
                    format!("conn a\n ike=3des-md5-modp1024,{key}\n"),
                ),
                (
                    "server.conf",
                    format!("client\ndata-ciphers BF-CBC:{key}\n"),
                ),
            ] {
                let all = all_outputs(name, &text);
                for part in key.split(['+', '/', '-', '_']) {
                    assert!(!all.contains(&part.to_lowercase()), "{name}: {part}: {all}");
                }
                assert!(all.contains("protocol"), "{name}: {text}");
            }
        }
        // The start that keys in PKCS #8 share has few capital letters behind
        // small ones.
        let mut value = [
            "MIIEvQ+",
            "ADANBgkqhkiG9w0B/",
            "QEFAASCB+",
            "cwggSjAgEAAoIB/",
            "QC7VJTUt9Us8cK+wZ",
        ]
        .concat();
        without_keys(&mut value);
        assert_eq!(value, NO_NAME);
        // Of lines that chance makes, none is taken for names.
        let signs: Vec<char> = ('A'..='Z').chain('a'..='z').chain('0'..='9').collect();
        let mut state = 0x2545_F491_4F6C_DD1D_u64;
        let mut line = |length: usize| -> String {
            let mut sign = || {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                let number = usize::try_from(state >> 58).unwrap();
                *signs
                    .get(number)
                    .unwrap_or(if number == 62 { &'+' } else { &'/' })
            };
            (0..length).map(|_| sign()).collect()
        };
        for (length, most) in [(64, 0), (32, 0)] {
            let passed = (0..10_000).filter(|_| {
                let mut value = line(length);
                without_keys(&mut value);
                value != NO_NAME
            });
            let passed = passed.count();
            assert!(passed <= most, "{passed} of {length} letters");
        }
        // Long names with the same signs stay.
        for name in [
            "SecP256r1MLKEM768/SecP384r1MLKEM1024",
            "SecP256r1MLKEM768/X25519MLKEM768/SecP384r1MLKEM1024",
            "kEECDH+ECDSA+AES128+SHA256+AESGCM+HIGH",
            "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
            "sntrup761x25519-sha512@new-name.example.org",
            "PBEWithHmacSHA512/256AndAES_256/CBC/PKCS5Padding",
            "brainpoolP256r1tls13+brainpoolP384r1tls13",
            "X25519Kyber768Draft00/SecP256r1Kyber768Draft00",
            "PBEWithHmacSHA256AndAES_128/PBEWithHmacSHA256AndAES_256",
            "aes256-sha512-prfsha512-ecp384-ke1_mlkem1024-ke2_mlkem768",
            "ECDHE-ECDSA-AES256-GCM-SHA384/ECDHE-RSA-AES256-GCM-SHA384",
            "id-MLKEM1024-ECDH-brainpoolP384r1-SHA3-256",
            "MLDSA87-ECDSA-brainpoolP384r1-SHA512",
            "SPHINCS+-SHAKE256-128f-simple-MD5",
            "RSA/ECB/OAEPWithSHA-256AndMGF1Padding",
            "MILENAGE-AgE-new-cipher-with-a-name",
        ] {
            let mut value = format!("other {name}");
            without_keys(&mut value);
            assert_eq!(value, format!("other {name}"));
        }
    }

    /// Lines as chance makes them, with what all keys of a kind begin with. The
    /// numbers are always the same ones.
    #[test]
    fn no_line_of_a_key_looks_like_a_name() {
        const LETTERS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        const LINES: usize = 10_000;
        let mut state = 0x9E37_79B9_7F4A_7C15_u64;
        let mut chance = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            LETTERS[usize::try_from(state >> 58).unwrap()]
        };
        for (begin, length, most) in [
            // Ed25519 and X25519 in PKCS #8, a whole key in one line
            ("MC4CAQAwBQYDK2VwBCIEI", 64, 0),
            ("MC4CAQAwBQYDK2VuBCIEI", 64, 0),
            // P-256 in PKCS #8 and in SEC 1, P-384
            ("MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg", 64, 0),
            ("MHcCAQEEI", 64, 0),
            ("MIGkAgEBBD", 64, 0),
            // RSA in PKCS #8 and in PKCS #1
            ("MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ", 64, 0),
            ("MIIEpAIBAAKCAQEA", 64, 0),
            // Any other line, and 32 bytes
            ("", 64, 0),
            ("", 43, 0),
        ] {
            let passed = (0..LINES).filter(|_| {
                let mut line = begin.as_bytes().to_vec();
                line.resize_with(length, &mut chance);
                vocabulary::is_made_of_words(std::str::from_utf8(&line).unwrap())
            });
            let passed = passed.count();
            assert!(passed <= most, "{begin} {length}: {passed}");
        }
    }

    #[test]
    fn a_name_of_a_secret_key_is_the_name_of_a_secret() {
        let secret = "zq7-hunter";
        for name in [
            "secret_key",
            "AWS_Secret_Access_Key",
            "authentication-key",
            "encryption_key",
            "masterKey",
            "apiKey",
        ] {
            let text = format!("conn a\n ike=3des-md5-modp1024 {name}={secret}\n");
            let all = all_outputs("ipsec.conf", &text);
            assert!(!all.contains("hunter"), "{name}: {all}");
            assert!(all.contains("3des"), "{name}: {all}");
        }
        // Names of algorithms and settings that end alike.
        for value in ["host-key other", "PUBLIC_KEY other", "ssh-key other"] {
            assert_eq!(runs_into(value), None, "{value}");
        }
    }

    #[test]
    fn a_label_of_a_block_whose_dashes_are_broken_does_not_show_the_block() {
        let secret = secret();
        // Apart, so that no search for secrets stops at a mark with nothing in it.
        let key = "PRIVATE KEY";
        for text in [
            format!(
                "-----BEGIN PRIVATE KEY {secret}-----\nAAAA\n-----END PRIVATE KEY {secret}-----\n"
            ),
            format!("x = \"-----BEGIN {key}----- {secret}-----END {key}-----\"\n"),
        ] {
            let all = all_outputs("a.pem", &text);
            assert!(!all.contains(&secret.to_lowercase()), "{all}");
        }
        assert_eq!(
            label("VENDOR SLH-DSA-SHA2-128S PUBLIC KEY"),
            "VENDOR SLH-DSA-SHA2-128S PUBLIC KEY"
        );
        assert_eq!(label(&format!("PRIVATE KEY {secret}")), "PRIVATE KEY ...");
    }

    #[test]
    fn a_name_that_has_the_form_of_one_is_shown() {
        for name in [
            "ssh-new",
            "sk-ecdsa-sha2-nistp256@openssh.com",
            "DES-EDE3-CBC",
            "chacha20-poly1305@openssh.com",
            "AES256",
            "RSA-2048",
        ] {
            assert_eq!(name_only(name), Some(name));
        }
        for text in [
            "",
            "a b",
            "a--b",
            "a:b",
            "AbCdEfGhIjKlMnOpQ",
            &"a-".repeat(40),
        ] {
            assert_eq!(name_only(text), None, "{text}");
        }
    }

    #[test]
    fn a_list_of_names_alone_stays_as_it_is() {
        for value in [
            "ALL:!PSK:!kRSA:!SECRET",
            "ALL:!kPSK:!aPSK:!kECDHEPSK:!RC4",
            "PSK-AES128-GCM-SHA256 RC4-SHA",
            "new-cipher other-cipher",
            "WPA-PSK-NEW",
            "ssl.keystore.password",
        ] {
            assert_eq!(runs_into(value), None, "{value}");
        }
        assert_eq!(runs_into("RC4 wpa_psk=x"), Some(11));
    }

    /// Made-up keys: Base64, its form for addresses, and hex. No piece between
    /// two signs is longer than a name.
    const KEYS: [&str; 3] = [
        "hK3xQv9TzB+Wm7RfYc2LpN/Gd5JsUe8XaV+oZ4iHbCq1M",
        "hK3xQv9TzB-Wm7RfYc2LpN_Gd5JsUe8XaV-oZ4iHbCq1M",
        "9c3e71fa05d8b26e4f1a7c93d0e852b7649f0ac1be37d5286f4b90e13ca7d25f",
    ];

    /// The first letters of each piece of a key that stand in an output.
    fn shown_of(key: &str, all: &str) -> Vec<String> {
        let all = all.to_lowercase();
        key.to_lowercase()
            .split(['+', '/', '-', '_'])
            .map(|piece| piece.get(..9).unwrap_or(piece).to_string())
            .filter(|piece| all.contains(piece))
            .collect()
    }

    /// A key in the place of every word of every kind of settings, and glued
    /// behind it.
    #[test]
    fn a_key_at_any_word_of_the_settings_is_not_shown() {
        for (name, text) in crate::readers::told_tests::SETTINGS {
            let mut start = None;
            for (end, c) in text.char_indices().chain([(text.len(), ' ')]) {
                if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                    start.get_or_insert(end);
                    continue;
                }
                let Some(start) = start.take().filter(|start| end - start > 1) else {
                    continue;
                };
                for (key, from) in KEYS.iter().flat_map(|key| [(key, start), (key, end)]) {
                    let made = format!("{}{key}{}", &text[..from], &text[end..]);
                    let shown = shown_of(key, &every_output(name, &made));
                    assert!(shown.is_empty(), "{name}: {shown:?}: {made}");
                }
            }
        }
    }

    /// Fedora has such a line for every policy, in the words of Libreswan
    /// (ipsec.conf(5), `ike=`), and strongSwan takes as many with `-`.
    #[test]
    fn proposals_of_known_words_are_shown_whatever_their_length() {
        const WORDS: [&[&str]; 3] = [
            &[
                "aes_gcm256",
                "aes_gcm128",
                "aes256",
                "aes192",
                "aes_cbc256",
                "aes_ctr128",
                "chacha20_poly1305",
                "camellia256",
                "3des",
            ],
            &[
                "sha2_512",
                "sha2_384",
                "sha2_256",
                "sha1",
                "md5",
                "hmac_sha2_256",
            ],
            &[
                "dh2", "dh5", "dh14", "dh15", "dh16", "dh17", "dh18", "dh19", "dh20", "dh21",
                "dh31", "modp2048", "modp3072", "ecp256", "ecp384", "ecp256bp", "x25519",
            ],
        ];
        let mut lines = vec![concat!(
            "aes_gcm256-sha2_512+sha2_256-dh19+dh14+dh31+dh21+dh20+dh15+dh16+dh18,",
            "aes256-sha2_512+sha2_256-dh19+dh14+dh31+dh21+dh20+dh15+dh16+dh18"
        )
        .to_string()];
        let mut state = 7_u32;
        let mut next = |below: usize| {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            (state >> 16) as usize % below
        };
        for sign in ["+", "-"].repeat(60) {
            let mut some = |of: &[&str]| {
                let picked: Vec<&str> = (0..=next(9)).map(|_| of[next(of.len())]).collect();
                picked.join(sign)
            };
            lines.push(WORDS.map(&mut some).join("-"));
        }
        let mut long = 0;
        for line in lines {
            long += usize::from(!holds_no_key(&line));
            for (name, text) in [
                ("ipsec.conf", format!("conn a\n ike={line}\n")),
                (
                    "swanctl.conf",
                    format!("connections {{ a {{ proposals = {line}\n }} }}\n"),
                ),
            ] {
                let all = every_output(name, &text);
                assert!(all.contains(&line), "{name}: {line}");
                assert!(!all.contains("withheld"), "{name}: {line}");
                // The key exchange is named after all groups of the line.
                let joined = text.replace(&line, &format!("{line}-ke1_mlkem768"));
                let all = every_output(name, &joined);
                assert!(all.contains("+mlkem768"), "{name}: {line}");
                assert!(!all.contains("withheld"), "{name}: {line}");
                // With a key in it nothing of the key is shown.
                for key in KEYS {
                    let shown = shown_of(
                        key,
                        &every_output(name, &text.replace(&line, &format!("{line}-{key}"))),
                    );
                    assert!(shown.is_empty(), "{name}: {shown:?}: {line}");
                }
            }
        }
        assert!(
            long > 20,
            "{long} lines that the rule on keys would not show"
        );
    }

    /// The same where a key, a token, a call or a record names an algorithm.
    #[test]
    fn a_key_in_the_place_of_a_name_is_not_shown_in_any_kind_of_file() {
        use base64::Engine as _;
        let modulus = "A".repeat(342);
        let header = |key: &str| {
            let text = format!("{{\"alg\":\"{key}\",\"enc\":\"{key}\"}}");
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(text)
        };
        for (name, text) in [
            ("a.py", "import hashlib\nhashlib.new(\"@\")\n"),
            ("A.java", "class A{void f(){javax.crypto.Cipher.getInstance(\"@\");}}\n"),
            ("a.js", "const c=require(\"crypto\");c.createHash(\"@\");\n"),
            ("a.sh", "openssl enc -aes-256-cbc@ -in x\ngpg --cipher-algo @ -c x\n"),
            ("k.jwk", "{\"kty\":\"RSA\",\"alg\":\"@\",\"use\":\"@\",\"n\":\"MODULUS\",\"e\":\"AQAB\"}"),
            ("k.jwk", "{\"kty\":\"@\",\"alg\":\"@\",\"crv\":\"@\"}"),
            ("token.txt", "HEADER.e30.AAAA\n"),
            ("token.txt", "HEADER.AAAA.AAAA.AAAA.AAAA\n"),
            ("k.ppk", "PuTTY-User-Key-File-3: ssh-@\nEncryption: @\nKey-Derivation: @\n"),
            ("k.pem", "-----BEGIN @ PRIVATE KEY-----\nAAAA\n-----END @ PRIVATE KEY-----\n"),
            ("k.pem", "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: @,00\n\nAAAA\n-----END RSA PRIVATE KEY-----\n"),
            ("known_hosts", "h ssh-@ AAAA\n"),
            ("users.ldif", "dn: x\nuserPassword: {@}abcd\n"),
            ("vault.yml", "$ANSIBLE_VAULT;1.1;@\n6162\n"),
            ("a.age", "age-encryption.org/v1\n-> @ x\nAAAA\n--- AAAA\n"),
            ("keystore.json", "{\"version\":3,\"crypto\":{\"cipher\":\"@\",\"kdf\":\"@\",\"mac\":\"00\",\"ciphertext\":\"00\",\"cipherparams\":{\"iv\":\"00\"},\"kdfparams\":{\"prf\":\"@\",\"c\":1,\"dklen\":32,\"salt\":\"00\"}}}"),
        ] {
            for key in KEYS {
                let made = text.replace("MODULUS", &modulus);
                let made = made.replace("HEADER", &header(key)).replace('@', key);
                let shown = shown_of(key, &every_output(name, &made));
                assert!(shown.is_empty(), "{name}: {shown:?}: {made}");
            }
        }
    }

    /// A key in hex behind a name that is as long as its groups, and as the
    /// numbers of a table in C.
    #[test]
    fn a_key_in_groups_behind_a_name_is_not_shown() {
        let words: Vec<String> = (1_u32..9)
            .map(|n| format!("{:08x}", n.wrapping_mul(0x9E37_79B9) ^ 0x5A5A_1234))
            .collect();
        let numbers: Vec<String> = words.iter().map(|word| format!("0x{word}")).collect();
        for (name, text) in [
            (
                "ipsec.conf",
                "conn a\n ike=aes128-sha256-modp2048,@\n esp=aes128-sha256-modp2048,@\n",
            ),
            ("sshd_config", "Ciphers aes128-ctr,modp2048,@\n"),
        ] {
            for key in [words.join(","), numbers.join(",")] {
                let all = every_output(name, &text.replace('@', &key));
                for word in &words {
                    assert!(!all.contains(word), "{name}: {word}");
                }
                assert!(all.contains(NO_NAME), "{name}");
                assert!(all.to_lowercase().contains("aes-128"), "{name}");
            }
        }
    }

    /// Two entries that named a key as an algorithm are one, and what pointed to
    /// them points to it.
    #[test]
    fn what_uses_an_algorithm_whose_name_was_left_out_still_points_to_it() {
        let limits = Limits::default();
        let [key, ..] = KEYS;
        let text = format!("server {{\n listen 443 ssl;\n ssl_ciphers RC4-SHA{key};\n}}\n");
        let mut view = FileView::from_bytes("nginx.conf", text.into_bytes(), &limits);
        let cx = Ctx {
            limits: &limits,
            now_unix: 1_800_000_000,
        };
        let (found, _) = crate::readers::read_file(&mut view, &cx);
        let mut inventory = Inventory::new(20);
        inventory.absorb(found);
        assert!(inventory.dangling_references().is_empty());
        let names: Vec<&str> = inventory.assets().map(|asset| &*asset.name).collect();
        assert!(
            names.contains(&format!("Unknown ({NO_NAME})").as_str()),
            "{names:?}"
        );
    }

    #[test]
    fn a_fingerprint_and_a_name_of_a_thing_stay() {
        let [key, _, hex] = KEYS;
        for name in [
            "ssh.fingerprint",
            "library.sha256",
            "key.id",
            "jwk.keyId",
            "certificate.serial",
            "tls.pin",
            "tls.keyFile",
        ] {
            assert!(is_public(name), "{name}");
        }
        for name in ["ssh.Ciphers", "jose.alg", "tls.cipherList", "tls.valid"] {
            assert!(!is_public(name), "{name}");
        }
        let place = crate::model::Occurrence::at("a/id.pub").line(1);
        let mut found = Found::new();
        let spec = crate::knowledge::names::parse("Ed25519").unwrap();
        let mut asset = Asset::algorithm(spec, crate::model::Basis::Mentioned, place);
        for (name, value) in [("ssh.fingerprint", key), ("key.id", hex), ("jose.alg", key)] {
            asset.properties.insert(name.into(), value.into());
        }
        found.add(asset);
        clean(&mut found);
        let properties = &found.assets[0].properties;
        assert_eq!(properties["ssh.fingerprint"], key);
        assert_eq!(properties["key.id"], hex);
        assert_eq!(properties["jose.alg"], NO_NAME);
    }
}
