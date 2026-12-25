//! `pkcs11.txt` of NSS: the modules that a database of keys is used with,
//! and for each of its slots the mechanisms that the slot does by default.
//!
//! It says what a module offers, not what anybody uses, and is reported so.
//! Whether the module runs in FIPS mode is a flag of it too.
//!
//! Sources: Mozilla, PKCS #11 Module Specs (the flags `internal`, `fips`,
//! `critical` and `moduleDB`, and `slotFlags`), and the table of slot flags in
//! `lib/util/utilpars.c` of NSS, both read on 22 December 2026.

use crate::model::{Asset, AssetKind, Basis, Found, Occurrence, ProtocolAsset, ProtocolType};
use crate::parse::shown;
use crate::readers::keys;

/// The flags of a slot, in small letters, and what the slot then does.
/// `PublicCerts`, `Random` and `Disable` name no algorithm.
const FLAGS: &[(&str, &str)] = &[
    ("rsa", "RSA"),
    ("ecc", "elliptic curves"),
    ("dsa", "DSA"),
    ("dh", "DH"),
    ("rc2", "RC2"),
    ("rc4", "RC4"),
    ("rc5", "RC5"),
    ("des", "DES and Triple DES"),
    ("fortezza", "KEA and Skipjack (Fortezza)"),
    ("sha1", "SHA-1"),
    ("sha256", "SHA-256"),
    ("sha512", "SHA-512"),
    ("md5", "MD5"),
    ("md2", "MD2"),
    ("ssl", "key derivation of SSL 3.0"),
    ("tls", "key derivation of TLS"),
    ("aes", "AES"),
    ("camellia", "Camellia"),
    ("seed", "SEED"),
];
const NO_ALGORITHM: &[&str] = &["publiccerts", "random", "disable"];

/// The most modules of one file.
const MOST_MODULES: usize = 200;

/// The values of a list `slotFlags=[...]`, in each of the brackets that the
/// format allows.
fn slot_flags(line: &str) -> Vec<String> {
    let lower = line.to_ascii_lowercase();
    let mut out: Vec<String> = Vec::new();
    for part in lower.split("slotflags=").skip(1) {
        let mut rest = part.chars();
        let end = match rest.next() {
            Some('[') => ']',
            Some('{') => '}',
            Some('(') => ')',
            Some('<') => '>',
            Some(quote @ ('"' | '\'')) => quote,
            _ => ' ',
        };
        let from = if end == ' ' { part } else { rest.as_str() };
        for word in from.split(end).next().unwrap_or("").split(',') {
            let word = word.trim().trim_matches(|c: char| "])}>'\"".contains(c));
            if !word.is_empty() && !out.iter().any(|have| have == word) && out.len() < 100 {
                out.push(word.to_string());
            }
        }
    }
    out
}

/// Whether `flags=` of the line of NSS holds the flag FIPS.
fn in_fips_mode(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    // The parameters of the module have a `flags=` of their own, in front.
    let own = lower.trim_start().strip_prefix("nss=").unwrap_or("");
    let own = own.trim_start_matches('"');
    own.split("flags=").nth(1).is_some_and(|rest| {
        rest.split([' ', '"'])
            .next()
            .unwrap_or("")
            .split(',')
            .any(|flag| flag.trim() == "fips")
    })
}

fn offered(reference: String, name: String, rel: &str, line: u32, module: &str) -> Asset {
    Asset::new(
        reference,
        name,
        AssetKind::Protocol(Box::new(ProtocolAsset::new(ProtocolType::Other, None))),
        Basis::Read,
        Occurrence::at(rel).line(line).symbol("NSS module"),
    )
    .with("key.capability", "offered")
    .with("pkcs11.module", module)
}

/// Read the list.
pub(super) fn read(text: &str, rel: &str, out: &mut Found) {
    let mut module = String::new();
    let mut number = 0usize;
    for (line, raw) in super::lines(text) {
        if raw.is_empty() {
            module.clear();
            continue;
        }
        if let Some(name) = raw.strip_prefix("name=") {
            module = shown(name.trim_matches('"'), 100);
            continue;
        }
        if !raw.get(..4).is_some_and(|b| b.eq_ignore_ascii_case("nss=")) {
            continue;
        }
        number += 1;
        if number > MOST_MODULES {
            out.partly_read = true;
            break;
        }
        let module = if module.is_empty() {
            "a module without a name"
        } else {
            module.as_str()
        };
        let id = |what: &str| {
            let id = keys::public_id(format!("NSS module {number} at {rel}\0{what}").as_bytes());
            format!("crypto/protocol/offer/{id}")
        };
        let flags = slot_flags(raw);
        let mut unknown = 0usize;
        for flag in &flags {
            if NO_ALGORITHM.contains(&flag.as_str()) {
                continue;
            }
            let Some((_, what)) = FLAGS.iter().find(|(name, _)| name == flag) else {
                unknown += 1;
                continue;
            };
            out.add(
                offered(
                    id(flag),
                    format!("NSS module offers {what}"),
                    rel,
                    line,
                    module,
                )
                .with("key.offeredAlgorithm", *what),
            );
        }
        let mut asset = offered(id(""), format!("NSS module: {module}"), rel, line, module)
            .with(
                "nss.fipsMode",
                if in_fips_mode(raw) {
                    "on: the module has the flag FIPS"
                } else {
                    "off: the module does not have the flag FIPS"
                },
            )
            .described(
                "A module of NSS and what its slots do by default. The list says what the module \
                 offers, not what is used.",
            );
        if unknown > 0 {
            asset = asset.with(
                "pkcs11.slotFlags.notRecognised",
                format!("{unknown} flags of a slot"),
            );
        }
        out.add(asset);
    }
}

#[cfg(test)]
mod tests {
    use crate::readers::network::scan;

    const LIST: &str = "library=\nname=NSS Internal PKCS #11 Module\n\
        parameters=configdir='sql:/etc/pki/nssdb' certPrefix='' flags=FIPS updatedir=''\n\
        NSS=Flags=internal,critical trustOrder=75 cipherOrder=100 \
        slotParams=(1={slotFlags=[ECC,RSA,RC4,DES,RANDOM,SHA1,MD5,MD2,SSL,TLS,AES] askpw=any timeout=30})\n";

    #[test]
    fn a_module_offers_what_its_slots_do_by_default_and_uses_nothing() {
        let found = scan("nssdb/pkcs11.txt", LIST);
        let names: Vec<&str> = found.assets.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(names.len(), 11, "{names:?}");
        for name in [
            "NSS module offers RC4",
            "NSS module offers MD2",
            "NSS module offers DES and Triple DES",
            "NSS module: NSS Internal PKCS #11 Module",
        ] {
            assert!(names.contains(&name), "{name}: {names:?}");
        }
        assert!(found.assets.iter().all(crate::model::Asset::is_offered));
        assert!(found.not_understood.is_none());
        // What stands in the parameters of the module is no flag of NSS.
        let module = &found.assets[10];
        assert!(module.properties["nss.fipsMode"].starts_with("off"));
        assert!(!module
            .properties
            .contains_key("pkcs11.slotFlags.notRecognised"));
        let mut inventory = crate::model::Inventory::new(100);
        inventory.absorb(found);
        inventory.finish();
        crate::assess::assess(&mut inventory);
        assert!(inventory.findings.is_empty(), "{:?}", inventory.findings);
    }

    #[test]
    fn the_fips_flag_and_other_brackets_are_read() {
        let text = "library=\nname=NSS Internal FIPS PKCS #11 Module\n\
            NSS=\"Flags=internal,FIPS,critical slotParams={0x3=[slotFlags='RSA,AES,NEW' askpw=only]}\"\n\n\
            library=/usr/lib64/card.so\nname=Card\nNSS=trustOrder=50\n";
        let found = scan("pkcs11.txt", text);
        let names: Vec<&str> = found.assets.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "NSS module offers RSA",
                "NSS module offers AES",
                "NSS module: NSS Internal FIPS PKCS #11 Module",
                "NSS module: Card"
            ]
        );
        assert!(found.assets[2].properties["nss.fipsMode"].starts_with("on"));
        assert_eq!(
            found.assets[2].properties["pkcs11.slotFlags.notRecognised"],
            "1 flags of a slot"
        );
        assert!(found.assets[3].properties["nss.fipsMode"].starts_with("off"));
        // A file that only has the name.
        assert!(scan("pkcs11.txt", "a text on PKCS #11\nNSS is a library\n")
            .assets
            .is_empty());
        for cut in [0, 30, 60, 100, 150] {
            scan("pkcs11.txt", &text[..cut]);
        }
    }
}
