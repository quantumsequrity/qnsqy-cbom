//! Keystores: PKCS #12 (`.p12`, `.pfx`, and Java keystores of type PKCS12)
//! and the Java formats JKS and JCEKS.
//!
//! None of them is opened with a password. What they state in the clear is
//! read: how the content is protected (the cipher, the key derivation and
//! its iteration count, the integrity check), the certificates that are not
//! encrypted, and whether a private key lies in the store unencrypted.

use super::keys::{self, Encryption, KeyProtection};
use super::{x509, Ctx};
use crate::error::Result;
use crate::fsio::FileView;
use crate::knowledge::oids::{self, Meaning};
use crate::model::{
    AlgorithmSpec, Asset, AssetKind, Basis, Family, Found, Function, HashAlg, MaterialAsset,
    MaterialType, Mode, Occurrence, Related,
};
use crate::parse::ber::{self, tag, AlgorithmIdentifier};
use crate::parse::{be_u32, pem};

/// What this reader looks for, for the `rules` listing.
pub const ABOUT: &str = "Keystores read without their password: PKCS#12 (.p12, .pfx), Java JKS \
     and JCEKS, BKS and UBER of Bouncy Castle: the protection of keys and certificates, iteration counts, the integrity check, \
     certificates stored in the clear, private keys stored unencrypted";

const OID_DATA: &str = "1.2.840.113549.1.7.1";
const OID_ENCRYPTED_DATA: &str = "1.2.840.113549.1.7.6";
const OID_ENVELOPED_DATA: &str = "1.2.840.113549.1.7.3";
const OID_KEY_BAG: &str = "1.2.840.113549.1.12.10.1.1";
const OID_SHROUDED_KEY_BAG: &str = "1.2.840.113549.1.12.10.1.2";
const OID_CERT_BAG: &str = "1.2.840.113549.1.12.10.1.3";
const OID_SECRET_BAG: &str = "1.2.840.113549.1.12.10.1.5";
const OID_SAFE_CONTENTS_BAG: &str = "1.2.840.113549.1.12.10.1.6";
const OID_X509_CERTIFICATE: &str = "1.2.840.113549.1.9.22.1";
/// The proprietary key protection of JKS (a SHA-1 keystream).
const OID_JKS_KEY_PROTECTOR: &str = "1.3.6.1.4.1.42.2.17.1.1";
/// `PBEWithMD5AndTripleDES`, the key protection of JCEKS.
const OID_JCEKS_PBE: &str = "1.3.6.1.4.1.42.2.19.1";

const MAX_BAGS: usize = 10_000;
const MAX_ENTRIES: u32 = 100_000;

/// What a keystore states about itself.
#[derive(Debug, Default)]
struct Store {
    format: &'static str,
    /// Protection schemes seen, each once
    schemes: Vec<Encryption>,
    mac: Option<AlgorithmSpec>,
    mac_kdf: Option<AlgorithmSpec>,
    mac_iterations: Option<u64>,
    certificates: usize,
    encrypted_keys: usize,
    clear_keys: usize,
    encrypted_safes: usize,
    secret_entries: usize,
    notes: Vec<(String, String)>,
    partly_read: bool,
    /// The keys and certificates in it were not counted
    uncounted: bool,
}

impl Store {
    fn scheme(&mut self, enc: Encryption) {
        let same = |a: &Encryption, b: &Encryption| {
            a.kdf == b.kdf
                && a.cipher == b.cipher
                && a.iterations == b.iterations
                && a.unknown_oid == b.unknown_oid
                && a.notes == b.notes
        };
        if !self.schemes.iter().any(|s| same(s, &enc)) {
            self.schemes.push(enc);
        }
    }
}

/// `SafeContents ::= SEQUENCE OF SafeBag`, with `SafeBag ::= SEQUENCE {
/// bagId, bagValue [0] EXPLICIT, bagAttributes SET OPTIONAL }`.
fn safe_contents(
    der: &[u8],
    store: &mut Store,
    nesting: u32,
    cx: &Ctx<'_>,
    occurrence: &Occurrence,
    out: &mut Found,
) {
    let depth = cx.limits.der_max_depth;
    let Some(mut bags) = ber::sequence(der, depth) else {
        store.partly_read = true;
        return;
    };
    let mut count = 0usize;
    while let Some(bag) = bags.next() {
        count += 1;
        if count > MAX_BAGS {
            store.partly_read = true;
            break;
        }
        let mut members = bag.children();
        let Some(bag_id) = members.next().and_then(|o| o.oid()) else {
            store.partly_read = true;
            continue;
        };
        let Some(value) = members.take_context(0).and_then(|w| w.children().next()) else {
            store.partly_read = true;
            continue;
        };
        match bag_id.as_str() {
            OID_SHROUDED_KEY_BAG => {
                store.encrypted_keys += 1;
                match keys::encrypted_key(value.raw, depth, true) {
                    Some(enc) => {
                        let occ = Occurrence {
                            context: Some(format!(
                                "encrypted private key {} in keystore",
                                store.encrypted_keys
                            )),
                            ..occurrence.clone()
                        };
                        keys::emit_encrypted_private_key(
                            out,
                            None,
                            "PKCS#8 encrypted (in PKCS#12)",
                            &enc,
                            value.raw,
                            &occ,
                        );
                        store.scheme(enc);
                    }
                    None => store.partly_read = true,
                }
            }
            OID_KEY_BAG => {
                // A private key that the store does not encrypt.
                store.clear_keys += 1;
                if let Some(facts) = keys::read_pkcs8(value.raw, depth) {
                    let occ = Occurrence {
                        context: Some(format!(
                            "unencrypted private key {} in keystore",
                            store.clear_keys
                        )),
                        ..occurrence.clone()
                    };
                    keys::emit_private_key(
                        out,
                        &facts,
                        "PKCS#8 (in PKCS#12)",
                        KeyProtection::Clear,
                        value.raw,
                        &occ,
                    );
                } else {
                    store.partly_read = true;
                }
            }
            OID_CERT_BAG => {
                // CertBag ::= SEQUENCE { certId, certValue [0] EXPLICIT }
                let mut cert_bag = value.children();
                let cert_id = cert_bag.next().and_then(|o| o.oid());
                let der_cert = cert_bag
                    .take_context(0)
                    .and_then(|w| w.children().next())
                    .and_then(|s| s.octet_string());
                if let (Some(OID_X509_CERTIFICATE), Some(der_cert)) = (cert_id.as_deref(), der_cert)
                {
                    let occ = Occurrence {
                        context: Some(format!(
                            "certificate {} in keystore",
                            store.certificates + 1
                        )),
                        ..occurrence.clone()
                    };
                    if x509::certificate(
                        &der_cert,
                        "X.509 (in PKCS#12)",
                        "",
                        cx.now_unix,
                        depth,
                        &occ,
                        out,
                    )
                    .is_some()
                    {
                        store.certificates += 1;
                    } else {
                        store.partly_read = true;
                    }
                } else {
                    store.partly_read = true;
                }
            }
            OID_SECRET_BAG => store.secret_entries += 1,
            OID_SAFE_CONTENTS_BAG => {
                if nesting < 4 {
                    safe_contents(value.raw, store, nesting + 1, cx, occurrence, out);
                } else {
                    store.partly_read = true;
                }
            }
            _ => store.partly_read = true,
        }
    }
    if bags.failed() {
        store.partly_read = true;
    }
}

/// The message authentication of a PKCS #12 file: `MacData ::= SEQUENCE {
/// mac DigestInfo, macSalt, iterations DEFAULT 1 }`.
fn mac_data(element: &ber::Tlv<'_>, store: &mut Store) {
    let mut members = element.children();
    let Some(digest_info) = members.take(tag::SEQUENCE) else {
        store.partly_read = true;
        return;
    };
    let Some(alg) = digest_info
        .children()
        .take(tag::SEQUENCE)
        .and_then(|a| ber::algorithm_identifier(&a))
    else {
        store.partly_read = true;
        return;
    };
    let salt = members.take(tag::OCTET_STRING);
    // One round when the file leaves the count out. A count that cannot be
    // read is not left out.
    let count = members.next();
    store.mac_iterations = match &count {
        Some(count) => count.uint(),
        None if salt.is_some() && !members.failed() => Some(1),
        None => None,
    };
    store.partly_read |= salt.is_none() || store.mac_iterations.is_none();
    match oids::meaning(&alg.oid) {
        Some(Meaning::Hash(h)) => {
            store.mac = Some(AlgorithmSpec::new(Family::Hmac).with_digest(h));
            // RFC 7292, section 4 and Appendix B: the key of the check is
            // made of the password by the method of PKCS #12 itself.
            store.mac_kdf = Some(AlgorithmSpec::new(Family::Pkcs12Kdf).with_digest(h));
            store.notes.push((
                "pkcs12.mac.kdf".to_string(),
                format!("PKCS12-KDF-{}", h.name()),
            ));
        }
        Some(Meaning::Pbmac1) => {
            // PBMAC1-params ::= SEQUENCE { keyDerivationFunc, messageAuthScheme }
            store
                .notes
                .push(("pkcs12.mac.scheme".to_string(), "PBMAC1".to_string()));
            store.mac_iterations = None;
            let Some(params) = alg.parameters.as_ref().filter(|p| p.is(tag::SEQUENCE)) else {
                store.partly_read = true;
                return;
            };
            let mut parts = params.children();
            if let Some(kdf) = parts
                .take(tag::SEQUENCE)
                .and_then(|p| ber::algorithm_identifier(&p))
            {
                let mut enc = Encryption::default();
                keys::read_kdf(&kdf, &mut enc);
                store.mac_iterations = enc.iterations;
                store.mac_kdf = enc.kdf;
                for (name, value) in enc.notes {
                    store.notes.push((format!("pkcs12.mac.{name}"), value));
                }
            } else {
                store.partly_read = true;
            }
            if let Some(mac) = parts
                .take(tag::SEQUENCE)
                .and_then(|p| ber::algorithm_identifier(&p))
            {
                store.mac = Some(match oids::meaning(&mac.oid) {
                    Some(Meaning::Hmac(h)) => AlgorithmSpec::new(Family::Hmac).with_digest(h),
                    _ => AlgorithmSpec::unknown(format!(
                        "message authentication algorithm OID {}",
                        mac.oid
                    )),
                });
            } else {
                store.partly_read = true;
            }
        }
        _ => store
            .notes
            .push(("pkcs12.mac.oid".to_string(), alg.oid.clone())),
    }
}

/// A PKCS #12 `PFX`: `SEQUENCE { version 3, authSafe ContentInfo, macData
/// OPTIONAL }`.
fn pkcs12(der: &[u8], cx: &Ctx<'_>, occurrence: &Occurrence, out: &mut Found) -> Option<Store> {
    let depth = cx.limits.der_max_depth;
    let mut members = ber::sequence(der, depth)?;
    if members.take(tag::INTEGER)?.uint()? != 3 {
        return None;
    }
    let auth_safe = members.take(tag::SEQUENCE)?;
    let mut store = Store {
        format: "PKCS#12",
        ..Store::default()
    };
    let mut info = auth_safe.children();
    let content_type = info.next()?.oid()?;
    let content = info.take_context(0).and_then(|w| w.children().next());
    match (content_type.as_str(), content) {
        (OID_DATA, Some(data)) => {
            let safes_der = data.octet_string()?;
            // AuthenticatedSafe ::= SEQUENCE OF ContentInfo
            let mut safes = ber::sequence(&safes_der, depth)?;
            let mut count = 0usize;
            while let Some(safe) = safes.next() {
                count += 1;
                if count > MAX_BAGS {
                    store.partly_read = true;
                    break;
                }
                let mut parts = safe.children();
                let Some(kind) = parts.next().and_then(|o| o.oid()) else {
                    store.partly_read = true;
                    continue;
                };
                let body = parts.take_context(0).and_then(|w| w.children().next());
                match (kind.as_str(), body) {
                    (OID_DATA, Some(octets)) => {
                        if let Some(contents) = octets.octet_string() {
                            safe_contents(&contents, &mut store, 0, cx, occurrence, out);
                        } else {
                            store.partly_read = true;
                        }
                    }
                    (OID_ENCRYPTED_DATA, Some(encrypted)) => {
                        // EncryptedData ::= SEQUENCE { version,
                        // EncryptedContentInfo { type, algorithm, content } }
                        store.encrypted_safes += 1;
                        let alg = (|| {
                            let mut e = encrypted.children();
                            e.take(tag::INTEGER)?;
                            let mut eci = e.take(tag::SEQUENCE)?.children();
                            eci.take(tag::OID)?;
                            ber::algorithm_identifier(&eci.take(tag::SEQUENCE)?)
                        })();
                        match alg {
                            Some(alg) => store.scheme(keys::read_pbe(&alg)),
                            None => store.partly_read = true,
                        }
                    }
                    (OID_ENVELOPED_DATA, _) => {
                        store
                            .notes
                            .push(("pkcs12.publicKeyPrivacy".to_string(), "true".to_string()));
                    }
                    _ => store.partly_read = true,
                }
            }
            if safes.failed() {
                store.partly_read = true;
            }
        }
        _ => {
            // Public-key integrity mode (signed data) and anything else.
            store
                .notes
                .push(("pkcs12.authSafe.contentType".to_string(), content_type));
        }
    }
    if let Some(mac) = members.take(tag::SEQUENCE) {
        mac_data(&mac, &mut store);
    } else if members.failed() || !members.is_empty() {
        // Something stands there that is not read: that is not "none".
        store.partly_read = true;
    } else {
        store
            .notes
            .push(("pkcs12.mac".to_string(), "none".to_string()));
    }
    Some(store)
}

/// A reader over the Java keystore encoding: big-endian integers and
/// length-prefixed strings.
struct Java<'a>(&'a [u8]);

impl<'a> Java<'a> {
    fn u32(&mut self) -> Option<u32> {
        let v = be_u32(self.0)?;
        self.0 = self.0.get(4..)?;
        Some(v)
    }

    fn skip(&mut self, n: usize) -> Option<()> {
        self.0 = self.0.get(n..)?;
        Some(())
    }

    fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let v = self.0.get(..n)?;
        self.0 = self.0.get(n..)?;
        Some(v)
    }

    /// A string with a two-byte length (Java's `writeUTF`).
    fn utf(&mut self) -> Option<&'a [u8]> {
        let len = (usize::from(*self.0.first()?) << 8) | usize::from(*self.0.get(1)?);
        self.0 = self.0.get(2..)?;
        self.bytes(len)
    }

    fn certificate(&mut self) -> Option<&'a [u8]> {
        let _kind = self.utf()?;
        let len = usize::try_from(self.u32()?).ok()?;
        self.bytes(len)
    }
}

/// The key protection named by the `EncryptedPrivateKeyInfo` of a Java
/// keystore entry.
fn java_key_protection(der: &[u8], depth: u32) -> Option<Encryption> {
    let mut members = ber::sequence(der, depth)?;
    let alg: AlgorithmIdentifier<'_> = ber::algorithm_identifier(&members.take(tag::SEQUENCE)?)?;
    members.take(tag::OCTET_STRING)?;
    Some(match alg.oid.as_str() {
        OID_JKS_KEY_PROTECTOR => Encryption {
            kdf: Some(AlgorithmSpec::new(Family::JksKeyProtector)),
            iterations: Some(1),
            notes: vec![(
                "note".to_string(),
                "JKS key protector: a keystream of SHA-1 hashes of the password".to_string(),
            )],
            ..Encryption::default()
        },
        OID_JCEKS_PBE => {
            let iterations = alg
                .parameters
                .as_ref()
                .filter(|p| p.is(tag::SEQUENCE))
                .and_then(|p| {
                    let mut m = p.children();
                    let _salt = m.take(tag::OCTET_STRING);
                    m.take(tag::INTEGER).and_then(|i| i.uint())
                });
            Encryption {
                kdf: Some(AlgorithmSpec::new(Family::Pbkdf1).with_digest(HashAlg::Md5)),
                cipher: Some(
                    AlgorithmSpec::new(Family::TripleDes)
                        .bits(168)
                        .mode(Mode::Cbc),
                ),
                iterations,
                ..Encryption::default()
            }
        }
        _ => keys::read_pbe(&alg),
    })
}

/// A JKS (`0xFEEDFEED`) or JCEKS (`0xCECECECE`) keystore.
fn java_keystore(
    data: &[u8],
    cx: &Ctx<'_>,
    occurrence: &Occurrence,
    out: &mut Found,
) -> Option<Store> {
    let depth = cx.limits.der_max_depth;
    let mut r = Java(data);
    let magic = r.u32()?;
    let format = match magic {
        0xFEED_FEED => "Java keystore (JKS)",
        0xCECE_CECE => "Java keystore (JCEKS)",
        _ => return None,
    };
    let version = r.u32()?;
    if version != 1 && version != 2 {
        return None;
    }
    let entries = r.u32()?;
    let mut store = Store {
        format,
        partly_read: entries > MAX_ENTRIES,
        ..Store::default()
    };
    // The integrity check of both formats is SHA-1 over the password and
    // the store.
    store.mac = Some(AlgorithmSpec::new(Family::Sha1));
    store.mac_iterations = Some(1);
    store.notes.push((
        "keystore.integrity".to_string(),
        "SHA-1 over the password and the store".to_string(),
    ));
    for _ in 0..entries.min(MAX_ENTRIES) {
        let parsed = (|| {
            let tag = r.u32()?;
            let _alias = r.utf()?;
            r.skip(8)?;
            match tag {
                1 => {
                    let len = usize::try_from(r.u32()?).ok()?;
                    let key = r.bytes(len)?;
                    let chain = r.u32()?;
                    if chain > 1000 {
                        return None;
                    }
                    let mut certs = Vec::new();
                    for _ in 0..chain {
                        certs.push(r.certificate()?);
                    }
                    Some((Some(key), certs, false))
                }
                2 => Some((None, vec![r.certificate()?], false)),
                // A sealed secret key (JCEKS): a serialized Java object,
                // whose length is not stated. Nothing after it can be read.
                3 => Some((None, Vec::new(), true)),
                _ => None,
            }
        })();
        let Some((key, certs, sealed)) = parsed else {
            store.partly_read = true;
            break;
        };
        if sealed {
            store.secret_entries += 1;
            store.partly_read = true;
            break;
        }
        if let Some(key) = key {
            store.encrypted_keys += 1;
            match java_key_protection(key, depth) {
                Some(enc) => {
                    let occ = Occurrence {
                        context: Some(format!(
                            "encrypted private key {} in keystore",
                            store.encrypted_keys
                        )),
                        ..occurrence.clone()
                    };
                    // The certificate that follows names the key's type:
                    // the first one of the chain belongs to the key.
                    let hint = certs.first().and_then(|c| certificate_key(c, depth));
                    keys::emit_encrypted_private_key(
                        out,
                        hint,
                        "PKCS#8 encrypted (in Java keystore)",
                        &enc,
                        key,
                        &occ,
                    );
                    store.scheme(enc);
                }
                None => store.partly_read = true,
            }
        }
        for cert in certs {
            let occ = Occurrence {
                context: Some(format!(
                    "certificate {} in keystore",
                    store.certificates + 1
                )),
                ..occurrence.clone()
            };
            if x509::certificate(
                cert,
                "X.509 (in Java keystore)",
                "",
                cx.now_unix,
                depth,
                &occ,
                out,
            )
            .is_some()
            {
                store.certificates += 1;
            }
        }
    }
    Some(store)
}

/// A keystore of Bouncy Castle: BKS, or UBER, which is the same list encrypted
/// as a whole. Both start with a version, a salt and the count of rounds.
/// `BcKeyStoreSpi` of Bouncy Castle is the only description of them.
fn bouncy_castle(
    data: &[u8],
    named: bool,
    cx: &Ctx<'_>,
    occurrence: &Occurrence,
    out: &mut Found,
) -> Option<Store> {
    let depth = cx.limits.der_max_depth;
    let mut r = Java(data);
    let version = r.u32()?;
    let salt = usize::try_from(r.u32()?).ok()?;
    r.skip(salt)?;
    let rounds = r.u32()?;
    // Without the name the file has to be one as the library writes it.
    let usual = salt == 20 && (1024..2048).contains(&rounds);
    let possible = named && salt <= 64 && (1..1_000_000).contains(&rounds);
    if version > 2 || !(usual || possible) {
        return None;
    }
    let password = |cipher: AlgorithmSpec, rounds: u32| Encryption {
        kdf: Some(AlgorithmSpec::new(Family::Pkcs12Kdf).with_digest(HashAlg::Sha1)),
        cipher: Some(cipher),
        iterations: Some(u64::from(rounds)),
        ..Encryption::default()
    };
    let mut store = Store {
        format: "Bouncy Castle keystore (BKS)",
        ..Store::default()
    };
    // Up to version 1 the key of the integrity check has 16 bits, by a
    // mistake in the library (CVE-2018-5382).
    let mac = AlgorithmSpec::new(Family::Hmac).with_digest(HashAlg::Sha1);
    store.mac = Some(if version < 2 { mac.bits(16) } else { mac });
    store.mac_kdf = Some(AlgorithmSpec::new(Family::Pkcs12Kdf).with_digest(HashAlg::Sha1));
    store.mac_iterations = Some(u64::from(rounds));
    store
        .notes
        .push(("keystore.formatVersion".to_string(), version.to_string()));
    let whole = r.0;
    let mut listed = 0usize;
    let end = loop {
        let kind = *r.0.first()?;
        r.skip(1)?;
        if kind == 0 {
            break r.0.len() == 20;
        }
        let entry = bouncy_castle_entry(&mut r, kind);
        let (true, Some((chain, entry))) = (listed < MAX_BAGS, entry) else {
            break false;
        };
        listed += 1;
        for certificate in chain {
            let occurrence = Occurrence {
                context: Some(format!(
                    "certificate {} in keystore",
                    store.certificates + 1
                )),
                ..occurrence.clone()
            };
            let read = x509::certificate(
                certificate,
                "X.509 (in Bouncy Castle keystore)",
                "",
                cx.now_unix,
                depth,
                &occurrence,
                out,
            );
            store.certificates += usize::from(read.is_some());
            store.partly_read |= read.is_none();
        }
        match entry {
            Entry::Certificate => {}
            Entry::Secret => store.secret_entries += 1,
            Entry::Private(key) => {
                store.clear_keys += 1;
                let occurrence = Occurrence {
                    context: Some("unencrypted private key in keystore".to_string()),
                    ..occurrence.clone()
                };
                match keys::read_pkcs8(key, depth) {
                    Some(facts) => {
                        let how = KeyProtection::Clear;
                        let format = "PKCS#8 (in Bouncy Castle keystore)";
                        keys::emit_private_key(out, &facts, format, how, key, &occurrence);
                    }
                    None => store.partly_read = true,
                }
            }
            Entry::Sealed(sealed, owner) => {
                let mut inner = Java(sealed);
                let rounds = (|| {
                    let salt = usize::try_from(inner.u32()?).ok()?;
                    inner.skip(salt)?;
                    inner.u32()
                })();
                let Some(rounds) = rounds else {
                    store.partly_read = true;
                    continue;
                };
                let cipher = AlgorithmSpec::new(Family::TripleDes)
                    .bits(168)
                    .mode(Mode::Cbc);
                let scheme = password(cipher, rounds);
                // With a certificate it is a private key. Without one the
                // file does not say what kind of key it is.
                if let Some(owner) = owner {
                    store.encrypted_keys += 1;
                    let occurrence = Occurrence {
                        context: Some(format!(
                            "encrypted private key {} in keystore",
                            store.encrypted_keys
                        )),
                        ..occurrence.clone()
                    };
                    keys::emit_encrypted_private_key(
                        out,
                        certificate_key(owner, depth),
                        "sealed key (in Bouncy Castle keystore)",
                        &scheme,
                        sealed,
                        &occurrence,
                    );
                } else {
                    store.secret_entries += 1;
                }
                store.scheme(scheme);
            }
        }
    };
    if end {
        return Some(store);
    }
    if listed > 0 {
        store.partly_read = true;
        return Some(store);
    }
    // Nothing of the list could be read. The blocks of Twofish have 16 bytes.
    if !named || whole.is_empty() || !whole.len().is_multiple_of(16) {
        return None;
    }
    let twofish = AlgorithmSpec::new(Family::Twofish)
        .bits(256)
        .mode(Mode::Cbc);
    let mut store = Store {
        format: "Bouncy Castle keystore (UBER)",
        encrypted_safes: 1,
        notes: vec![(
            "keystore.integrity".to_string(),
            "SHA-1 inside the encrypted part".to_string(),
        )],
        ..Store::default()
    };
    store.scheme(password(twofish, rounds));
    Some(store)
}

/// The password-based encryption of NSS before version 3.49 (2020): 3DES
/// under a key that HMAC-SHA-1 makes of the salted password, in one pass.
const OID_NSS_3DES: &str = "1.2.840.113549.1.12.5.1.3";

/// A key database of NSS: `key4.db` (SQLite) or `key3.db` (Berkeley DB). Each
/// number of a key is encrypted by itself, with its scheme in front of it.
/// The schemes are read. The keys are not counted.
fn nss_keys(data: &[u8], depth: u32) -> Option<Store> {
    // 1.2.840.113549.1, under which the schemes of PKCS #5 and #12 stand.
    const PKCS: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01];
    let mut store = Store {
        format: "NSS key database",
        uncounted: true,
        ..Store::default()
    };
    let mut at = 0usize;
    for _ in 0..MAX_BAGS {
        let Some(next) = data.get(at..).and_then(|rest| pem::find(rest, PKCS)) else {
            break;
        };
        let place = at + next;
        at = place + PKCS.len();
        // The identifier has two bytes in front of it, and the SEQUENCE it
        // starts has two, three or four.
        let scheme = (4..=6).find_map(|before| {
            let (whole, _) = ber::parse(data.get(place.checked_sub(before)?..)?, depth)?;
            let algorithm = ber::algorithm_identifier(&whole)?;
            if algorithm.oid == OID_NSS_3DES {
                return Some(Encryption {
                    kdf: Some(AlgorithmSpec::new(Family::EvpBytesToKey).with_digest(HashAlg::Sha1)),
                    cipher: Some(
                        AlgorithmSpec::new(Family::TripleDes)
                            .bits(168)
                            .mode(Mode::Cbc),
                    ),
                    iterations: Some(1),
                    notes: vec![(
                        "kdf.note".to_string(),
                        "NSS before 2020: HMAC-SHA-1 of the salted password, no stretching"
                            .to_string(),
                    )],
                    ..Encryption::default()
                });
            }
            matches!(
                oids::meaning(&algorithm.oid),
                Some(Meaning::Pbe { .. } | Meaning::Pbes2)
            )
            .then(|| keys::read_pbe(&algorithm))
        });
        if let Some(scheme) = scheme {
            store.scheme(scheme);
        }
    }
    store.partly_read |= data
        .get(at..)
        .is_some_and(|rest| pem::find(rest, PKCS).is_some());
    (!store.schemes.is_empty()).then_some(store)
}

/// What an entry of a Bouncy Castle keystore holds, beside certificates.
enum Entry<'a> {
    Certificate,
    /// A private key that is not encrypted
    Private(&'a [u8]),
    /// A secret key or other bytes
    Secret,
    /// A key encrypted with a password, and the certificate it belongs to
    Sealed(&'a [u8], Option<&'a [u8]>),
}

/// One entry: its name and date, the certificates with it, and the content.
fn bouncy_castle_entry<'a>(r: &mut Java<'a>, kind: u8) -> Option<(Vec<&'a [u8]>, Entry<'a>)> {
    let _alias = r.utf()?;
    r.skip(8)?;
    let count = r.u32()?;
    if count > 1000 {
        return None;
    }
    let mut chain = Vec::new();
    for _ in 0..count {
        chain.push(r.certificate()?);
    }
    let entry = match kind {
        1 => {
            chain.push(r.certificate()?);
            Entry::Certificate
        }
        2 => {
            let what = *r.0.first()?;
            r.skip(1)?;
            let (_format, _algorithm) = (r.utf()?, r.utf()?);
            let size = usize::try_from(r.u32()?).ok()?;
            let key = r.bytes(size)?;
            if what == 0 {
                Entry::Private(key)
            } else {
                Entry::Secret
            }
        }
        3 | 4 => {
            let size = usize::try_from(r.u32()?).ok()?;
            let sealed = r.bytes(size)?;
            if kind == 4 {
                Entry::Sealed(sealed, chain.first().copied())
            } else {
                Entry::Secret
            }
        }
        _ => return None,
    };
    Some((chain, entry))
}

/// The algorithm of the subject key of a certificate, to name the type of
/// the private key stored with it, or of what is encrypted for it.
pub(super) fn certificate_key(der: &[u8], depth: u32) -> Option<AlgorithmSpec> {
    // Certificate ::= SEQUENCE { tbs SEQUENCE { [0] version, serial,
    // signature, issuer, validity, subject, subjectPublicKeyInfo, ... } }
    let mut tbs = ber::sequence(der, depth)?.take(tag::SEQUENCE)?.children();
    let _version = tbs.take_context(0);
    tbs.take(tag::INTEGER)?;
    for _ in 0..4 {
        tbs.take(tag::SEQUENCE)?;
    }
    let spki = tbs.take(tag::SEQUENCE)?;
    keys::read_spki(spki.raw, depth).map(|facts| facts.spec)
}

fn emit_store(store: &Store, size_bytes: u64, occurrence: &Occurrence, out: &mut Found) {
    let mut material = MaterialAsset::new(MaterialType::Other);
    material.format = Some(store.format.to_string());
    material.size_bits = size_bytes.checked_mul(8);
    let mut references = Vec::new();
    let mut rounds = keys::Rounds::default();
    let mut add = |out: &mut Found,
                   material: &mut MaterialAsset,
                   spec: &AlgorithmSpec,
                   role: &str,
                   function: Function| {
        let reference = keys::emit_algorithm(out, spec, Basis::Read, occurrence, &[function], None);
        let related = Related::new(role, &reference);
        if !material.related.contains(&related) {
            material.related.push(related);
        }
        references.push(reference);
    };
    for scheme in &store.schemes {
        if let Some(kdf) = &scheme.kdf {
            rounds.add(kdf, scheme.iterations);
            add(
                out,
                &mut material,
                kdf,
                "keyDerivation",
                Function::Keyderive,
            );
        }
        // A scheme that was not understood is listed as an algorithm that
        // was not identified, so that it does not pass without a word.
        if let Some(cipher) = scheme
            .cipher
            .clone()
            .or_else(|| scheme.unidentified_scheme())
        {
            add(
                out,
                &mut material,
                &cipher,
                "contentEncryptionAlgorithm",
                Function::Encrypt,
            );
        }
    }
    if let Some(kdf) = &store.mac_kdf {
        add(
            out,
            &mut material,
            kdf,
            "integrityKeyDerivation",
            Function::Keyderive,
        );
    }
    if let Some(mac) = &store.mac {
        add(out, &mut material, mac, "integrityAlgorithm", Function::Tag);
    } else if let Some((_, oid)) = store
        .notes
        .iter()
        .find(|(name, _)| name == "pkcs12.mac.oid")
    {
        let unknown = AlgorithmSpec::unknown(format!(
            "integrity algorithm with the object identifier {oid}"
        ));
        add(
            out,
            &mut material,
            &unknown,
            "integrityAlgorithm",
            Function::Tag,
        );
    }
    let id = keys::public_id(format!("keystore at {}", occurrence.location).as_bytes());
    let bom_ref = format!("crypto/keystore/{id}");
    let name = occurrence
        .location
        .rsplit('/')
        .next()
        .unwrap_or(&occurrence.location);
    let mut asset = Asset::new(
        bom_ref.clone(),
        format!("{}: {name}", store.format),
        AssetKind::Material(Box::new(material)),
        Basis::Read,
        occurrence.clone(),
    )
    .with("kind", "keystore")
    .described(
        "A keystore, read without its password. It states how its keys and certificates are \
         protected; the keys themselves are not read.",
    );
    if store.uncounted {
        asset = asset.with("keystore.keys", "not counted");
    } else {
        for (name, count) in [
            ("keystore.certificates", store.certificates),
            ("keystore.encryptedPrivateKeys", store.encrypted_keys),
            ("keystore.unencryptedPrivateKeys", store.clear_keys),
            ("keystore.encryptedSafes", store.encrypted_safes),
        ] {
            asset = asset.with(name, count.to_string());
        }
    }
    if store.secret_entries > 0 {
        asset = asset.with("keystore.secretEntries", store.secret_entries.to_string());
    }
    if let Some(n) = store.mac_iterations {
        asset = asset.with("keystore.integrity.iterations", n.to_string());
    }
    asset = rounds.written_on(asset);
    for (i, scheme) in store.schemes.iter().enumerate() {
        for (key, value) in &scheme.notes {
            asset = asset.with(&format!("keystore.scheme.{i}.{key}"), value.clone());
        }
    }
    for (name, value) in &store.notes {
        asset = asset.with(name, value.clone());
    }
    out.partly_read |= store.partly_read;
    out.add(asset);
    references.sort();
    references.dedup();
    for reference in references {
        out.uses(&bom_ref, &reference);
    }
}

/// Read a keystore.
///
/// # Errors
///
/// When the file cannot be read.
pub fn read(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    let head = view.head();
    let java = matches!(be_u32(head), Some(0xFEED_FEED | 0xCECE_CECE));
    // A PFX is a SEQUENCE whose first member is the INTEGER 3.
    let pfx = head.first() == Some(&0x30) && pfx_version(head);
    let ext = view.ext().to_string();
    let named = matches!(
        ext.as_str(),
        "p12" | "pfx" | "jks" | "jceks" | "keystore" | "bks" | "ubr" | "uber" | "truststore"
    );
    // A version up to 2 and a salt of 20 bytes, as Bouncy Castle writes them.
    let castle = matches!(head, [0, 0, 0, 0..=2, 0, 0, 0, 20, ..]);
    let nss = matches!(view.name(), "key4.db" | "key3.db");
    if !java && !pfx && !named && !castle && !nss {
        return Ok(());
    }
    let rel = view.rel().to_string();
    let size = view.size();
    let occurrence = Occurrence::at(&rel).context("keystore".to_string());
    let Some(data) = view.full(cx.limits.max_file_bytes)? else {
        out.partly_read = true;
        return Ok(());
    };
    let data = zeroize::Zeroizing::new(data.to_vec());
    let mut found = Found::new();
    let store = if nss {
        nss_keys(&data, cx.limits.der_max_depth)
    } else if java {
        java_keystore(&data, cx, &occurrence, &mut found)
    } else if pfx {
        pkcs12(&data, cx, &occurrence, &mut found)
    } else {
        bouncy_castle(&data, named, cx, &occurrence, &mut found)
    };
    match store {
        Some(store) => {
            out.absorb(found);
            emit_store(&store, size, &occurrence, out);
        }
        None if named => {
            // Named as a keystore, in a format this tool does not read, or
            // damaged: said so, not guessed.
            let spec = AlgorithmSpec::unknown("keystore format not read");
            let asset = Asset::algorithm(spec, Basis::Assumed, occurrence)
                .with("read", "false")
                .with(
                    "read.reason",
                    "the file is named as a keystore, but is not PKCS#12, JKS, JCEKS or BKS",
                );
            out.add(asset);
        }
        None => {}
    }
    Ok(())
}

/// Whether the SEQUENCE at the start of `head` begins with the INTEGER 3.
fn pfx_version(head: &[u8]) -> bool {
    let mut top = ber::Prefix::new(head, 4);
    let Some((h, mut inside)) = top.enter() else {
        return false;
    };
    h.is(tag::SEQUENCE)
        && inside
            .take(tag::INTEGER)
            .and_then(|v| v.uint())
            .is_some_and(|v| v == 3)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::Limits;
    use crate::parse::derw;

    fn int(bytes: &[u8]) -> Vec<u8> {
        derw::element(0x02, bytes)
    }

    fn alg(oid: &str, params: Option<&[u8]>) -> Vec<u8> {
        let o = derw::oid(oid).unwrap();
        match params {
            Some(p) => derw::sequence(&[&o, p]),
            None => derw::sequence(&[&o]),
        }
    }

    fn octets(bytes: &[u8]) -> Vec<u8> {
        derw::element(0x04, bytes)
    }

    fn pbe_params(iterations: &[u8]) -> Vec<u8> {
        derw::sequence(&[&octets(&[1u8; 8]), &int(iterations)])
    }

    fn content_info(oid: &str, body: &[u8]) -> Vec<u8> {
        derw::sequence(&[&derw::oid(oid).unwrap(), &derw::element(0xa0, body)])
    }

    fn bag(oid: &str, value: &[u8]) -> Vec<u8> {
        derw::sequence(&[&derw::oid(oid).unwrap(), &derw::element(0xa0, value)])
    }

    fn cx(limits: &Limits) -> Ctx<'_> {
        Ctx {
            limits,
            now_unix: 1_800_000_000,
        }
    }

    /// A PFX in the shape old tools write: key under 3DES, certificates
    /// under 40-bit RC2, SHA-1 MAC with 2048 iterations.
    fn legacy_pfx() -> Vec<u8> {
        let shrouded = derw::sequence(&[
            &alg("1.2.840.113549.1.12.1.3", Some(&pbe_params(&[0x08, 0x00]))),
            &octets(&[0x42; 48]),
        ]);
        let key_safe = derw::sequence(&[&bag(OID_SHROUDED_KEY_BAG, &shrouded)]);
        let encrypted_certs = derw::sequence(&[
            &int(&[0]),
            &derw::sequence(&[
                &derw::oid(OID_DATA).unwrap(),
                &alg("1.2.840.113549.1.12.1.6", Some(&pbe_params(&[0x08, 0x00]))),
                &derw::element(0x80, &[9u8; 64]),
            ]),
        ]);
        let safes = derw::sequence(&[
            &content_info(OID_ENCRYPTED_DATA, &encrypted_certs),
            &content_info(OID_DATA, &octets(&key_safe)),
        ]);
        let mac = derw::sequence(&[
            &derw::sequence(&[
                &alg("1.3.14.3.2.26", Some(&derw::element(0x05, &[]))),
                &octets(&[7u8; 20]),
            ]),
            &octets(&[1u8; 8]),
            &int(&[0x08, 0x00]),
        ]);
        derw::sequence(&[&int(&[3]), &content_info(OID_DATA, &octets(&safes)), &mac])
    }

    #[test]
    fn a_legacy_pkcs12_states_its_weak_protection_without_a_password() {
        let der = legacy_pfx();
        let limits = Limits::default();
        let mut found = Found::new();
        let store = pkcs12(&der, &cx(&limits), &Occurrence::at("old.p12"), &mut found).unwrap();
        assert_eq!(store.encrypted_keys, 1);
        assert_eq!(store.encrypted_safes, 1);
        assert_eq!(store.mac_iterations, Some(2048));
        assert_eq!(store.mac.as_ref().unwrap().name(), "HMAC-SHA-1");
        emit_store(&store, 2000, &Occurrence::at("old.p12"), &mut found);
        let names: Vec<&str> = found.assets.iter().map(|a| a.name.as_str()).collect();
        assert!(names.contains(&"3DES-168-CBC"));
        assert!(names.contains(&"RC2-40-CBC"));
        assert!(names.contains(&"PKCS12-KDF-SHA-1"));
        assert!(names.contains(&"PKCS#12: old.p12"));
        let ks = found
            .assets
            .iter()
            .find(|a| a.name == "PKCS#12: old.p12")
            .unwrap();
        assert_eq!(
            ks.properties.get("protection.kdf.iterations").unwrap(),
            "2048"
        );
        assert_eq!(
            ks.properties.get("keystore.encryptedPrivateKeys").unwrap(),
            "1"
        );
        assert!(!format!("{found:?}").contains("66, 66, 66, 66"));
    }

    #[test]
    fn an_unencrypted_key_in_a_pkcs12_is_found() {
        let rsa = {
            let mut n = vec![0x00, 0xc5];
            n.extend(std::iter::repeat_n(0x5a, 255));
            let f = int(&[0x42; 8]);
            derw::sequence(&[
                &int(&[0]),
                &int(&n),
                &int(&[1, 0, 1]),
                &f,
                &f,
                &f,
                &f,
                &f,
                &f,
            ])
        };
        let pkcs8 = derw::sequence(&[
            &int(&[0]),
            &alg("1.2.840.113549.1.1.1", Some(&derw::element(0x05, &[]))),
            &octets(&rsa),
        ]);
        let safe = derw::sequence(&[&bag(OID_KEY_BAG, &pkcs8)]);
        let safes = derw::sequence(&[&content_info(OID_DATA, &octets(&safe))]);
        let der = derw::sequence(&[&int(&[3]), &content_info(OID_DATA, &octets(&safes))]);
        let limits = Limits::default();
        let mut found = Found::new();
        let store = pkcs12(&der, &cx(&limits), &Occurrence::at("bad.p12"), &mut found).unwrap();
        assert_eq!(store.clear_keys, 1);
        assert!(store
            .notes
            .contains(&("pkcs12.mac".to_string(), "none".to_string())));
        let key = found
            .assets
            .iter()
            .find(|a| a.name == "RSA-2048 private key")
            .unwrap();
        assert_eq!(key.properties.get("protection").unwrap(), "none");
    }

    #[test]
    fn a_broken_bag_or_unknown_bag_cannot_be_a_complete_read() {
        for id in [OID_KEY_BAG, OID_SHROUDED_KEY_BAG, OID_CERT_BAG, "1.2.3.99"] {
            let mut store = Store::default();
            let broken = derw::sequence(&[&bag(id, &octets(&[]))]);
            safe_contents(
                &broken,
                &mut store,
                0,
                &cx(&Limits::default()),
                &Occurrence::at("t.p12"),
                &mut Found::new(),
            );
            assert!(store.partly_read, "{id}");
        }
    }

    #[test]
    fn unknown_protections_on_different_bags_stay_distinct() {
        let mut store = Store::default();
        let mut found = Found::new();
        let protected = |oid| {
            bag(
                OID_SHROUDED_KEY_BAG,
                &derw::sequence(&[&alg(oid, None), &octets(&[1; 8])]),
            )
        };
        let contents = derw::sequence(&[&protected("1.2.3.99"), &protected("1.2.3.98")]);
        safe_contents(
            &contents,
            &mut store,
            0,
            &cx(&Limits::default()),
            &Occurrence::at("t.p12"),
            &mut found,
        );
        assert_eq!(store.schemes.len(), 2);
        for oid in ["1.2.3.99", "1.2.3.98"] {
            assert!(found.assets.iter().any(|a| a.name.contains(oid)));
        }
    }

    #[test]
    fn pbmac1_keeps_both_the_derivation_and_an_unidentified_mac() {
        let params = derw::sequence(&[
            &alg("1.2.840.113549.1.5.12", Some(&pbe_params(&[42]))),
            &alg("1.2.3.99", None),
        ]);
        let info = derw::sequence(&[
            &alg("1.2.840.113549.1.5.14", Some(&params)),
            &octets(&[0; 16]),
        ]);
        let data = derw::sequence(&[&info, &octets(&[1; 8])]);
        let mut store = Store::default();
        mac_data(&ber::parse(&data, 16).unwrap().0, &mut store);
        assert_eq!(store.mac_iterations, Some(42));
        let mut found = Found::new();
        emit_store(&store, 100, &Occurrence::at("t.p12"), &mut found);
        assert!(found.assets.iter().any(|a| a.name.contains("1.2.3.99")));
        assert!(found.assets.iter().any(|a| a.name.starts_with("PBKDF2")));
    }

    #[test]
    fn what_is_not_a_pfx_is_not_read_as_one() {
        let limits = Limits::default();
        let mut found = Found::new();
        let occ = Occurrence::at("x");
        assert!(pkcs12(&[], &cx(&limits), &occ, &mut found).is_none());
        let wrong_version = derw::sequence(&[&int(&[2]), &derw::sequence(&[])]);
        assert!(pkcs12(&wrong_version, &cx(&limits), &occ, &mut found).is_none());
        assert!(!pfx_version(&[0x30, 0x03, 0x02, 0x01, 0x02]));
        assert!(pfx_version(&[
            0x30, 0x82, 0x10, 0x00, 0x02, 0x01, 0x03, 0x30
        ]));
    }

    fn utf(s: &str) -> Vec<u8> {
        let mut out = u16::try_from(s.len()).unwrap().to_be_bytes().to_vec();
        out.extend_from_slice(s.as_bytes());
        out
    }

    #[test]
    fn a_jks_states_its_key_protector() {
        let protected = derw::sequence(&[&alg(OID_JKS_KEY_PROTECTOR, None), &octets(&[0x42; 40])]);
        let mut data = 0xFEED_FEEDu32.to_be_bytes().to_vec();
        data.extend(2u32.to_be_bytes());
        data.extend(1u32.to_be_bytes());
        data.extend(1u32.to_be_bytes());
        data.extend(utf("mykey"));
        data.extend([0u8; 8]);
        data.extend(u32::try_from(protected.len()).unwrap().to_be_bytes());
        data.extend(&protected);
        data.extend(0u32.to_be_bytes());
        data.extend([0u8; 20]);
        let limits = Limits::default();
        let mut found = Found::new();
        let store =
            java_keystore(&data, &cx(&limits), &Occurrence::at("a.jks"), &mut found).unwrap();
        assert_eq!(store.format, "Java keystore (JKS)");
        assert_eq!(store.encrypted_keys, 1);
        assert!(!store.partly_read);
        emit_store(&store, 100, &Occurrence::at("a.jks"), &mut found);
        let names: Vec<&str> = found.assets.iter().map(|a| a.name.as_str()).collect();
        assert!(names.contains(&"JKS-KeyProtector-SHA-1"));
        assert!(names.contains(&"SHA-1"));
        assert!(names.contains(&"Java keystore (JKS): a.jks"));
    }

    #[test]
    fn a_cut_java_keystore_is_partly_read_and_other_magic_is_refused() {
        let mut data = 0xCECE_CECEu32.to_be_bytes().to_vec();
        data.extend(2u32.to_be_bytes());
        data.extend(3u32.to_be_bytes());
        data.extend(1u32.to_be_bytes());
        let limits = Limits::default();
        let mut found = Found::new();
        let store =
            java_keystore(&data, &cx(&limits), &Occurrence::at("a.jceks"), &mut found).unwrap();
        assert_eq!(store.format, "Java keystore (JCEKS)");
        assert!(store.partly_read);
        assert!(java_keystore(
            &[1, 2, 3, 4, 0, 0, 0, 2, 0, 0, 0, 0],
            &cx(&limits),
            &Occurrence::at("x"),
            &mut found
        )
        .is_none());
    }

    #[test]
    fn a_java_keystore_with_more_entries_than_are_read_says_so() {
        let mut data = 0xFEED_FEEDu32.to_be_bytes().to_vec();
        data.extend(2u32.to_be_bytes());
        data.extend((MAX_ENTRIES + 1).to_be_bytes());
        let limits = Limits::default();
        let mut found = Found::new();
        let store =
            java_keystore(&data, &cx(&limits), &Occurrence::at("a.jks"), &mut found).unwrap();
        assert!(store.partly_read);
    }

    /// A keystore of Bouncy Castle with these entries, each already encoded.
    fn castle(version: u8, entries: &[Vec<u8>]) -> Vec<u8> {
        let mut data = vec![0, 0, 0, version, 0, 0, 0, 20];
        data.extend([0x11; 20]);
        data.extend(1500u32.to_be_bytes());
        for entry in entries {
            data.extend(entry);
        }
        data
    }

    /// An entry without certificates.
    fn castle_entry(kind: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![kind];
        out.extend(utf("mykey"));
        out.extend([0; 12]);
        out.extend(content);
        out
    }

    fn sized(content: &[u8]) -> Vec<u8> {
        let mut out = u32::try_from(content.len()).unwrap().to_be_bytes().to_vec();
        out.extend_from_slice(content);
        out
    }

    /// Certificates as Java and Bouncy Castle write them: how many, and each
    /// with its type and its size.
    fn chain(certificates: &[Vec<u8>]) -> Vec<u8> {
        let count = u32::try_from(certificates.len()).unwrap();
        let mut out = count.to_be_bytes().to_vec();
        for certificate in certificates {
            out.extend(utf("X.509"));
            out.extend(sized(certificate));
        }
        out
    }

    /// A Java keystore of private keys, each with its certificates.
    fn java(magic: u32, scheme: &str, keys: &[(u8, Vec<Vec<u8>>)]) -> Vec<u8> {
        let mut data = magic.to_be_bytes().to_vec();
        data.extend(2u32.to_be_bytes());
        data.extend(u32::try_from(keys.len()).unwrap().to_be_bytes());
        for (filler, certificates) in keys {
            data.extend(1u32.to_be_bytes());
            data.extend(utf("mykey"));
            data.extend([0u8; 8]);
            let salted = pbe_params(&[0x07]);
            data.extend(sized(&derw::sequence(&[
                &alg(scheme, Some(&salted)),
                &octets(&[*filler; 40]),
            ])));
            data.extend(chain(certificates));
        }
        data.extend([0u8; 20]);
        data
    }

    /// The private keys of a file as a report has them: the name of each
    /// entry, how many algorithms it is said to have, and its places.
    fn private_keys(name: &str, data: Vec<u8>) -> Vec<(String, usize, Vec<String>)> {
        let limits = Limits::default();
        let mut view = FileView::from_bytes(name, data, &limits);
        let mut found = Found::new();
        read(&mut view, &cx(&limits), &mut found).unwrap();
        assert!(!found.partly_read, "{name}");
        let mut inventory = crate::model::Inventory::new(100);
        inventory.absorb(found);
        inventory.finish();
        let mut keys: Vec<(String, usize, Vec<String>)> = inventory
            .assets()
            .filter(|asset| asset.bom_ref.starts_with("crypto/private-key/"))
            .map(|asset| {
                let AssetKind::Material(material) = &asset.kind else {
                    panic!("{} is no key", asset.name)
                };
                let algorithms = material.related.iter().filter(|r| r.role == "algorithm");
                let places = asset.occurrences.iter();
                (
                    asset.name.clone(),
                    algorithms.count(),
                    places.filter_map(|place| place.context.clone()).collect(),
                )
            })
            .collect();
        keys.sort_by(|a, b| a.2.cmp(&b.2));
        keys
    }

    #[test]
    fn each_private_key_of_a_keystore_is_an_entry_of_its_own() {
        let owner = || vec![x509::tests::certificate_with(&[])];
        let place = |n: u8, how: &str| format!("encrypted private key {n} in keystore, {how}");
        let unnamed = "private key (encrypted key, type not read)";
        // The first key has a certificate, which names its type. The second
        // is another key. The third is the first once more.
        let keys = [(0x42, owner()), (0x43, Vec::new()), (0x42, owner())];
        let sealed = |filler: u8| {
            let key = [
                &[0, 0, 0, 20][..],
                &[0x22; 20],
                &[0, 0, 5, 0],
                &[filler; 40],
            ]
            .concat();
            sized(&key)
        };
        let castled = |n: u8| {
            let mut out = vec![4];
            out.extend(utf("mykey"));
            out.extend([0; 8]);
            out.extend(chain(&owner()));
            out.extend(sealed(n));
            out
        };
        let end = [vec![0], vec![0x33; 20]].concat();
        for (name, data, how, second) in [
            (
                "store.jks",
                java(0xFEED_FEED, OID_JKS_KEY_PROTECTOR, &keys),
                "encrypted (JKS-KeyProtector-SHA-1)",
                unnamed,
            ),
            (
                "store.jceks",
                java(0xCECE_CECE, OID_JCEKS_PBE, &keys),
                "encrypted (3DES-168-CBC, PBKDF1-MD5, 7 iterations)",
                unnamed,
            ),
            (
                "store.bks",
                castle(2, &[castled(0x42), castled(0x43), castled(0x42), end]),
                "encrypted (3DES-168-CBC, PKCS12-KDF-SHA-1, 1280 iterations)",
                "EC-P-256 private key",
            ),
        ] {
            assert_eq!(
                private_keys(name, data),
                [
                    (
                        "EC-P-256 private key".to_string(),
                        1,
                        vec![place(1, how), place(3, how)]
                    ),
                    (second.to_string(), 1, vec![place(2, how)]),
                ],
                "{name}"
            );
        }
        // PKCS #12: the certificates lie in bags of their own, so the types
        // of the keys are not known.
        let shrouded = |filler: u8| {
            let scheme = alg("1.2.840.113549.1.12.1.3", Some(&pbe_params(&[0x08, 0x00])));
            let key = derw::sequence(&[&scheme, &octets(&[filler; 48])]);
            bag(OID_SHROUDED_KEY_BAG, &key)
        };
        let how = "encrypted (3DES-168-CBC, PKCS12-KDF-SHA-1, 2048 iterations)";
        let store = |bags: &[Vec<u8>]| {
            let bags: Vec<&[u8]> = bags.iter().map(Vec::as_slice).collect();
            let safe = content_info(OID_DATA, &octets(&derw::sequence(&bags)));
            let safes = octets(&derw::sequence(&[&safe]));
            derw::sequence(&[&int(&[3]), &content_info(OID_DATA, &safes)])
        };
        assert_eq!(
            private_keys(
                "store.p12",
                store(&[shrouded(1), shrouded(2), shrouded(1), shrouded(3)])
            ),
            [
                (unnamed.to_string(), 1, vec![place(1, how), place(3, how)]),
                (unnamed.to_string(), 1, vec![place(2, how)]),
                (unnamed.to_string(), 1, vec![place(4, how)]),
            ]
        );
        // One key: one entry, as before.
        assert_eq!(
            private_keys("one.p12", store(&[shrouded(1)])),
            [(unnamed.to_string(), 1, vec![place(1, how)])]
        );
    }

    #[test]
    fn a_key_database_of_nss_states_how_its_keys_are_encrypted() {
        let limits = Limits::default();
        let scan = |name: &str, data: &[u8]| {
            let mut view = FileView::from_bytes(name, data.to_vec(), &limits);
            let mut found = Found::new();
            read(&mut view, &cx(&limits), &mut found).unwrap();
            found
        };
        let sealed = |oid: &str| {
            let scheme = alg(oid, Some(&pbe_params(&[0x01])));
            derw::sequence(&[&scheme, &octets(&[0x42; 24])])
        };
        let mut data = b"SQLite format 3\0 and pages".to_vec();
        for _ in 0..6 {
            data.extend(sealed(OID_NSS_3DES));
            data.extend([0; 9]);
        }
        let found = scan("key4.db", &data);
        let store = found
            .assets
            .iter()
            .find(|a| a.name == "NSS key database: key4.db")
            .unwrap();
        assert_eq!(store.properties["keystore.keys"], "not counted");
        assert!(!store
            .properties
            .contains_key("keystore.encryptedPrivateKeys"));
        let names: Vec<String> = found
            .assets
            .iter()
            .filter_map(|a| a.spec().map(AlgorithmSpec::name))
            .collect();
        assert_eq!(names, ["EVP_BytesToKey-SHA-1", "3DES-168-CBC"]);
        // Without a scheme nothing is claimed here: the reader that goes by
        // names says what the file is.
        assert!(scan("key3.db", &[7; 400]).assets.is_empty());
    }

    #[test]
    fn a_keystore_of_bouncy_castle_states_its_protection() {
        let limits = Limits::default();
        let open = |name: &str, data: &[u8]| {
            let mut view = FileView::from_bytes(name, data.to_vec(), &limits);
            let mut found = Found::new();
            read(&mut view, &cx(&limits), &mut found).unwrap();
            found
        };
        let sealed = [&[0, 0, 0, 20][..], &[0x22; 20], &[0, 0, 5, 0], &[0x42; 40]].concat();
        let key = [&[0u8][..], &utf("PKCS#8"), &utf("RSA"), &sized(&[0x42; 30])].concat();
        let end = [vec![0], vec![0x33; 20]].concat();
        let entries = [
            castle_entry(4, &sized(&sealed)),
            castle_entry(3, &sized(&[0x42; 16])),
            end.clone(),
        ];
        let named = |found: &Found| -> Vec<String> {
            let mut names: Vec<String> = found
                .assets
                .iter()
                .filter_map(|asset| asset.spec().map(AlgorithmSpec::name))
                .collect();
            names.sort();
            names.dedup();
            names
        };
        let found = open("cacerts.bin", &castle(2, &entries));
        assert_eq!(
            named(&found),
            ["3DES-168-CBC", "HMAC-SHA-1", "PKCS12-KDF-SHA-1"]
        );
        let store = found
            .assets
            .iter()
            .find(|a| a.name == "Bouncy Castle keystore (BKS): cacerts.bin")
            .unwrap();
        assert_eq!(store.properties["keystore.secretEntries"], "2");
        assert_eq!(store.properties["keystore.integrity.iterations"], "1500");
        assert_eq!(store.properties["protection.kdf.iterations"], "1280");
        assert!(!found.partly_read);
        // Up to version 1 the key of the integrity check has 16 bits.
        let old = open("old.bks", &castle(1, &entries));
        let mut inventory = crate::model::Inventory::new(100);
        inventory.absorb(old);
        inventory.finish();
        crate::assess::assess(&mut inventory);
        assert!(inventory
            .findings
            .iter()
            .any(|f| f.rule == "weak/key-size" && f.message.contains("16")));
        // A private key that is not encrypted, here one that is damaged.
        let clear = open("old.bks", &castle(1, &[castle_entry(2, &key), end]));
        assert!(clear.partly_read);
        // Encrypted as a whole.
        let whole = [castle(1, &[]), vec![0xA5; 64]].concat();
        assert_eq!(
            named(&open("store.ubr", &whole)),
            ["PKCS12-KDF-SHA-1", "Twofish-256-CBC"]
        );
        assert!(open("data.bin", &whole).assets.is_empty());
        // Named as one, and nothing of the kind.
        let other = open(
            "notes.bks",
            b"\0\0\0\x07 something else that is long enough",
        );
        assert_eq!(other.assets[0].properties["read"], "false");
    }

    /// What a report says of a keystore: the entry of the store itself, its
    /// derivations with their roles, and its findings on hashes and rounds.
    struct Said {
        properties: std::collections::BTreeMap<String, String>,
        derivations: Vec<String>,
        rounds: Vec<String>,
        sha1: Vec<String>,
        partly_read: bool,
    }

    fn said(name: &str, data: &[u8]) -> Said {
        let limits = Limits::default();
        let mut view = FileView::from_bytes(name, data.to_vec(), &limits);
        let mut found = Found::new();
        read(&mut view, &cx(&limits), &mut found).unwrap();
        let partly_read = found.partly_read;
        let mut inventory = crate::model::Inventory::new(100);
        inventory.absorb(found);
        inventory.finish();
        crate::assess::assess(&mut inventory);
        let store = inventory
            .assets()
            .find(|asset| asset.bom_ref.starts_with("crypto/keystore/"))
            .unwrap();
        let AssetKind::Material(material) = &store.kind else {
            panic!("no material")
        };
        let derivations = material
            .related
            .iter()
            .filter(|related| related.role.to_lowercase().contains("derivation"))
            .map(|related| {
                let name = &inventory.get(&related.reference).unwrap().name;
                format!("{} {name}", related.role)
            })
            .collect();
        let messages = |rule: &str| -> Vec<String> {
            inventory
                .findings
                .iter()
                .filter(|found| found.rule == rule && found.asset == store.bom_ref)
                .map(|found| found.message.clone())
                .collect()
        };
        Said {
            properties: store.properties.clone().into_iter().collect(),
            derivations,
            rounds: messages("protection/low-iteration-count"),
            sha1: messages(crate::assess::HASH_FUNCTION_ENDS),
            partly_read,
        }
    }

    const SHA1: &str = "1.3.14.3.2.26";
    const SHA256: &str = "2.16.840.1.101.3.4.2.1";
    const PBE_3DES: &str = "1.2.840.113549.1.12.1.3";

    fn count(rounds: u32) -> Vec<u8> {
        let mut bytes = vec![0];
        bytes.extend(rounds.to_be_bytes());
        while bytes.len() > 1 && bytes[0] == 0 && bytes[1] < 0x80 {
            bytes.remove(0);
        }
        int(&bytes)
    }

    fn pbkdf2(prf: &str, rounds: u32) -> Vec<u8> {
        let params = derw::sequence(&[&octets(&[1; 8]), &count(rounds), &alg(prf, None)]);
        alg("1.2.840.113549.1.5.12", Some(&params))
    }

    const HMAC_SHA1: &str = "1.2.840.113549.2.7";
    const HMAC_SHA256: &str = "1.2.840.113549.2.9";

    fn pbes2(rounds: u32) -> Vec<u8> {
        let cipher = alg("2.16.840.1.101.3.4.1.42", Some(&octets(&[0; 16])));
        let params = derw::sequence(&[&pbkdf2(HMAC_SHA256, rounds), &cipher]);
        alg("1.2.840.113549.1.5.13", Some(&params))
    }

    fn pbe_3des(rounds: u32) -> Vec<u8> {
        let params = derw::sequence(&[&octets(&[1; 8]), &count(rounds)]);
        alg(PBE_3DES, Some(&params))
    }

    /// A file with a sealed key under each scheme, and what follows it.
    fn pfx(schemes: &[Vec<u8>], mac: &[u8]) -> Vec<u8> {
        let bags: Vec<u8> = schemes
            .iter()
            .flat_map(|scheme| {
                let sealed = derw::sequence(&[scheme, &octets(&[0x42; 48])]);
                bag(OID_SHROUDED_KEY_BAG, &sealed)
            })
            .collect();
        let safes = derw::sequence(&[&content_info(OID_DATA, &octets(&derw::sequence(&[&bags])))]);
        derw::sequence(&[&int(&[3]), &content_info(OID_DATA, &octets(&safes)), mac])
    }

    /// `MacData` with what stands behind the salt.
    fn mac_of(algorithm: &[u8], behind: &[u8]) -> Vec<u8> {
        let info = derw::sequence(&[algorithm, &octets(&[7; 20])]);
        derw::sequence(&[&info, &octets(&[1; 8]), behind])
    }

    fn mac(hash: &str, rounds: u32) -> Vec<u8> {
        mac_of(&alg(hash, None), &count(rounds))
    }

    fn pbmac1(rounds: u32) -> Vec<u8> {
        let params = derw::sequence(&[&pbkdf2(HMAC_SHA1, rounds), &alg(HMAC_SHA256, None)]);
        mac_of(&alg("1.2.840.113549.1.5.14", Some(&params)), &count(1))
    }

    fn few(what: &str) -> Vec<String> {
        vec![format!(
            "The password-based protection uses {what}, below the recommended minimum of 1000."
        )]
    }

    #[test]
    fn the_key_of_the_integrity_check_has_its_derivation_listed() {
        // Enough rounds everywhere: the derivation is listed, nothing said.
        let old = said("a.p12", &pfx(&[pbes2(50_000)], &mac(SHA1, 50_000)));
        assert_eq!(
            old.derivations,
            [
                "keyDerivation PBKDF2-SHA-256",
                "integrityKeyDerivation PKCS12-KDF-SHA-1"
            ]
        );
        assert_eq!(old.properties["pkcs12.mac.kdf"], "PKCS12-KDF-SHA-1");
        assert_eq!(old.properties["keystore.integrity.iterations"], "50000");
        assert_eq!(old.properties["protection.kdf.iterations"], "50000");
        assert!(!old.properties.contains_key(keys::ROUNDS_BY_FUNCTION));
        assert!(old.rounds.is_empty() && !old.partly_read);
        assert_eq!(old.sha1.len(), 1);
        assert!(
            old.sha1[0].ends_with("Here: HMAC-SHA-1, PKCS12-KDF-SHA-1."),
            "{:?}",
            old.sha1
        );
        let usual = said("a.p12", &pfx(&[pbes2(2048)], &mac(SHA256, 2048)));
        assert_eq!(
            usual.derivations,
            [
                "keyDerivation PBKDF2-SHA-256",
                "integrityKeyDerivation PKCS12-KDF-SHA-256"
            ]
        );
        assert!(usual.rounds.is_empty() && usual.sha1.is_empty());
        // Without a check nothing is said about one.
        let none = said("a.p12", &pfx(&[pbes2(2048)], &[]));
        assert_eq!(none.derivations, ["keyDerivation PBKDF2-SHA-256"]);
        assert_eq!(none.properties["pkcs12.mac"], "none");
    }

    #[test]
    fn few_rounds_of_the_integrity_check_are_said() {
        let strong = pbes2(200_000);
        let rounds = |mac: &[u8]| said("a.p12", &pfx(std::slice::from_ref(&strong), mac)).rounds;
        assert_eq!(
            rounds(&mac(SHA256, 100)),
            few("PKCS12-KDF-SHA-256 with 100 iterations for the integrity check")
        );
        assert!(rounds(&mac(SHA256, 1000)).is_empty());
        assert_eq!(rounds(&mac(SHA256, 999)).len(), 1);
        // The count left out is one round.
        assert_eq!(
            rounds(&mac_of(&alg(SHA256, None), &[])),
            few("PKCS12-KDF-SHA-256 with 1 iteration for the integrity check")
        );
        // PBMAC1 has its own count. The one of `MacData` is not used.
        assert!(rounds(&pbmac1(2048)).is_empty());
        assert_eq!(
            rounds(&pbmac1(100)),
            few("PBKDF2-SHA-1 with 100 iterations for the integrity check")
        );
        assert_eq!(
            said("a.p12", &pfx(&[pbes2(100)], &pbmac1(100))).rounds,
            few(
                "PBKDF2-SHA-256 with 100 iterations and PBKDF2-SHA-1 with 100 iterations for \
                 the integrity check"
            )
        );
    }

    #[test]
    fn a_damaged_integrity_check_is_said_and_its_rounds_are_not_guessed() {
        let hash = alg(SHA256, None);
        for behind in [
            int(&[0xff]),        // below zero
            int(&[0x7f; 9]),     // more than 64 bits
            octets(&[8, 0]),     // no number
            vec![0x02, 0x04, 8], // cut off
        ] {
            let found = said("a.p12", &pfx(&[pbes2(2048)], &mac_of(&hash, &behind)));
            assert!(found.partly_read, "{behind:?}");
            assert!(!found
                .properties
                .contains_key("keystore.integrity.iterations"));
            assert!(found.rounds.is_empty(), "{behind:?}");
        }
        // Something else in the place of the check is not "no check".
        for other in [octets(&[1; 4]), vec![0x30, 0x20, 1]] {
            let found = said("a.p12", &pfx(&[pbes2(2048)], &other));
            assert!(found.partly_read, "{other:?}");
            assert!(!found.properties.contains_key("pkcs12.mac"));
        }
        // A file that is cut off anywhere is never read as a whole one.
        let whole = pfx(&[pbes2(2048)], &mac(SHA256, 2048));
        for end in 5..whole.len() {
            let limits = Limits::default();
            let mut view = FileView::from_bytes("a.p12", whole[..end].to_vec(), &limits);
            let mut found = Found::new();
            read(&mut view, &cx(&limits), &mut found).unwrap();
            assert_eq!(found.assets.len(), 1, "{end}");
            assert_eq!(found.assets[0].properties["read"], "false", "{end}");
        }
    }

    #[test]
    fn each_count_of_rounds_is_said_with_its_own_function() {
        let check = mac(SHA256, 2048);
        for schemes in [
            [pbes2(200_000), pbe_3des(100)],
            [pbe_3des(100), pbes2(200_000)],
        ] {
            let found = said("a.p12", &pfx(&schemes, &check));
            assert_eq!(found.rounds, few("PKCS12-KDF-SHA-1 with 100 iterations"));
            assert_eq!(found.properties["protection.kdf.iterations"], "100");
        }
        let found = said("a.p12", &pfx(&[pbes2(200_000), pbe_3des(100)], &check));
        assert_eq!(
            found.properties[keys::ROUNDS_BY_FUNCTION],
            "PBKDF2-SHA-256: 200000; PKCS12-KDF-SHA-1: 100"
        );
        // One function with two counts: the fewest count.
        let twice = said("a.p12", &pfx(&[pbes2(5000), pbes2(300)], &check));
        assert_eq!(twice.rounds, few("PBKDF2-SHA-256 with 300 iterations"));
        assert!(!twice.properties.contains_key(keys::ROUNDS_BY_FUNCTION));
        let both = said("a.p12", &pfx(&[pbes2(300), pbe_3des(100)], &check));
        assert_eq!(
            both.rounds,
            few("PBKDF2-SHA-256 with 300 iterations and PKCS12-KDF-SHA-1 with 100 iterations")
        );
    }

    #[test]
    fn a_bouncy_castle_store_lists_the_derivation_of_its_check() {
        let end = [vec![0], vec![0x33; 20]].concat();
        let mut data = castle(2, &[end]);
        let usual = said("a.bks", &data);
        assert_eq!(
            usual.derivations,
            ["integrityKeyDerivation PKCS12-KDF-SHA-1"]
        );
        assert!(usual.rounds.is_empty());
        data[28..32].copy_from_slice(&100u32.to_be_bytes());
        assert_eq!(
            said("a.bks", &data).rounds,
            few("PKCS12-KDF-SHA-1 with 100 iterations for the integrity check")
        );
    }
}
