//! Certificates that Linux is told not to trust. They are not in use, so they
//! are counted and not listed, as those of a store `Disallowed` of Windows and
//! of a list `dbx` of UEFI are.
//!
//! Three things say it, by the source of p11-kit (`trust/parser.c` and
//! `trust/token.c`) and by update-ca-trust(8):
//!
//! * the folder `blocklist` beside the anchors: "Each certificate will be
//!   treated as distrusted for all purposes". It was named `blacklist` before;
//! * `x-distrusted: true` in an object of a `.p11-kit` file;
//! * the trust settings that OpenSSL writes behind a certificate
//!   (`X509_CERT_AUX`), when they leave no use: a list of trusted uses of which
//!   none is left once the refused ones are taken out, or every use refused.
//!   One that is refused for some uses only stays in use for others.

use super::keys;
use crate::fsio::FileView;
use crate::model::{Asset, AssetKind, Basis, Found, MaterialAsset, MaterialType, Occurrence};
use crate::parse::ber;
use std::collections::BTreeSet;
use std::ops::Range;

/// The folders that hold a `blocklist`, by the ends of their paths.
const PLACES: [&str; 4] = [
    "ca-trust/source",
    "pki/ca-trust-source",
    "ca-certificates/trust-source",
    "pki/trust",
];

/// Any use of a certificate (`anyExtendedKeyUsage`, RFC 5280, 4.2.1.12).
const ANY_USE: &str = "2.5.29.37.0";

/// The forbidden certificates of one file: the first place, and which.
#[derive(Default)]
pub(super) struct Forbidden {
    first: Option<Occurrence>,
    ids: BTreeSet<String>,
    said_by: BTreeSet<&'static str>,
}

impl Forbidden {
    /// Take the certificates out of what was found, with their keys and their
    /// algorithms. False, and nothing is taken, when there is none, or when
    /// something else stands beside them.
    pub(super) fn take(&mut self, found: &mut Found, said_by: &'static str) -> bool {
        let of_certificates = |asset: &Asset| match &asset.kind {
            AssetKind::Certificate(_) | AssetKind::Algorithm(_) => true,
            AssetKind::Material(material) => material.kind == MaterialType::PublicKey,
            _ => false,
        };
        let certificates = || {
            let assets = found.assets.iter();
            assets.filter(|asset| matches!(asset.kind, AssetKind::Certificate(_)))
        };
        let read = |asset: &Asset| asset.properties.get("read").is_none_or(|v| v != "false");
        if certificates().next().is_none()
            || !certificates().all(read)
            || !found.assets.iter().all(of_certificates)
        {
            return false;
        }
        for certificate in certificates() {
            self.ids.insert(certificate.bom_ref.clone());
            if self.first.is_none() {
                self.first = certificate.occurrences.first().cloned();
            }
        }
        self.said_by.insert(said_by);
        found.assets.clear();
        found.relations.clear();
        true
    }

    /// One entry for the file, when it has any.
    pub(super) fn report(self, rel: &str, out: &mut Found) {
        let Some(first) = self.first else {
            return;
        };
        let count = self.ids.len();
        let what = if count == 1 {
            "certificate"
        } else {
            "certificates"
        };
        let said_by: Vec<&str> = self.said_by.into_iter().collect();
        let mut material = MaterialAsset::new(MaterialType::Other);
        material.format = Some("X.509".to_string());
        let id = keys::public_id(format!("forbidden certificates at {rel}").as_bytes());
        out.add(
            Asset::new(
                format!("crypto/forbidden-certificates/{id}"),
                format!("Forbidden certificates: {count} {what}"),
                AssetKind::Material(Box::new(material)),
                Basis::Read,
                first,
            )
            .with("kind", "forbidden-certificates")
            .with("forbidden.certificates", count.to_string())
            .with("forbidden.by", said_by.join(", "))
            .described(
                "Certificates that this system is told not to trust. They are counted, not \
                 listed one by one.",
            ),
        );
    }
}

/// Whether a file lies in a folder for forbidden certificates.
fn is_in_a_blocklist(rel: &str) -> bool {
    let Some((folder, _)) = rel.rsplit_once('/') else {
        return false;
    };
    let above = ["/blocklist", "/blacklist"]
        .iter()
        .find_map(|name| folder.strip_suffix(name));
    above.is_some_and(|above| {
        PLACES.iter().any(|place| {
            above
                .strip_suffix(place)
                .is_some_and(|rest| rest.is_empty() || rest.ends_with('/'))
        })
    })
}

/// Count what was found in a file of a folder for forbidden certificates.
pub(super) fn by_folder(view: &FileView, found: &mut Found) {
    if !is_in_a_blocklist(view.place()) {
        return;
    }
    let mut forbidden = Forbidden::default();
    if forbidden.take(found, "folder") {
        forbidden.report(view.rel(), found);
    }
}

/// What the trust settings behind a certificate say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Refused {
    No,
    ForSomeUses,
    ForAll,
}

/// Read the trust settings that OpenSSL writes behind a certificate.
pub(super) fn trust_settings(block: &[u8], depth: u32) -> Refused {
    let settings = ber::parse(block, depth)
        .and_then(|(_, behind)| ber::parse(behind, depth))
        .map(|(settings, _)| settings);
    let Some(settings) = settings.filter(|s| s.class == 0 && s.number == 16) else {
        return Refused::No;
    };
    let mut trusted: Option<BTreeSet<String>> = None;
    let mut refused = BTreeSet::new();
    let mut members = settings.children();
    while let Some(member) = members.next() {
        let mut uses = BTreeSet::new();
        let mut list = member.children();
        while let Some(of) = list.next() {
            uses.extend(of.oid());
        }
        match (member.class, member.number) {
            (0, 16) => trusted = Some(uses),
            (2, 0) => refused = uses,
            _ => {}
        }
    }
    let nothing_left = trusted.is_some_and(|uses| uses.is_subset(&refused));
    if nothing_left || refused.contains(ANY_USE) {
        Refused::ForAll
    } else if refused.is_empty() {
        Refused::No
    } else {
        Refused::ForSomeUses
    }
}

/// The lines of the objects of a `.p11-kit` file that are marked as not
/// trusted. Of a name that is set twice the last one counts.
pub(super) fn marked_objects(text: &[u8]) -> Vec<Range<u32>> {
    let mut objects = Vec::new();
    let (mut start, mut marked, mut line) = (None, false, 0u32);
    for row in text.split(|byte| *byte == b'\n') {
        line = line.saturating_add(1);
        let row = row.trim_ascii();
        if row.starts_with(b"[") {
            if let Some(start) = start.filter(|_| marked) {
                objects.push(start..line);
            }
            start = (row == b"[p11-kit-object-v1]").then_some(line);
            marked = false;
        } else if start.is_some() {
            if let Some(value) = row.strip_prefix(b"x-distrusted") {
                if let Some(value) = value.trim_ascii().strip_prefix(b":") {
                    marked = value.trim_ascii() == b"true";
                }
            }
        }
    }
    if let Some(start) = start.filter(|_| marked) {
        objects.push(start..line.saturating_add(1));
    }
    objects
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsio::FileView;
    use crate::limits::Limits;
    use crate::parse::derw;
    use crate::readers::x509::tests::certificate_with;
    use crate::readers::{read_file, Ctx};
    use base64::Engine;

    const SERVER: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 3, 1];
    const MAIL: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 3, 4];
    const ANY: &[u8] = &[0x55, 0x1d, 0x25, 0];

    fn pem(label: &str, der: &[u8]) -> String {
        let text = base64::engine::general_purpose::STANDARD.encode(der);
        let lines: Vec<&str> = text
            .as_bytes()
            .chunks(64)
            .map(|line| std::str::from_utf8(line).unwrap())
            .collect();
        format!(
            "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
            lines.join("\n")
        )
    }

    fn found(rel: &str, data: &[u8]) -> Found {
        let limits = Limits::default();
        let cx = Ctx {
            limits: &limits,
            now_unix: 1_790_000_000,
        };
        let mut view = FileView::from_bytes(rel, data.to_vec(), &limits);
        read_file(&mut view, &cx).0
    }

    /// The names of what is listed besides algorithms, and the lines.
    fn told(found: &Found) -> Vec<(String, Option<u32>)> {
        let assets = found.assets.iter();
        assets
            .filter(|a| !matches!(a.kind, AssetKind::Algorithm(_)))
            .filter(|a| !a.name.contains("public key"))
            .map(|a| (a.name.clone(), a.occurrences[0].line))
            .collect()
    }

    fn one(line: u32) -> Vec<(String, Option<u32>)> {
        vec![("Forbidden certificates: 1 certificate".into(), Some(line))]
    }

    const LISTED: &str = "CN=x509.test";

    #[test]
    fn a_certificate_in_a_blocklist_is_counted() {
        let der = certificate_with(&[]);
        let text = pem("CERTIFICATE", &der);
        for folder in [
            "etc/pki/ca-trust/source/blocklist",
            "root/etc/pki/ca-trust/source/blacklist",
            "ca-trust/source/blocklist",
            "usr/share/pki/ca-trust-source/blocklist",
            "etc/ca-certificates/trust-source/blocklist",
            "etc/pki/trust/blacklist",
        ] {
            let read = found(&format!("{folder}/a.pem"), text.as_bytes());
            assert_eq!(told(&read), one(1), "{folder}");
            // No key, no algorithm, and so no finding.
            assert_eq!(read.assets.len(), 1);
            assert!(read.relations.is_empty() && !read.partly_read);
            let read = found(&format!("{folder}/a.crt"), &der);
            assert_eq!(told(&read).len(), 1);
            assert!(told(&read)[0].0.starts_with("Forbidden"), "{folder}");
        }
        for elsewhere in [
            "etc/pki/ca-trust/source/anchors/a.pem",
            "etc/pki/ca-trust/source/blocklist.pem",
            "etc/pki/ca-trust/source/a.pem",
            "srv/blocklist/a.pem",
            "etc/my-ca-trust/source/blocklist/a.pem",
        ] {
            let read = found(elsewhere, text.as_bytes());
            assert_eq!(told(&read), [(LISTED.to_string(), Some(1))], "{elsewhere}");
        }
        // The same twice is one, a damaged one is said, and so is a cut one.
        let place = "etc/pki/ca-trust/source/blocklist/a.pem";
        let twice = format!("{text}{text}");
        assert_eq!(told(&found(place, twice.as_bytes())), one(1));
        let damaged = pem("CERTIFICATE", &der[..der.len() / 2]);
        let read = found(place, damaged.as_bytes());
        assert!(!told(&read).iter().any(|a| a.0.starts_with("Forbidden")));
        assert!(!read.is_empty());
        let cut = &text.as_bytes()[..text.len() / 2];
        let read = found(place, cut);
        assert!(read.partly_read || !read.is_empty());
    }

    #[test]
    fn the_mark_of_p11_kit_counts_for_its_object() {
        let block = pem("CERTIFICATE", &certificate_with(&[]));
        let object = |rows: &str| format!("[p11-kit-object-v1]\nclass: certificate\n{rows}{block}");
        let of = |text: &str| told(&found("a.p11-kit", text.as_bytes()));
        let listed = |line| vec![(LISTED.to_string(), Some(line))];
        assert_eq!(of(&object("x-distrusted: true\n")), one(4));
        assert_eq!(of(&object(" x-distrusted :\ttrue \r\n")), one(4));
        assert_eq!(of(&format!("{}x-distrusted: true\n", object(""))), one(3));
        assert_eq!(
            of(&object("x-distrusted: false\nx-distrusted: true\n")),
            one(5)
        );
        for (rows, line) in [
            ("", 3),
            ("trusted: true\n", 4),
            ("x-distrusted: false\n", 4),
            ("#x-distrusted: true\n", 4),
            ("x-distrusted: true\nx-distrusted: false\n", 5),
            ("x-distrusted: tr\n", 4),
        ] {
            assert_eq!(of(&object(rows)), listed(line), "{rows}");
        }
        // Only the object with the mark, wherever it stands.
        let both = format!("{}\n{}", object("x-distrusted: true\n"), object(""));
        let lines: Vec<_> = of(&both).into_iter().map(|a| a.0).collect();
        assert_eq!(lines, [LISTED, "Forbidden certificates: 1 certificate"]);
        // A text that is no file of p11-kit has no such mark.
        assert_eq!(of(&format!("x-distrusted: true\n{block}")), listed(2));
    }

    #[test]
    fn trust_settings_that_leave_no_use_forbid_a_certificate() {
        let list = |tag: u8, uses: &[&[u8]]| {
            let uses: Vec<u8> = uses.iter().flat_map(|of| derw::element(6, of)).collect();
            derw::element(tag, &uses)
        };
        let (trust, reject) = (0x30, 0xa0);
        let of = |settings: &[&[u8]]| {
            let data = [certificate_with(&[]), derw::sequence(settings)].concat();
            found("a.pem", pem("TRUSTED CERTIFICATE", &data).as_bytes())
        };
        for settings in [
            vec![list(trust, &[])],
            vec![list(trust, &[]), list(reject, &[SERVER])],
            vec![list(trust, &[SERVER]), list(reject, &[MAIL, SERVER])],
            vec![list(reject, &[ANY])],
        ] {
            let settings: Vec<&[u8]> = settings.iter().map(Vec::as_slice).collect();
            let read = of(&settings);
            assert_eq!(told(&read), one(1), "{settings:?}");
            assert_eq!(read.assets.len(), 1);
            assert_eq!(read.assets[0].properties["forbidden.by"], "trust settings");
        }
        let words = "not trusted for some uses";
        for (settings, partly) in [
            (vec![], false),
            (vec![list(trust, &[SERVER])], false),
            (vec![derw::element(0x0c, b"a name")], false),
            (vec![list(reject, &[SERVER])], true),
            (vec![list(trust, &[MAIL]), list(reject, &[SERVER])], true),
        ] {
            let settings: Vec<&[u8]> = settings.iter().map(Vec::as_slice).collect();
            let read = of(&settings);
            assert_eq!(told(&read), [(LISTED.to_string(), Some(1))], "{settings:?}");
            let certificate = read.assets.iter().find(|a| a.name == LISTED).unwrap();
            let context = certificate.occurrences[0].context.as_deref().unwrap();
            assert_eq!(context.contains(words), partly, "{context}");
        }
    }
}
