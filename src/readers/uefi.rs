//! UEFI signature lists: what the firmware of a computer trusts at boot.
//!
//! With Secure Boot, the firmware runs a boot loader or a driver only when
//! its signature leads to a certificate the firmware holds, and never when
//! it is on a list of what is forbidden. These lists are the platform key
//! (PK), the key exchange keys (KEK), the allowed and the forbidden
//! signatures (db and dbx), and the keys that the owner of a machine
//! enrolled (MOK). They are stored as "signature lists": a type, three
//! sizes, and entries that each hold an owner and a certificate, a key or a
//! hash (EDK2, `MdePkg/Include/Guid/ImageAuthentication.h`, which follows
//! the UEFI specification).
//!
//! On Linux each variable is a file in `/sys/firmware/efi/efivars`, with
//! four bytes of attributes before the lists. A file of lists on its own
//! starts with the first list, and so does the trust store that a
//! distribution builds for firmware (`cacerts.bin`).
//!
//! The certificates here are found by no other reader: the file is binary
//! and does not start like a certificate. They belong in an inventory for a
//! move to post-quantum cryptography, because what a machine trusts at boot
//! is replaced by a firmware process, not by an update of a package.
//!
//! What a list forbids is counted and not listed as an asset: a forbidden
//! certificate is not in use.
//!
//! Twelve of the fifteen types of that header are read: certificates,
//! RSA-2048 keys, and hashes with SHA-1, SHA-2 and SM3. The two types that
//! hold an RSA-2048 signature of a hash and the PKCS #7 type are not. A
//! list of a type that is not read is passed over, and the file is then
//! reported as read in part.
//!
//! The firmware takes a change of these variables only when it is signed. A
//! file with such an update (`db.auth`, `dbxupdate_x64.bin`) starts with a
//! time and a signature, and the lists follow. Both are read.

use super::{cms, keys, x509, Ctx};
use crate::error::Result;
use crate::fsio::FileView;
use crate::model::{
    Asset, AssetKind, Basis, Found, Function, HashAlg, MaterialAsset, MaterialType, Occurrence,
};
use crate::parse::{derw, le_u32};
use std::collections::BTreeMap;

/// What this reader looks for.
pub const ABOUT: &str =
    "UEFI signature lists: the certificates, keys and hashes of Secure Boot (PK, KEK, db, dbx, \
     MOK) as Linux shows them in /sys/firmware/efi/efivars, and trust stores built in that format";

/// The most lists read from one file.
const MAX_LISTS: usize = 10_000;
/// The most entries read from one file.
const MAX_ENTRIES: usize = 200_000;
/// The size of the head of a list: the type and three sizes.
const LIST_HEAD: usize = 28;
/// The size of the owner that every entry starts with.
const OWNER: usize = 16;
/// The size of the modulus in an entry that holds an RSA-2048 key.
const RSA2048_MODULUS: usize = 256;
/// The size of the time of revocation that follows the hash of a
/// certificate.
const REVOCATION_TIME: usize = 16;

/// The size of a hash in bytes.
fn hash_bytes(digest: HashAlg) -> Option<usize> {
    usize::try_from(digest.output_bits() / 8).ok()
}

/// What the entries of a list are.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    /// An X.509 certificate
    Certificate,
    /// The modulus of an RSA-2048 key; the exponent is 65537
    Rsa2048,
    /// A hash of a program
    ImageHash(HashAlg),
    /// A hash of a certificate, with the time from which it is revoked
    CertificateHash(HashAlg),
}

/// The types of lists, as the 16 bytes that stand in a file. A GUID is
/// stored with the bytes of its first three fields in reverse order.
const TYPES: &[([u8; 16], Kind)] = &[
    (
        [
            0xa1, 0x59, 0xc0, 0xa5, 0xe4, 0x94, 0xa7, 0x4a, 0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b,
            0xf0, 0x72,
        ],
        Kind::Certificate,
    ),
    (
        [
            0xe8, 0x66, 0x57, 0x3c, 0x9c, 0x26, 0x34, 0x4e, 0xaa, 0x14, 0xed, 0x77, 0x6e, 0x85,
            0xb3, 0xb6,
        ],
        Kind::Rsa2048,
    ),
    (
        [
            0x26, 0x16, 0xc4, 0xc1, 0x4c, 0x50, 0x92, 0x40, 0xac, 0xa9, 0x41, 0xf9, 0x36, 0x93,
            0x43, 0x28,
        ],
        Kind::ImageHash(HashAlg::Sha256),
    ),
    (
        [
            0x12, 0xa5, 0x6c, 0x82, 0x10, 0xcf, 0xc9, 0x4a, 0xb1, 0x87, 0xbe, 0x01, 0x49, 0x66,
            0x31, 0xbd,
        ],
        Kind::ImageHash(HashAlg::Sha1),
    ),
    (
        [
            0x33, 0x52, 0x6e, 0x0b, 0x5c, 0xa6, 0xc9, 0x44, 0x94, 0x07, 0xd9, 0xab, 0x83, 0xbf,
            0xc8, 0xbd,
        ],
        Kind::ImageHash(HashAlg::Sha224),
    ),
    (
        [
            0x07, 0x53, 0x3e, 0xff, 0xd0, 0x9f, 0xc9, 0x48, 0x85, 0xf1, 0x8a, 0xd5, 0x6c, 0x70,
            0x1e, 0x01,
        ],
        Kind::ImageHash(HashAlg::Sha384),
    ),
    (
        [
            0xae, 0x0f, 0x3e, 0x09, 0xc4, 0xa6, 0x50, 0x4f, 0x9f, 0x1b, 0xd4, 0x1e, 0x2b, 0x89,
            0xc1, 0x9a,
        ],
        Kind::ImageHash(HashAlg::Sha512),
    ),
    (
        [
            0x87, 0x7f, 0x34, 0x57, 0x9b, 0x7a, 0x3a, 0x40, 0xb9, 0x3c, 0xdc, 0x4a, 0xfb, 0x7a,
            0x0e, 0xbc,
        ],
        Kind::ImageHash(HashAlg::Sm3),
    ),
    (
        [
            0x92, 0xa4, 0xd2, 0x3b, 0xc0, 0x96, 0x79, 0x40, 0xb4, 0x20, 0xfc, 0xf9, 0x8e, 0xf1,
            0x03, 0xed,
        ],
        Kind::CertificateHash(HashAlg::Sha256),
    ),
    (
        [
            0xe5, 0x07, 0xd8, 0x60, 0xb4, 0x10, 0xa9, 0x49, 0x93, 0x31, 0xe4, 0x04, 0x37, 0x88,
            0x8d, 0x37,
        ],
        Kind::CertificateHash(HashAlg::Sm3),
    ),
    (
        [
            0x6e, 0x87, 0x76, 0x70, 0xc2, 0x80, 0xe6, 0x4e, 0xaa, 0xd2, 0x28, 0xb3, 0x49, 0xa6,
            0x86, 0x5b,
        ],
        Kind::CertificateHash(HashAlg::Sha384),
    ),
    (
        [
            0x63, 0xbf, 0x6d, 0x44, 0x02, 0x25, 0xda, 0x4c, 0xbc, 0xfa, 0x24, 0x65, 0xd2, 0xb0,
            0xfe, 0x9d,
        ],
        Kind::CertificateHash(HashAlg::Sha512),
    ),
];

fn kind_of(data: &[u8]) -> Option<Kind> {
    TYPES
        .iter()
        .find(|(guid, _)| data.starts_with(guid))
        .map(|(_, kind)| *kind)
}

/// One list at the start of some bytes.
struct List<'a> {
    kind: Kind,
    /// Its length in the file
    length: usize,
    /// Where its first entry starts, counted from the start of the list
    first: usize,
    /// The length of each entry, its owner included
    each: usize,
    /// The entries
    body: &'a [u8],
}

/// Validate the geometry even when the signature type is unfamiliar.
fn list_length(data: &[u8]) -> Option<usize> {
    let size = |at| usize::try_from(le_u32(data.get(at..at + 4)?)?).ok();
    let len = size(16)?;
    let body = data.get(..len)?.get(LIST_HEAD.checked_add(size(20)?)?..)?;
    let each = size(24)?;
    (each > OWNER && !body.is_empty() && body.len() % each == 0).then_some(len)
}

/// The size of the time that a signed update starts with.
const UPDATE_TIME: usize = 16;
/// The size of the time and of the head of the signature.
const UPDATE_HEAD: usize = 40;
/// The rest of that head behind the length: revision 2.0, the type of a
/// signature that names its kind (`WIN_CERT_TYPE_EFI_GUID`), and the
/// identifier `EFI_CERT_TYPE_PKCS7_GUID`.
const UPDATE_SIGNED: [u8; 20] = [
    0x00, 0x02, 0xf1, 0x0e, 0x9d, 0xd2, 0xaf, 0x4a, 0xdf, 0x68, 0xee, 0x49, 0x8a, 0xa9, 0x34, 0x7d,
    0x37, 0x56, 0x65, 0xa7,
];

/// Where the new content starts in a signed update of a variable
/// (`EFI_VARIABLE_AUTHENTICATION_2` in `MdePkg/Include/Guid/` of EDK2). The
/// length of the signature counts its own head.
fn signed_update(head: &[u8]) -> Option<usize> {
    if head.get(UPDATE_TIME + 4..UPDATE_HEAD)? != UPDATE_SIGNED {
        return None;
    }
    let length = usize::try_from(le_u32(head.get(UPDATE_TIME..UPDATE_TIME + 4)?)?).ok()?;
    UPDATE_TIME
        .checked_add(length)
        .filter(|content| *content >= UPDATE_HEAD)
}

/// The signature of an update: the signed data of CMS, as the standard asks,
/// without the head that says what it is. Some tools write the head too.
fn update_signature(der: &[u8], rel: &str, cx: &Ctx<'_>, out: &mut Found) -> bool {
    const FORMAT: &str = "CMS (signed update of a UEFI variable)";
    let occurrence = Occurrence::at(rel)
        .offset(u64::try_from(UPDATE_HEAD).unwrap_or(0))
        .context("signature of an update of a UEFI variable".to_string());
    if cms::content_info(der, FORMAT, &occurrence, cx, out) {
        return true;
    }
    derw::oid("1.2.840.113549.1.7.2").is_some_and(|signed_data| {
        let whole = derw::sequence(&[&signed_data, &derw::element(0xA0, der)]);
        cms::content_info(&whole, FORMAT, &occurrence, cx, out)
    })
}

/// Whether the three sizes at this place of the first bytes of a file fit one
/// another and the size of the file, as those of a list do.
fn sizes_fit(head: &[u8], at: usize, file_size: u64) -> bool {
    let size = |field: usize| {
        let from = at.checked_add(field)?;
        le_u32(head.get(from..from.checked_add(4)?)?).map(u64::from)
    };
    let (Some(length), Some(header), Some(each)) = (size(16), size(20), size(24)) else {
        return false;
    };
    let start = u64::try_from(at).unwrap_or(u64::MAX);
    let first = u64::try_from(LIST_HEAD).unwrap_or(u64::MAX);
    let owner = u64::try_from(OWNER).unwrap_or(u64::MAX);
    let body = length
        .checked_sub(first)
        .and_then(|n| n.checked_sub(header));
    each > owner
        && start.saturating_add(length) <= file_size
        && body.is_some_and(|body| body > 0 && body % each == 0)
}

/// Where the lists of a file start whose first list is of a type this tool
/// does not know: at the start, or behind the four bytes of attributes that
/// Linux puts before a variable. The sizes have to lead, list by list, to a
/// list of a known type or to the end of the file exactly: only then is it a
/// file of lists.
fn starts_with_an_unknown_type(data: &[u8]) -> Option<usize> {
    [0usize, 4].into_iter().find(|start| {
        let mut rest = data.get(*start..).unwrap_or_default();
        for _ in 0..MAX_LISTS {
            let Some(length) = list_length(rest) else {
                return false;
            };
            rest = rest.get(length..).unwrap_or_default();
            if rest.is_empty() || kind_of(rest).is_some() {
                return true;
            }
        }
        false
    })
}

/// Read the head of a list. The three sizes have to fit one another and the
/// file: a list is whole entries, each longer than its owner.
fn list(data: &[u8]) -> Option<List<'_>> {
    let kind = kind_of(data)?;
    let size =
        |at: usize| -> Option<usize> { usize::try_from(le_u32(data.get(at..at + 4)?)?).ok() };
    let length = size(16)?;
    let header = size(20)?;
    let each = size(24)?;
    let first = LIST_HEAD.checked_add(header)?;
    let body = data.get(..length)?.get(first..)?;
    if each <= OWNER || body.is_empty() || body.len() % each != 0 {
        return None;
    }
    // A key or a hash has one size, which the type gives: after the owner,
    // 256 bytes of modulus, or the hash, or the hash and a time of 16 bytes
    // (EDK2, `ImageAuthentication.h`: "The SignatureSize shall always be
    // 16 ... +" that size, and the structures `EFI_CERT_X509_SHA256` and
    // the like). An entry of another size is not what the type says:
    // nothing is reported from such a list.
    let content = each - OWNER;
    let fits = match kind {
        Kind::Certificate => true,
        Kind::Rsa2048 => content == RSA2048_MODULUS,
        Kind::ImageHash(digest) => Some(content) == hash_bytes(digest),
        Kind::CertificateHash(digest) => {
            Some(content) == hash_bytes(digest).map(|n| n + REVOCATION_TIME)
        }
    };
    if !fits {
        return None;
    }
    Some(List {
        kind,
        length,
        first,
        each,
        body,
    })
}

/// The variable of the firmware a file holds, from its name in
/// `/sys/firmware/efi/efivars` (`db-d719b2cb-...`), and what the variable
/// is for.
fn variable(name: &str) -> Option<(&str, &'static str)> {
    let (word, guid) = name.split_once('-')?;
    let is_guid = guid.len() == 36 && guid.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-');
    if !is_guid || word.is_empty() || !word.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    let lower = word.to_ascii_lowercase();
    let role = match lower.as_str() {
        "pk" | "pkdefault" => "the platform key",
        "kek" | "kekdefault" => "key exchange keys",
        "db" | "dbdefault" => "signatures that are allowed",
        "dbx" | "dbxdefault" => "signatures that are forbidden",
        "dbt" | "dbtdefault" => "time stamping authorities that are trusted",
        "dbr" | "dbrdefault" => "keys for recovery",
        _ if lower.starts_with("moklistx") => "signatures that the owner of the machine forbade",
        // `MokListTrusted` is a switch, not a list.
        _ if lower.starts_with("moklist") && !lower.starts_with("moklisttrusted") => {
            "keys that the owner of the machine enrolled"
        }
        _ => "a variable of the firmware",
    };
    Some((word, role))
}

/// Whether what a file lists is forbidden, not trusted: `dbx` and the MOK
/// list of the same kind, by the name of the variable or of the file.
fn forbidden(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("dbx") || lower.starts_with("moklistx")
}

/// Say on every asset added since `before` where the firmware keeps it.
fn mark(out: &mut Found, before: usize, held_in: Option<(&str, &'static str)>) {
    for asset in out.assets.iter_mut().skip(before) {
        if matches!(asset.kind, AssetKind::Algorithm(_)) {
            continue;
        }
        asset
            .properties
            .entry("uefi.signatureList".to_string())
            .or_insert_with(|| "true".to_string());
        if let Some((name, role)) = held_in {
            asset
                .properties
                .entry("uefi.variable".to_string())
                .or_insert_with(|| format!("{name}: {role}"));
        }
    }
}

/// Read one file.
///
/// # Errors
///
/// When the file cannot be read.
pub fn read(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    let head = view.head();
    let name = view.written_name().to_string();
    // The variable that says which types of lists the firmware knows starts
    // with one of the types too. It holds nothing else.
    if name.to_ascii_lowercase().starts_with("signaturesupport-") {
        return Ok(());
    }
    let held_in = variable(&name);
    let signature_db = held_in.is_some_and(|(_, role)| role != "a variable of the firmware");
    // A file of lists starts with a list. A variable of the firmware, as
    // Linux shows it, has four bytes of attributes first.
    let mut unknown_first = false;
    let update = signed_update(head);
    let start = if let Some(content) = update {
        content
    } else if kind_of(head).is_some() {
        0usize
    } else if head.get(4..).is_some_and(|rest| kind_of(rest).is_some()) {
        4
    } else if signature_db {
        // A raw list starts at zero. Firmware variables also carry attributes.
        if list_length(head).is_some() {
            0
        } else {
            4
        }
    } else if sizes_fit(head, 0, view.size()) || sizes_fit(head, 4, view.size()) {
        let Some(start) = view
            .full(cx.limits.max_file_bytes)?
            .and_then(starts_with_an_unknown_type)
        else {
            return Ok(());
        };
        unknown_first = true;
        start
    } else {
        return Ok(());
    };
    let rel = view.rel().to_string();
    let is_forbidden = forbidden(&name);
    let Some(data) = view.full(cx.limits.max_file_bytes)? else {
        out.partly_read = true;
        return Ok(());
    };
    if update.is_some() {
        let signature = data.get(UPDATE_HEAD..start);
        out.partly_read |= !signature.is_some_and(|der| update_signature(der, &rel, cx, out));
    }
    let mut rest = data.get(start..).unwrap_or(&[]);
    let mut offset = start;
    let mut lists = 0usize;
    let mut entries = 0usize;
    // What is counted and not listed: hashes, and what a list forbids.
    let mut counted: BTreeMap<(Kind, bool), u64> = BTreeMap::new();
    'lists: while !rest.is_empty() {
        let of_lists = signature_db || unknown_first || update.is_some() || lists > 0;
        if of_lists && kind_of(rest).is_none() {
            out.partly_read = true;
            let Some(len) = list_length(rest) else { break };
            if lists >= MAX_LISTS {
                break;
            }
            rest = rest.get(len..).unwrap_or_default();
            offset += len;
            lists += 1;
            continue;
        }
        let Some(found) = list(rest) else {
            // The type of a list, and sizes that do not fit one another or
            // the file: a list that is cut off, for example.
            out.partly_read = true;
            break;
        };
        if lists >= MAX_LISTS {
            out.partly_read = true;
            break;
        }
        lists += 1;
        for (index, entry) in found.body.chunks(found.each).enumerate() {
            if entries >= MAX_ENTRIES {
                // Enough entries: the lists after this one are not read.
                out.partly_read = true;
                break 'lists;
            }
            entries += 1;
            let content = entry.get(OWNER..).unwrap_or(&[]);
            let listed = matches!(found.kind, Kind::Certificate | Kind::Rsa2048) && !is_forbidden;
            if !listed {
                let count = counted.entry((found.kind, is_forbidden)).or_insert(0);
                *count = count.saturating_add(1);
                continue;
            }
            let at = offset + found.first + index * found.each + OWNER;
            let occurrence = Occurrence::at(&rel)
                .offset(u64::try_from(at).unwrap_or(0))
                .context(format!("UEFI signature list {lists}, entry {}", index + 1));
            let before = out.assets.len();
            let read = if found.kind == Kind::Certificate {
                x509::certificate(
                    content,
                    "X.509 (UEFI signature list)",
                    "",
                    cx.now_unix,
                    cx.limits.der_max_depth,
                    &occurrence,
                    out,
                )
                .is_some()
            } else {
                // The modulus alone: the public exponent is 65537.
                match keys::rsa_from_magnitudes(content, &[1, 0, 1]) {
                    Some(facts) => {
                        keys::emit_public_key(
                            out,
                            &facts,
                            "RSA-2048 key (UEFI signature list)",
                            &occurrence,
                        );
                        true
                    }
                    None => false,
                }
            };
            if read {
                mark(out, before, held_in);
            } else {
                out.partly_read = true;
            }
        }
        offset += found.length;
        rest = rest.get(found.length..).unwrap_or(&[]);
    }
    // One entry for each kind of what was counted.
    for ((kind, is_forbidden), count) in counted {
        let (what, digest) = match kind {
            Kind::ImageHash(digest) => ("hashes of programs", Some(digest)),
            Kind::CertificateHash(digest) => ("hashes of certificates", Some(digest)),
            Kind::Certificate => ("certificates", None),
            Kind::Rsa2048 => ("RSA-2048 keys", None),
        };
        let standing = if is_forbidden { "forbidden" } else { "allowed" };
        let occurrence = Occurrence::at(&rel).context("UEFI signature lists".to_string());
        let mut material = MaterialAsset::new(match digest {
            Some(_) => MaterialType::Digest,
            None => MaterialType::Other,
        });
        material.format = Some("UEFI signature list".to_string());
        let reference = digest.map(|digest| {
            keys::emit_algorithm(
                out,
                &digest.spec(),
                Basis::Read,
                &occurrence,
                &[Function::Digest],
                None,
            )
        });
        material.algorithm.clone_from(&reference);
        let label = digest.map_or(String::new(), |digest| format!(" ({})", digest.name()));
        let id = keys::public_id(format!("UEFI {standing} {what}{label} at {rel}").as_bytes());
        let bom_ref = format!("crypto/uefi-list/{id}");
        let before = out.assets.len();
        out.add(
            Asset::new(
                bom_ref.clone(),
                format!("UEFI signature lists: {count} {what}{label}, {standing}"),
                AssetKind::Material(Box::new(material)),
                Basis::Read,
                occurrence,
            )
            .with("kind", "uefi-list")
            .with("uefi.entries", count.to_string())
            .with("uefi.standing", standing)
            .described(
                "Entries of the firmware's signature lists that are counted, not listed one by one: hashes, \
                 and what the lists forbid.",
            ),
        );
        mark(out, before, held_in);
        if let Some(reference) = reference {
            out.uses(&bom_ref, &reference);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::Limits;

    fn scan(name: &str, bytes: &[u8]) -> Found {
        let limits = Limits::default();
        let mut view = FileView::from_bytes(name, bytes.to_vec(), &limits);
        let cx = Ctx {
            limits: &limits,
            now_unix: 1_800_000_000,
        };
        let mut out = Found::new();
        read(&mut view, &cx, &mut out).unwrap();
        out
    }

    /// A GUID as it stands in a file, from its four fields as the EDK2
    /// header writes them.
    fn guid(d1: u32, d2: u16, d3: u16, d4: [u8; 8]) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[..4].copy_from_slice(&d1.to_le_bytes());
        out[4..6].copy_from_slice(&d2.to_le_bytes());
        out[6..8].copy_from_slice(&d3.to_le_bytes());
        out[8..].copy_from_slice(&d4);
        out
    }

    const X509: [u8; 16] = [
        0xa1, 0x59, 0xc0, 0xa5, 0xe4, 0x94, 0xa7, 0x4a, 0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b, 0xf0,
        0x72,
    ];

    #[test]
    fn the_types_are_those_of_the_edk2_header() {
        // EFI_CERT_*_GUID in MdePkg/Include/Guid/ImageAuthentication.h.
        let header = [
            (
                guid(
                    0xa5c0_59a1,
                    0x94e4,
                    0x4aa7,
                    [0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b, 0xf0, 0x72],
                ),
                Kind::Certificate,
            ),
            (
                guid(
                    0x3c57_66e8,
                    0x269c,
                    0x4e34,
                    [0xaa, 0x14, 0xed, 0x77, 0x6e, 0x85, 0xb3, 0xb6],
                ),
                Kind::Rsa2048,
            ),
            (
                guid(
                    0xc1c4_1626,
                    0x504c,
                    0x4092,
                    [0xac, 0xa9, 0x41, 0xf9, 0x36, 0x93, 0x43, 0x28],
                ),
                Kind::ImageHash(HashAlg::Sha256),
            ),
            (
                guid(
                    0x826c_a512,
                    0xcf10,
                    0x4ac9,
                    [0xb1, 0x87, 0xbe, 0x01, 0x49, 0x66, 0x31, 0xbd],
                ),
                Kind::ImageHash(HashAlg::Sha1),
            ),
            (
                guid(
                    0x0b6e_5233,
                    0xa65c,
                    0x44c9,
                    [0x94, 0x07, 0xd9, 0xab, 0x83, 0xbf, 0xc8, 0xbd],
                ),
                Kind::ImageHash(HashAlg::Sha224),
            ),
            (
                guid(
                    0xff3e_5307,
                    0x9fd0,
                    0x48c9,
                    [0x85, 0xf1, 0x8a, 0xd5, 0x6c, 0x70, 0x1e, 0x01],
                ),
                Kind::ImageHash(HashAlg::Sha384),
            ),
            (
                guid(
                    0x093e_0fae,
                    0xa6c4,
                    0x4f50,
                    [0x9f, 0x1b, 0xd4, 0x1e, 0x2b, 0x89, 0xc1, 0x9a],
                ),
                Kind::ImageHash(HashAlg::Sha512),
            ),
            (
                guid(
                    0x5734_7f87,
                    0x7a9b,
                    0x403a,
                    [0xb9, 0x3c, 0xdc, 0x4a, 0xfb, 0x7a, 0x0e, 0xbc],
                ),
                Kind::ImageHash(HashAlg::Sm3),
            ),
            (
                guid(
                    0x60d8_07e5,
                    0x10b4,
                    0x49a9,
                    [0x93, 0x31, 0xe4, 0x04, 0x37, 0x88, 0x8d, 0x37],
                ),
                Kind::CertificateHash(HashAlg::Sm3),
            ),
            (
                guid(
                    0x3bd2_a492,
                    0x96c0,
                    0x4079,
                    [0xb4, 0x20, 0xfc, 0xf9, 0x8e, 0xf1, 0x03, 0xed],
                ),
                Kind::CertificateHash(HashAlg::Sha256),
            ),
            (
                guid(
                    0x7076_876e,
                    0x80c2,
                    0x4ee6,
                    [0xaa, 0xd2, 0x28, 0xb3, 0x49, 0xa6, 0x86, 0x5b],
                ),
                Kind::CertificateHash(HashAlg::Sha384),
            ),
            (
                guid(
                    0x446d_bf63,
                    0x2502,
                    0x4cda,
                    [0xbc, 0xfa, 0x24, 0x65, 0xd2, 0xb0, 0xfe, 0x9d],
                ),
                Kind::CertificateHash(HashAlg::Sha512),
            ),
        ];
        assert_eq!(TYPES.len(), header.len());
        for (expected, kind) in header {
            assert_eq!(kind_of(&expected), Some(kind), "{kind:?}");
        }
    }

    /// One list: its type, and entries of one length (each gets an owner).
    fn signature_list(kind: [u8; 16], entries: &[Vec<u8>]) -> Vec<u8> {
        let each = OWNER + entries.first().map_or(0, Vec::len);
        let length = LIST_HEAD + each * entries.len();
        let mut out = kind.to_vec();
        out.extend((length as u32).to_le_bytes());
        out.extend(0u32.to_le_bytes());
        out.extend((each as u32).to_le_bytes());
        for entry in entries {
            out.extend([0x77u8; OWNER]);
            out.extend(entry);
        }
        out
    }

    /// The modulus of an RSA-2048 key made of filler.
    fn modulus(mark: u8) -> Vec<u8> {
        let mut n = vec![0xC3u8; 256];
        n[100] = mark;
        n[255] = 0x01;
        n
    }

    const RSA2048: [u8; 16] = [
        0xe8, 0x66, 0x57, 0x3c, 0x9c, 0x26, 0x34, 0x4e, 0xaa, 0x14, 0xed, 0x77, 0x6e, 0x85, 0xb3,
        0xb6,
    ];
    const SHA256: [u8; 16] = [
        0x26, 0x16, 0xc4, 0xc1, 0x4c, 0x50, 0x92, 0x40, 0xac, 0xa9, 0x41, 0xf9, 0x36, 0x93, 0x43,
        0x28,
    ];

    #[test]
    fn a_variable_of_the_firmware_gives_its_keys_with_their_place_and_purpose() {
        // Four bytes of attributes, then a list of two keys and a list of
        // three hashes.
        let mut file = vec![0x27, 0, 0, 0];
        file.extend(signature_list(RSA2048, &[modulus(1), modulus(2)]));
        file.extend(signature_list(
            SHA256,
            &[vec![0x11; 32], vec![0x22; 32], vec![0x33; 32]],
        ));
        let found = scan("db-d719b2cb-3d3a-4596-a3bc-dad00e67656f", &file);
        let keys: Vec<&Asset> = found
            .assets
            .iter()
            .filter(|a| a.name.ends_with("public key"))
            .collect();
        assert_eq!(keys.len(), 2);
        assert!(keys[0].name.contains("RSA-2048"), "{}", keys[0].name);
        assert_eq!(
            keys[0].properties["uefi.variable"],
            "db: signatures that are allowed"
        );
        assert_eq!(keys[0].occurrences[0].offset, Some(4 + 28 + 16));
        assert_eq!(
            keys[0].occurrences[0].context.as_deref(),
            Some("UEFI signature list 1, entry 1")
        );
        let hashes = found
            .assets
            .iter()
            .find(|a| a.name.starts_with("UEFI signature lists"))
            .unwrap();
        assert_eq!(
            hashes.name,
            "UEFI signature lists: 3 hashes of programs (SHA-256), allowed"
        );
        assert_eq!(hashes.properties["uefi.entries"], "3");
        assert!(!found.partly_read);
    }

    #[test]
    fn what_a_list_forbids_is_counted_and_not_listed() {
        let mut file = vec![0x27, 0, 0, 0];
        file.extend(signature_list(RSA2048, &[modulus(1)]));
        file.extend(signature_list(SHA256, &[vec![0x11; 32]]));
        let found = scan("dbx-d719b2cb-3d3a-4596-a3bc-dad00e67656f", &file);
        assert!(!found.assets.iter().any(|a| a.name.ends_with("public key")));
        let names: Vec<&str> = found.assets.iter().map(|a| a.name.as_str()).collect();
        assert!(
            names.contains(&"UEFI signature lists: 1 RSA-2048 keys, forbidden"),
            "{names:?}"
        );
        assert!(
            names.contains(&"UEFI signature lists: 1 hashes of programs (SHA-256), forbidden"),
            "{names:?}"
        );
    }

    #[test]
    fn a_file_of_lists_with_no_attributes_is_read_and_a_bad_entry_is_said() {
        let found = scan("keys.esl", &signature_list(RSA2048, &[modulus(1)]));
        assert_eq!(
            found
                .assets
                .iter()
                .filter(|a| a.name.ends_with("public key"))
                .count(),
            1
        );
        assert!(!found
            .assets
            .iter()
            .any(|a| a.properties.contains_key("uefi.variable")));
        // A certificate entry that holds no certificate.
        let bad = scan(
            "db.esl",
            &signature_list(X509, &[vec![0x30, 0x03, 0x02, 0x01, 0x00]]),
        );
        assert!(bad.is_empty() && bad.partly_read);
        // Bytes after a list that are no list.
        let mut trailing = signature_list(RSA2048, &[modulus(1)]);
        trailing.extend([0xEEu8; 9]);
        assert!(scan("more.esl", &trailing).partly_read);
    }

    #[test]
    fn a_bounded_unknown_list_does_not_hide_later_keys_in_a_signature_database() {
        let name = "PK-8be4df61-93ca-11d2-aa0d-00e098032b8c";
        for prefix in [vec![], vec![0x27, 0, 0, 0]] {
            let mut bytes = prefix.clone();
            bytes.extend(signature_list([123; 16], &[vec![0; 32]]));
            bytes.extend(signature_list(RSA2048, &[modulus(3)]));
            let found = scan(name, &bytes);
            assert!(found.partly_read);
            assert!(!found.is_empty());
            // The sizes lead to a list of a known type: a file of lists
            // whatever its name is, and the unknown list is said.
            let by_content = scan("other.bin", &bytes);
            assert!(by_content.partly_read);
            assert_eq!(by_content.assets.len(), found.assets.len());
            bytes[prefix.len() + 16..prefix.len() + 20].copy_from_slice(&u32::MAX.to_le_bytes());
            assert!(scan(name, &bytes).is_empty());
            assert!(scan("other.bin", &bytes).is_empty());
        }
    }

    #[test]
    fn a_file_of_lists_of_types_that_are_not_known_is_said_and_other_files_are_not() {
        let unknown = signature_list([123; 16], &[vec![7; 20], vec![8; 20]]);
        for bytes in [
            unknown.clone(),
            [unknown.clone(), unknown.clone()].concat(),
            [vec![0x27, 0, 0, 0], unknown.clone()].concat(),
        ] {
            let found = scan("db.esl", &bytes);
            assert!(found.is_empty() && found.partly_read);
        }
        // The sizes lead past the end, or leave bytes behind: no such file.
        let mut long = unknown.clone();
        long.truncate(unknown.len() - 1);
        let mut more = unknown.clone();
        more.extend([1, 2, 3]);
        for bytes in [long, more, vec![0; 200], b"text ".repeat(40)] {
            let found = scan("db.esl", &bytes);
            assert!(found.is_empty() && !found.partly_read);
        }
        // Many lists of unknown types end, whatever they lead to.
        let many = unknown.repeat(MAX_LISTS + 2);
        assert!(scan("db.esl", &many).is_empty());
    }

    #[test]
    fn a_list_whose_sizes_do_not_fit_is_said_and_other_files_give_nothing() {
        let not_read = |name: &str, file: &[u8]| {
            let found = scan(name, file);
            found.is_empty() && found.partly_read
        };
        // A list that says it is longer than the file.
        let mut cut = signature_list(RSA2048, &[modulus(1)]);
        cut.truncate(cut.len() - 10);
        assert!(not_read("cut.esl", &cut));
        // An entry size that does not divide the list, and one no longer
        // than its owner.
        let mut uneven = signature_list(RSA2048, &[modulus(1)]);
        uneven[24..28].copy_from_slice(&100u32.to_le_bytes());
        assert!(not_read("uneven.esl", &uneven));
        let mut tiny = signature_list(RSA2048, &[modulus(1)]);
        tiny[24..28].copy_from_slice(&16u32.to_le_bytes());
        assert!(not_read("tiny.esl", &tiny));
        // A key or a hash of a size that its type does not have.
        assert!(not_read(
            "small.esl",
            &signature_list(RSA2048, &[vec![0x01, 0x03]])
        ));
        assert!(not_read(
            "hash.esl",
            &signature_list(SHA256, &[vec![0x11; 20]])
        ));
        let other = scan("other.bin", &[0u8; 64]);
        assert!(other.is_empty() && !other.partly_read);
        // One of the variables of the owner's keys is a switch.
        let switch = "MokListTrustedRT-605dab50-e046-4300-abb6-3dd810dd8b23";
        assert!(!scan(switch, &[6, 0, 0, 0, 1]).partly_read);
        // And one names the types that the firmware knows.
        let types = [&[6, 0, 0, 0][..], &SHA256, &RSA2048].concat();
        let support = "SignatureSupport-8be4df61-93ca-11d2-aa0d-00e098032b8c";
        assert!(!scan(support, &types).partly_read);
        assert!(scan("types.bin", &types).partly_read);
        assert_eq!(
            variable("MokListRT-605dab50-e046-4300-abb6-3dd810dd8b23").map(|v| v.1),
            Some("keys that the owner of the machine enrolled")
        );
        assert!(not_read("short.esl", &X509));
        assert_eq!(variable("notes-about-keys"), None);
        assert_eq!(
            variable("PK-8be4df61-93ca-11d2-aa0d-00e098032b8c").map(|v| v.1),
            Some("the platform key")
        );
    }

    #[test]
    fn a_signed_update_gives_its_signature_and_its_lists() {
        let algorithm = |oid: &str| derw::sequence(&[&derw::oid(oid).unwrap(), &[0x05, 0x00]]);
        let digest = algorithm("2.16.840.1.101.3.4.2.1");
        let signer = derw::sequence(&[
            &[0x02, 0x01, 0x01],
            &derw::sequence(&[&derw::sequence(&[]), &[0x02, 0x01, 0x07]]),
            &digest,
            &algorithm("1.2.840.113549.1.1.1"),
            &derw::element(0x04, &[0x42; 256]),
        ]);
        let signed_data = derw::sequence(&[
            &[0x02, 0x01, 0x01],
            &derw::element(0x31, &digest),
            &derw::sequence(&[&derw::oid("1.2.840.113549.1.7.1").unwrap()]),
            &derw::element(0x31, &signer),
        ]);
        let with_head = derw::sequence(&[
            &derw::oid("1.2.840.113549.1.7.2").unwrap(),
            &derw::element(0xA0, &signed_data),
        ]);
        let lists = signature_list(RSA2048, &[modulus(3)]);
        let update = |signature: &[u8], content: &[u8]| {
            let mut file = vec![0u8; UPDATE_TIME];
            file[..4].copy_from_slice(&[0xea, 0x07, 0x0c, 0x15]);
            let length = u32::try_from(UPDATE_HEAD - UPDATE_TIME + signature.len()).unwrap();
            file.extend(length.to_le_bytes());
            file.extend(UPDATE_SIGNED);
            file.extend(signature);
            file.extend(content);
            file
        };
        for signature in [&signed_data, &with_head] {
            let found = scan("db.auth", &update(signature, &lists));
            let names: Vec<&str> = found.assets.iter().map(|a| a.name.as_str()).collect();
            assert!(
                names.contains(&"CMS signature (RSA-PKCS1-1.5-SHA-256)"),
                "{names:?}"
            );
            assert!(names.iter().any(|n| n.starts_with("RSA-2048")), "{names:?}");
            assert!(!found.partly_read);
        }
        // What an update of `dbx` lists is forbidden, whatever signs it.
        let found = scan("dbxupdate_x64.bin", &update(&signed_data, &lists));
        assert!(!found.assets.iter().any(|a| a.name.starts_with("RSA-2048")));
        assert!(!found.partly_read);
        // An update that empties the variable has no lists.
        let found = scan("noPK.auth", &update(&signed_data, &[]));
        assert!(!found.assets.is_empty() && !found.partly_read);
        // A signature or a list that is not read is said.
        for file in [
            update(&[0xff; 40], &lists),
            update(&signed_data, &lists[..lists.len() - 1]),
            update(&signed_data, b"other content of a variable"),
            update(&signed_data, &lists)[..200].to_vec(),
        ] {
            assert!(scan("db.auth", &file).partly_read);
        }
        // One byte of the head is wrong: some other file.
        let mut other = update(&signed_data, &lists);
        other[23] = 0;
        let found = scan("db.auth", &other);
        assert!(found.assets.is_empty() && !found.partly_read);
    }
}
