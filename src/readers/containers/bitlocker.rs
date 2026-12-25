//! BitLocker, which encrypts the disks of Windows.
//!
//! The first sector of a volume says where its description lies, of which
//! there are three copies. The description is not encrypted: it names the
//! cipher, and for each copy of the volume's key what opens it. A volume
//! whose protection is suspended has its key beside it in the clear; that is
//! said, and the key is not read. While Windows encrypts or decrypts a
//! volume, a part of it is not encrypted, and the description says that too.
//!
//! Sources: the format description of the libyal project (libbde), and for
//! the state of a volume the source of dislocker
//! (`include/dislocker/metadata/metadata.priv.h`, `state_types`) and of
//! cryptsetup (`lib/bitlk/bitlk.h`, `BITLK_STATE_NORMAL`).

use super::Container;
use crate::fsio::FileView;
use crate::model::{AlgorithmSpec, Basis, Family, Mode};
use crate::parse::{le_u16, le_u32, le_u64};

const MARK: &[u8] = b"-FVE-FS-";
/// The sizes of the two headers in front of the entries.
const BLOCK_HEADER: usize = 64;
const HEADER: usize = 48;
/// The most bytes of a description that are read.
const MOST: usize = 64 * 1024;

/// The ciphers: the number, the size of the key, the mode, and whether the
/// diffuser that came with the first versions is used as well.
const METHODS: [(u32, u32, Mode, bool); 6] = [
    (0x8000, 128, Mode::Cbc, true),
    (0x8001, 256, Mode::Cbc, true),
    (0x8002, 128, Mode::Cbc, false),
    (0x8003, 256, Mode::Cbc, false),
    (0x8004, 128, Mode::Xts, false),
    (0x8005, 256, Mode::Xts, false),
];

/// Why the cipher of a volume is not known. The number follows.
pub(in crate::readers) const NUMBER_NOT_KNOWN: &str = "the cipher has the unknown number";
/// What opens a copy of the volume's key.
const PROTECTORS: [(u16, &str); 6] = [
    (0x0000, CLEAR),
    (0x0100, "TPM"),
    (0x0200, "startup key"),
    (0x0500, "TPM and PIN"),
    (0x0800, "recovery password"),
    (0x2000, "password"),
];
const CLEAR: &str = "key in the clear";

/// The states of a volume in which not all of it is encrypted. 4 stands for
/// a volume that is.
const DECRYPTED: u16 = 1;
const IN_CHANGE: u16 = 2;
/// What is written gets encrypted, the rest follows later ("encrypt on
/// write")
const ON_WRITE: u16 = 3;
const CHANGE_PAUSED: u16 = 5;

/// What the description of a volume says.
struct Description {
    state: u16,
    /// The number of the cipher
    method: u32,
    entries: Vec<u8>,
}

/// Where the copies of the description can lie, in bytes from the start.
fn places(head: &[u8]) -> Vec<u64> {
    let wide = |at: usize| head.get(at..).and_then(le_u64);
    // Windows Vista gives the number of a cluster, later versions give bytes.
    let cluster = || {
        let sector = u64::from(le_u16(head.get(11..)?)?);
        let cluster = sector * u64::from(*head.get(13)?);
        wide(56)?.checked_mul(cluster)
    };
    let to_go = [440, 448, 456];
    let later = [176, 184, 192].into_iter().chain(to_go);
    let mut places: Vec<u64> = cluster().into_iter().collect();
    places.extend(later.filter_map(wide));
    places.retain(|place| *place != 0);
    places
}

/// The description at one place.
fn description(view: &mut FileView, place: u64) -> Option<Description> {
    let headers = view.read_at(place, BLOCK_HEADER + HEADER).ok()?.to_vec();
    let own = headers.get(BLOCK_HEADER..)?;
    let known = headers.starts_with(MARK)
        && matches!(le_u16(headers.get(10..)?)?, 1 | 2)
        && le_u32(own.get(4..)?)? == 1
        && le_u32(own.get(8..)?)? == HEADER as u32;
    if !known {
        return None;
    }
    let size = usize::try_from(le_u32(own)?).ok()?.clamp(HEADER, MOST);
    let first = place.checked_add((BLOCK_HEADER + HEADER) as u64)?;
    Some(Description {
        state: le_u16(headers.get(12..)?)?,
        method: le_u32(own.get(36..)?)? & 0xFFFF,
        entries: view.read_at(first, size - HEADER).ok()?.to_vec(),
    })
}

/// What opens the copies of the volume's key, and whether the list was read
/// to its end.
fn protectors(mut entries: &[u8]) -> (Vec<&'static str>, bool) {
    let mut found = Vec::new();
    // Zeros may stand behind the last entry.
    while let Some(size) = le_u16(entries).map(usize::from).filter(|n| *n != 0) {
        let Some(entry) = entries.get(..size).filter(|_| size >= 8) else {
            return (found, false);
        };
        let number = |at: usize| entry.get(at..).and_then(le_u16);
        // The master key of the volume, and its protection behind the
        // identifier, the time and two bytes.
        if (number(2), number(4)) == (Some(2), Some(8)) {
            let kind = number(8 + 26);
            let name = PROTECTORS.iter().find(|(n, _)| Some(*n) == kind);
            let name = name.map_or("another kind", |(_, name)| name);
            if !found.contains(&name) {
                found.push(name);
            }
        }
        entries = entries.get(size..).unwrap_or_default();
    }
    (found, true)
}

pub(super) fn read(view: &mut FileView, file: &str) -> Container {
    let mut volume = Container::new(format!("BitLocker volume: {file}"), "BitLocker volume");
    let places = places(view.head());
    let found = places.into_iter().find_map(|at| description(view, at));
    let Some(found) = found else {
        volume.protection = "not read".to_string();
        volume.unread = Some("the description of the volume was not found".to_string());
        return volume;
    };
    let method = found.method;
    match METHODS.iter().find(|(number, ..)| *number == method) {
        // The cipher that it would have.
        _ if found.state == DECRYPTED => {}
        Some((_, bits, mode, diffuser)) => {
            let cipher = AlgorithmSpec::new(Family::Aes)
                .maybe_bits(Some(*bits))
                .maybe_mode(Some(*mode));
            volume.cipher = Some((cipher, Basis::Read));
            if *diffuser {
                volume.fact("bitlocker.diffuser", "Elephant");
            }
        }
        None => {
            volume.unread = Some(format!("{NUMBER_NOT_KNOWN} {method:#06x}"));
        }
    }
    let (protectors, whole) = protectors(&found.entries);
    volume.protection = if protectors.is_empty() {
        "not read".to_string()
    } else if protectors.contains(&CLEAR) {
        "none".to_string()
    } else {
        protectors.join(", ")
    };
    if !protectors.is_empty() {
        volume.fact("bitlocker.keyProtectors", protectors.join(", "));
    }
    if !whole || protectors.is_empty() {
        let why = "the list of what opens the volume could not be read to its end";
        volume.unread.get_or_insert_with(|| why.to_string());
    }
    match found.state {
        DECRYPTED => volume.not_encrypted(
            true,
            "BitLocker is set up on it, and the state in its description is \"decrypted\"",
        ),
        IN_CHANGE | ON_WRITE | CHANGE_PAUSED => volume.not_encrypted(
            false,
            "BitLocker has begun to encrypt or to decrypt it, and has not finished",
        ),
        _ => {}
    }
    volume
}

#[cfg(test)]
pub(crate) mod tests {
    use super::super::tests::{names, scan};
    use super::*;
    use crate::model::{Found, Inventory, Severity};

    /// An entry of the description that holds a copy of the volume's key,
    /// with filler where the key would be.
    fn key(protection: u16) -> Vec<u8> {
        let mut entry = vec![0u8; 8 + 28];
        entry[2] = 2;
        entry[4] = 8;
        entry[6] = 1;
        entry[8 + 26..8 + 28].copy_from_slice(&protection.to_le_bytes());
        entry.extend([0x42; 20]);
        let size = u16::try_from(entry.len()).unwrap();
        entry[..2].copy_from_slice(&size.to_le_bytes());
        entry
    }

    /// A volume of BitLocker with nothing but its descriptions. `form` says
    /// how the first sector leads to them: as Vista does, as later versions
    /// do, or as on a memory stick.
    pub(crate) fn volume(form: &str, method: u32, protections: &[u16]) -> Vec<u8> {
        let mut disk = vec![0u8; 256 * 1024];
        let at = 128 * 1024usize;
        disk[3..11].copy_from_slice(MARK);
        disk[11..14].copy_from_slice(&[0, 2, 8]);
        disk[510..512].copy_from_slice(&[0x55, 0xAA]);
        let place = u64::try_from(at).unwrap().to_le_bytes();
        match form {
            "vista" => disk[56..64].copy_from_slice(&(at as u64 / 4096).to_le_bytes()),
            "to go" => {
                disk[3..11].copy_from_slice(b"MSWIN4.1");
                disk[424..440].copy_from_slice(&[
                    0x3B, 0xD6, 0x67, 0x49, 0x29, 0x2E, 0xD8, 0x4A, 0x83, 0x99, 0xF6, 0xA3, 0x39,
                    0xE3, 0xD0, 0x01,
                ]);
                disk[440..448].copy_from_slice(&place);
            }
            // The first copy is damaged, the second is not.
            _ => {
                disk[176..184].copy_from_slice(&4096u64.to_le_bytes());
                disk[184..192].copy_from_slice(&place);
            }
        }
        let entries: Vec<u8> = protections.iter().flat_map(|kind| key(*kind)).collect();
        let mut block = vec![0u8; 112];
        block[..8].copy_from_slice(MARK);
        block[10] = if form == "vista" { 1 } else { 2 };
        // The state: all is encrypted, and stays so.
        block[12] = 4;
        block[14] = 4;
        let size = u32::try_from(48 + entries.len()).unwrap();
        block[64..68].copy_from_slice(&size.to_le_bytes());
        block[68] = 1;
        block[72] = 48;
        block[100..104].copy_from_slice(&method.to_le_bytes());
        block.extend(entries);
        disk[at..at + block.len()].copy_from_slice(&block);
        disk
    }

    #[test]
    fn a_volume_names_its_cipher_and_what_opens_it() {
        for (form, method, cipher) in [
            ("vista", 0x8000, "AES-128-CBC"),
            ("later", 0x8003, "AES-256-CBC"),
            ("later", 0x8004, "AES-128-XTS"),
            ("to go", 0x0001_8005, "AES-256-XTS"),
        ] {
            let found = scan("disk.img", &volume(form, method, &[0x0100, 0x0800]));
            assert_eq!(
                names(&found),
                [cipher, "BitLocker volume: disk.img"],
                "{form}"
            );
            let properties = &found.assets[1].properties;
            assert_eq!(properties["protection"], "TPM, recovery password");
            assert_eq!(
                properties.contains_key("bitlocker.diffuser"),
                method == 0x8000
            );
            let texts = [properties.contains_key("read"), says(found).is_empty()];
            assert_eq!(texts, [false, true], "{form}");
        }
    }

    /// The rule and the text of each finding of high weight.
    fn says(found: Found) -> Vec<(&'static str, String)> {
        let mut inventory = Inventory::new(100);
        inventory.absorb(found);
        inventory.finish();
        crate::assess::assess(&mut inventory);
        let findings = inventory.findings.into_iter();
        findings
            .filter(|finding| matches!(finding.severity, Severity::Critical | Severity::High))
            .map(|finding| (finding.rule, finding.message))
            .collect()
    }

    /// While the protection is suspended, everybody who has the disk can read
    /// it.
    #[test]
    fn a_key_in_the_clear_is_no_protection() {
        let text = "The key of the volume is stored beside the data in the clear: anyone who has \
                    the disk or a copy of it can read the data.";
        for (form, protectors, listed) in [
            ("later", &[0][..], "key in the clear"),
            ("later", &[0x0100, 0], "TPM, key in the clear"),
            (
                "to go",
                &[0x2000, 0x0800, 0],
                "password, recovery password, key in the clear",
            ),
            ("vista", &[0, 0x0100], "key in the clear, TPM"),
        ] {
            let found = scan("disk.img", &volume(form, 0x8004, protectors));
            let properties = &found.assets[1].properties;
            assert_eq!(properties["protection"], "none");
            assert_eq!(properties["bitlocker.keyProtectors"], listed);
            let rule = "protection/unencrypted-volume-key";
            assert_eq!(says(found), [(rule, text.to_string())]);
        }
    }

    /// While Windows encrypts or decrypts a volume, a part of it is not
    /// encrypted.
    #[test]
    fn a_volume_that_is_encrypted_in_part_says_so() {
        let in_state = |state: u8, protectors: &[u16]| {
            let mut disk = volume("later", 0x8004, protectors);
            disk[128 * 1024 + 12] = state;
            scan("disk.img", &disk)
        };
        let part = "Part of the volume is not encrypted: BitLocker has begun to encrypt or to \
                    decrypt it, and has not finished.";
        for state in [2, 3, 5] {
            let found = in_state(state, &[0x0100]);
            assert_eq!(names(&found), ["AES-128-XTS", "BitLocker volume: disk.img"]);
            assert_eq!(found.assets[1].properties["protection"], "TPM");
            assert_eq!(says(found), [("weak/no-encryption", part.to_string())]);
            // Its key in the clear is another thing, and is said beside it.
            assert_eq!(says(in_state(state, &[0])).len(), 2);
        }
        let none = in_state(1, &[0]);
        assert_eq!(names(&none), ["BitLocker volume: disk.img"]);
        assert_eq!(none.assets[0].properties["protection"], "none");
        assert_eq!(
            says(none),
            [(
                "weak/no-encryption",
                "The volume is not encrypted: BitLocker is set up on it, and the state in its \
                 description is \"decrypted\"."
                    .to_string()
            )]
        );
        assert!(says(in_state(4, &[0x0100])).is_empty());
    }

    #[test]
    fn what_a_damaged_volume_does_not_say_is_not_claimed() {
        let whole = volume("later", 0x8004, &[0x0100]);
        let cut = scan("disk.img", &whole[..100 * 1024]);
        assert_eq!(names(&cut), ["BitLocker volume: disk.img"]);
        assert_eq!(cut.assets[0].properties["read"], "false");
        assert_eq!(cut.assets[0].properties["protection"], "not read");
        let other = scan("disk.img", &volume("later", 0x9009, &[]));
        assert_eq!(names(&other), ["BitLocker volume: disk.img"]);
        let reason = &other.assets[0].properties["read.reason"];
        assert_eq!(reason, "the cipher has the unknown number 0x9009");
        // An entry without a size, and one that is longer than what is there.
        for size in [0u16, 7, 9000] {
            let mut odd = whole.clone();
            odd[128 * 1024 + 112..][..2].copy_from_slice(&size.to_le_bytes());
            let found = scan("disk.img", &odd);
            assert_eq!(found.assets[1].properties["protection"], "not read");
            assert_eq!(found.assets[1].properties["read"], "false");
        }
        // The first entry is whole, and what stands behind it is not: a key
        // in the clear could be there.
        let mut half = volume("later", 0x8004, &[0x0100, 0]);
        let second = 128 * 1024 + 112 + key(0).len();
        half[second..][..2].copy_from_slice(&9000u16.to_le_bytes());
        let found = scan("disk.img", &half);
        let properties = &found.assets[1].properties;
        assert_eq!(properties["protection"], "TPM");
        assert_eq!(
            properties["read.reason"],
            "the list of what opens the volume could not be read to its end"
        );
    }
}
