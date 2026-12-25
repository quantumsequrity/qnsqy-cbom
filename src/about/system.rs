//! The operating system of a scanned root or image, from the file in which
//! the system states it.
//!
//! Linux and other free systems have `/etc/os-release`, and where that is
//! missing `/usr/lib/os-release` (os-release(5): the fields `NAME`,
//! `VERSION_ID`, `CPE_NAME` and the way of quoting). macOS has
//! `SystemVersion.plist`, with the names that `CFUtilities.c` of Apple's
//! CoreFoundation reads. The files count only at these places below the root
//! that is scanned, or below the top of a tar file, which is what an image or
//! a layer of one is: a file of this name elsewhere says nothing about the
//! system.

use crate::model::{Asset, AssetKind, Basis, LibraryAsset, Occurrence};

/// The places, the one that counts first.
const RELEASE: &[&str] = &["etc/os-release", "usr/lib/os-release"];
const APPLE: &str = "System/Library/CoreServices/SystemVersion.plist";
/// The identifier of the entry that carries a system through the scan.
const MARK: &str = "qnsqy-cbom/operating-system";
/// The property of such an entry with the root to which its file belongs, when
/// that is not the outermost archive: a disk image can hold several systems.
pub(crate) const ROOT: &str = "root";
/// The largest of these files that is read. A real one has about 1 KiB.
const LARGEST: usize = 64 * 1024;
/// The longest value that is taken.
const LONGEST: usize = 256;
/// The most systems of one scan that are listed.
const MOST: usize = 64;
/// The most places of one system that are listed.
const MOST_PLACES: usize = 16;

/// An operating system, as its files name it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperatingSystem {
    /// The name, without a version
    pub name: String,
    /// The version
    pub version: Option<String>,
    /// The CPE name that the file states
    pub cpe: Option<String>,
    /// The files that say so
    pub places: Vec<String>,
}

/// Which form a CPE name has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cpe {
    /// The URI of version 2.2, `cpe:/o:vendor:product:version`
    Uri,
    /// The formatted string of version 2.3, with its eleven fields
    Formatted,
}

/// The form of a CPE name, `None` for one that follows neither.
///
/// NIST IR 7695, 6.1 (the URI) and 6.2 (the formatted string).
#[must_use]
pub fn cpe_form(name: &str) -> Option<Cpe> {
    let allowed = |extra: &str| {
        name.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-~%:".contains(c) || extra.contains(c))
    };
    if let Some(rest) = name.strip_prefix("cpe:/") {
        let parts: Vec<&str> = rest.split(':').collect();
        let kind = matches!(parts.first(), Some(&("a" | "o" | "h")));
        return (kind && parts.len() <= 7 && allowed("/")).then_some(Cpe::Uri);
    }
    let rest = name.strip_prefix("cpe:2.3:")?;
    // A colon inside a field stands behind a backslash.
    let mut fields = 1;
    let mut behind = false;
    for c in rest.chars() {
        match c {
            '\\' if !behind => {
                behind = true;
                continue;
            }
            ':' if !behind => fields += 1,
            _ => {}
        }
        behind = false;
    }
    let kind = ["a:", "o:", "h:"].iter().any(|k| rest.starts_with(k));
    let printable = rest.chars().all(|c| c.is_ascii_graphic());
    (kind && fields == 11 && printable && !behind).then_some(Cpe::Formatted)
}

/// A value of `os-release`, without its quotes.
fn unquoted(value: &str) -> Option<String> {
    let value = value.trim();
    let (inner, shell) = if let Some(rest) = value.strip_prefix('\'') {
        (rest.strip_suffix('\'')?, false)
    } else if let Some(rest) = value.strip_prefix('"') {
        (rest.strip_suffix('"')?, true)
    } else {
        (value, true)
    };
    let mut out = String::new();
    let mut signs = inner.chars();
    while let Some(sign) = signs.next() {
        out.push(if shell && sign == '\\' {
            signs.next()?
        } else {
            sign
        });
    }
    let out = out.trim().to_string();
    let good = !out.is_empty()
        && out.chars().count() <= LONGEST
        && !out.chars().any(|c| c.is_control() || c == '\u{fffd}');
    good.then_some(out)
}

/// The fields of `os-release` that are used. The last one of a name counts.
fn release(text: &str) -> Option<(String, Option<String>, Option<String>)> {
    let field = |wanted: &str| {
        text.lines()
            .filter_map(|line| line.trim_start().split_once('='))
            .rfind(|(name, _)| *name == wanted)
            .and_then(|(_, value)| unquoted(value))
    };
    let name = field("NAME").or_else(|| field("ID"))?;
    Some((name, field("VERSION_ID"), field("CPE_NAME")))
}

/// A text of a property list in XML.
fn property(text: &str, wanted: &str) -> Option<String> {
    let (_, rest) = text.split_once(&format!("<key>{wanted}</key>"))?;
    let (value, _) = rest
        .trim_start()
        .strip_prefix("<string>")?
        .split_once("</string>")?;
    // No name or version of a system needs a sign that XML writes otherwise.
    (!value.contains(['<', '&']))
        .then(|| unquoted(value))
        .flatten()
}

/// Whether the file at a path below the root, or below the top of an image,
/// states the operating system.
#[must_use]
pub fn is_place(path: &str) -> bool {
    let path = path.trim_start_matches("./");
    RELEASE.contains(&path) || path == APPLE
}

/// What a file at such a place says, as an entry that goes through the scan
/// with the others: so the system in a layer of an image is marked like them
/// when a later layer replaces the file.
pub(crate) fn read(path: &str, bytes: &[u8], location: &str) -> Option<Asset> {
    if bytes.len() > LARGEST {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?;
    let (name, version, cpe) = if path.trim_start_matches("./") == APPLE {
        (
            property(text, "ProductName")?,
            property(text, "ProductVersion"),
            None,
        )
    } else {
        release(text)?
    };
    let mut asset = Asset::new(
        MARK.to_string(),
        name,
        AssetKind::Library(LibraryAsset {
            library: MARK.to_string(),
            version,
        }),
        Basis::Read,
        Occurrence::at(location),
    );
    if let Some(cpe) = cpe {
        asset = asset.with("cpe", cpe);
    }
    Some(asset)
}

/// Whether an entry of a scan is one of [`read`].
pub(crate) fn is_mark(asset: &Asset) -> bool {
    asset.bom_ref == MARK
}

/// The systems of a scan. In an image the file of the last layer counts, and
/// `etc/os-release` before `usr/lib/os-release`.
pub(crate) fn collect(marks: Vec<Asset>) -> Vec<OperatingSystem> {
    let mut seen: Vec<(String, bool, Asset)> = marks
        .into_iter()
        .filter_map(|asset| {
            let place = asset.occurrences.first()?;
            if place.taken_away().is_some() {
                return None;
            }
            // The outermost archive is the image, and without one the path
            // in front of the known place is the root.
            let location = place.location.clone();
            let second = location.ends_with("usr/lib/os-release");
            let root = match (asset.properties.get(ROOT), location.split_once("!/")) {
                (Some(root), _) => root.clone(),
                (None, Some((image, _))) => image.to_string(),
                (None, None) => RELEASE
                    .iter()
                    .chain([&APPLE])
                    .find_map(|known| location.strip_suffix(known))
                    .unwrap_or_default()
                    .to_string(),
            };
            Some((root, second, asset))
        })
        .collect();
    let first: Vec<String> = seen
        .iter()
        .filter(|(_, second, _)| !second)
        .map(|(root, _, _)| root.clone())
        .collect();
    seen.retain(|(root, second, _)| !second || !first.contains(root));
    let mut out: Vec<OperatingSystem> = Vec::new();
    for (_, _, asset) in seen {
        let AssetKind::Library(library) = asset.kind else {
            continue;
        };
        let cpe = asset.properties.get("cpe").cloned();
        let places = asset.occurrences.into_iter().map(|o| o.location);
        let same = out.iter().position(|system| {
            system.name == asset.name && system.version == library.version && system.cpe == cpe
        });
        if let Some(system) = same.and_then(|index| out.get_mut(index)) {
            system.places.extend(places.take(1));
        } else if out.len() < MOST {
            out.push(OperatingSystem {
                name: asset.name,
                version: library.version,
                cpe,
                places: places.collect(),
            });
        }
    }
    for system in &mut out {
        system.places.sort();
        system.places.dedup();
        system.places.truncate(MOST_PLACES);
    }
    out.sort_by(|a, b| (&a.name, &a.version).cmp(&(&b.name, &b.version)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const FEDORA: &str = "NAME=\"Fedora Linux\"\nVERSION=\"44 (Workstation Edition)\"\nID=fedora\n\
        VERSION_ID=44\nPRETTY_NAME=\"Fedora Linux 44 (Workstation Edition)\"\n\
        CPE_NAME=\"cpe:/o:fedoraproject:fedora:44\"\n";

    fn systems(files: &[(&str, &str)]) -> Vec<(String, Option<String>, Option<String>)> {
        let marks = files
            .iter()
            .filter_map(|(location, text)| {
                let path = location.rsplit("!/").next().unwrap();
                read(path, text.as_bytes(), location)
            })
            .collect();
        collect(marks)
            .into_iter()
            .map(|system| (system.name, system.version, system.cpe))
            .collect()
    }

    fn one(
        name: &str,
        version: &str,
        cpe: Option<&str>,
    ) -> (String, Option<String>, Option<String>) {
        (
            name.to_string(),
            Some(version.to_string()),
            cpe.map(str::to_string),
        )
    }

    #[test]
    fn a_system_is_named_as_its_file_says() {
        assert_eq!(
            systems(&[("etc/os-release", FEDORA)]),
            [one(
                "Fedora Linux",
                "44",
                Some("cpe:/o:fedoraproject:fedora:44")
            )]
        );
        // Without quotes, with comments, the last one of two counts.
        assert_eq!(
            systems(&[(
                "etc/os-release",
                "# x\nID=alpine\nNAME='Alpine Linux'\nVERSION_ID=3.19.0\nVERSION_ID=3.20.1\n"
            )]),
            [one("Alpine Linux", "3.20.1", None)]
        );
        let plist = "<?xml version=\"1.0\"?><plist><dict>\n<key>ProductBuildVersion</key>\n\
            <string>25A1</string>\n<key>ProductName</key>\n\t<string>macOS</string>\n\
            <key>ProductVersion</key>\n<string>26.1</string></dict></plist>";
        assert_eq!(systems(&[(APPLE, plist)]), [one("macOS", "26.1", None)]);
    }

    #[test]
    fn a_rolling_system_has_no_version_and_none_is_made_up() {
        assert_eq!(
            systems(&[("etc/os-release", "NAME=\"Arch Linux\"\nID=arch\n")]),
            [("Arch Linux".to_string(), None, None)]
        );
    }

    #[test]
    fn the_first_file_counts_and_the_same_system_stands_once() {
        let other = FEDORA.replace("44", "43");
        assert_eq!(
            systems(&[("usr/lib/os-release", &other), ("etc/os-release", FEDORA)]).len(),
            1
        );
        assert_eq!(
            systems(&[("usr/lib/os-release", FEDORA)]),
            systems(&[("etc/os-release", FEDORA)])
        );
        // Two images are two, and two of the same system are one.
        assert_eq!(
            systems(&[
                ("a.tar!/etc/os-release", FEDORA),
                ("b.tar!/usr/lib/os-release", &other)
            ])
            .len(),
            2
        );
        assert_eq!(
            systems(&[
                ("a.tar!/etc/os-release", FEDORA),
                ("b.tar!/etc/os-release", FEDORA)
            ])
            .len(),
            1
        );
    }

    #[test]
    fn a_file_elsewhere_says_nothing() {
        for path in [
            "os-release",
            "rootfs/etc/os-release",
            "etc/os-release.bak",
            "etc/lsb-release",
            "System/Library/CoreServices/SystemVersion.plist/x",
            "",
        ] {
            assert!(!is_place(path), "{path}");
        }
        for path in ["etc/os-release", "./usr/lib/os-release", APPLE] {
            assert!(is_place(path), "{path}");
        }
    }

    #[test]
    fn cut_and_hostile_files_say_nothing_or_end_quickly() {
        for text in [
            "",
            "NAME=",
            "NAME=\"open",
            "NAME=\"a\\",
            "NAME=\"\"",
            "NAME=\"two\u{7}\"",
            "name=x",
            "MY_NAME=x",
        ] {
            assert!(systems(&[("etc/os-release", text)]).is_empty(), "{text:?}");
        }
        let long = format!("NAME={}", "x".repeat(300));
        assert!(systems(&[("etc/os-release", &long)]).is_empty());
        let large = format!("NAME=x\n{}", "#\n".repeat(LARGEST));
        assert!(systems(&[("etc/os-release", &large)]).is_empty());
        for cut in 0..FEDORA.len() {
            let _ = systems(&[("etc/os-release", &FEDORA[..cut])]);
        }
        assert!(systems(&[(APPLE, "<key>ProductName</key><string>a&amp;b</string>")]).is_empty());
        assert!(systems(&[(APPLE, "<key>ProductName</key>")]).is_empty());
    }

    #[test]
    fn a_cpe_name_has_one_of_two_forms() {
        for (name, form) in [
            ("cpe:/o:fedoraproject:fedora:44", Some(Cpe::Uri)),
            ("cpe:/o:redhat:enterprise_linux:9::baseos", Some(Cpe::Uri)),
            (
                "cpe:2.3:o:debian:debian_linux:12:*:*:*:*:*:*:*",
                Some(Cpe::Formatted),
            ),
            ("cpe:2.3:o:a\\:b:c:12:*:*:*:*:*:*:*", Some(Cpe::Formatted)),
            // As Amazon Linux writes it: too short for version 2.3.
            ("cpe:2.3:o:amazon:amazon_linux:2023", None),
            ("cpe:/x:a:b", None),
            ("cpe:/o:a:b c", None),
            ("fedora", None),
            ("", None),
        ] {
            assert_eq!(cpe_form(name), form, "{name}");
        }
    }
}
