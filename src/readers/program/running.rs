//! Read-only Linux inventory. Nothing from the command line, environment,
//! mapped files, device paths or library directories is read or reported.
use crate::model::{Asset, AssetKind, Basis, Family, Inventory, LibraryAsset, Occurrence};
use crate::readers::code::native;
use crate::readers::keys;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    fs,
    io::{self, Read},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

const MAX_FILE: u64 = 8 * 1024 * 1024;
const MAX_PROCESSES: usize = 65_536;
const MAX_GROUPS: usize = 16_384;
/// The most names of `/proc/crypto` that are taken.
const MAX_NAMES: usize = 4096;
const MAPS: &str = "/proc/[pid]/maps";

fn read(path: &Path, limit: u64) -> io::Result<String> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut data = Vec::new();
    file.take(limit + 1).read_to_end(&mut data)?;
    if u64::try_from(data.len()).unwrap_or(u64::MAX) > limit {
        return Err(io::ErrorKind::FileTooLarge.into());
    }
    Ok(String::from_utf8_lossy(&data).into_owned())
}

#[derive(Eq, PartialEq, Ord, PartialOrd)]
struct Loaded {
    program: String,
    file: String,
    library: &'static str,
    version: Option<String>,
    number: Option<String>,
}

fn mapping(line: &str) -> Option<(&str, super::known::Linked)> {
    // Only the five fields before the pathname are whitespace-delimited.
    // A space is legal in a directory or the name of the mapped file.
    let line = line.strip_suffix(" (deleted)").unwrap_or(line);
    let (fields, path) = line.split_once('/')?;
    if !fields.ends_with(char::is_whitespace) {
        return None;
    }
    let mut it = fields.split_ascii_whitespace();
    let (left, right) = it.next()?.split_once('-')?;
    if ![left, right]
        .iter()
        .all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return None;
    }
    let perms = it.next()?;
    if perms.len() != 4 || perms.as_bytes().get(2) != Some(&b'x') {
        return None;
    }
    it.next()?;
    it.next()?;
    if it.next()?.parse::<u64>().ok()? == 0 {
        return None;
    }
    if it.next().is_some() {
        return None;
    }
    let file = path.rsplit('/').next()?;
    let (stem, ending) = file.split_once(".so")?;
    if file.len() > 96
        || !file
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
        || stem.contains('.')
        || stem.split_once('-').is_some_and(|(_, v)| {
            v.starts_with(|c: char| c.is_ascii_digit())
                && !v.bytes().all(|b| b.is_ascii_digit() || b == b'_')
        })
        || !(ending.is_empty()
            || ending.strip_prefix('.').is_some_and(|v| {
                v.split('.')
                    .all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
            }))
    {
        return None;
    }
    Some((file, super::known::library(file)?))
}

fn add_loaded(inv: &mut Inventory, key: Loaded, n: u32, count: usize) {
    let id = keys::public_id(format!("{}\0{}", key.program, key.file).as_bytes());
    let suffix = if count == 1 { "process" } else { "processes" };
    let mut item = Asset::new(
        format!("crypto/library/loaded/{id}"),
        format!("{} loaded {} ({count} {suffix})", key.program, key.file),
        AssetKind::Library(LibraryAsset {
            library: key.library.to_string(),
            version: key.version,
        }),
        Basis::Read,
        Occurrence::at(MAPS).line(n).symbol("loaded"),
    )
    .with("running.program", key.program)
    .with("running.library", key.file)
    .with("running.processes", count.to_string())
    .with("running.state", "loaded");
    if let Some(number) = key.number {
        item = item.with(super::FILE_NUMBER, number);
    }
    inv.insert(item);
}

fn process(
    dir: &Path,
    budget: &mut u64,
    groups: &mut BTreeMap<Loaded, (u32, usize)>,
) -> io::Result<()> {
    let comm = read(&dir.join("comm"), 256)?;
    let name = comm.strip_suffix('\n').unwrap_or(&comm);
    let program = if !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
    {
        name
    } else {
        "[unnamed]"
    };
    let maps = read(&dir.join("maps"), MAX_FILE.min(*budget))?;
    *budget = budget.saturating_sub(u64::try_from(maps.len()).unwrap_or(u64::MAX));
    let mut seen = BTreeSet::new();
    for (i, line) in maps.lines().enumerate() {
        let Some((file, linked)) = mapping(line) else {
            continue;
        };
        if !seen.insert(file) {
            continue;
        }
        let key = Loaded {
            program: program.to_string(),
            file: file.to_string(),
            library: linked.library,
            version: linked.version(),
            number: linked.file_number(),
        };
        if groups.len() >= MAX_GROUPS && !groups.contains_key(&key) {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        let n = u32::try_from(i + 1).unwrap_or(u32::MAX);
        let group = groups.entry(key).or_insert((n, 0));
        group.0 = group.0.min(n);
        group.1 += 1;
    }
    Ok(())
}

fn processes(root: &Path, inv: &mut Inventory) {
    let mut groups = BTreeMap::new();
    let (mut total, mut unreadable) = (0usize, 0usize);
    let mut budget = 256 * 1024 * 1024u64;
    match fs::read_dir(root) {
        Err(_) => inv
            .scan
            .add_unreadable("/proc", true, "cannot list processes".into(), 20),
        Ok(entries) => {
            for entry in entries {
                let Ok(entry) = entry else {
                    unreadable += 1;
                    continue;
                };
                if !entry
                    .file_name()
                    .as_encoded_bytes()
                    .iter()
                    .all(u8::is_ascii_digit)
                {
                    continue;
                }
                total += 1;
                if total > MAX_PROCESSES || budget == 0 {
                    inv.scan.add_partly_read(MAPS, 20);
                    break;
                }
                if !entry.file_type().is_ok_and(|t| t.is_dir())
                    || process(&entry.path(), &mut budget, &mut groups).is_err()
                {
                    unreadable += 1;
                }
            }
        }
    }
    if unreadable > 0 {
        inv.scan.add_unreadable(
            MAPS,
            false,
            if unreadable == 1 {
                "1 process could not be read, or ended before it was".to_string()
            } else {
                format!("{unreadable} processes could not be read, or ended before they were")
            },
            20,
        );
        inv.scan.unreadable_total = inv
            .scan
            .unreadable_total
            .saturating_add(u64::try_from(unreadable - 1).unwrap_or(u64::MAX));
    }
    for (key, (n, count)) in groups {
        add_loaded(inv, key, n, count);
    }
    inv.scan
        .options
        .insert("running.processes".into(), total.to_string());
    inv.scan
        .options
        .insert("running.unreadable".into(), unreadable.to_string());
}

/// One entry of `/proc/crypto`: what stands between two empty lines.
#[derive(Default)]
struct Block<'a> {
    /// The line of its name
    line: u32,
    name: &'a str,
    driver: &'a str,
    /// Whether no program can ask for it by its name.
    closed: bool,
}

impl<'a> Block<'a> {
    fn take(&mut self, n: usize, line: &'a str) {
        let Some((field, value)) = line.split_once(':') else {
            return;
        };
        let value = value.trim();
        match (field.trim(), value) {
            ("name", _) => {
                self.line = u32::try_from(n).unwrap_or(u32::MAX);
                self.name = value;
            }
            ("driver", _) => self.driver = value,
            // `crypto/proc.c` and `crypto/api.c` of Linux: a part for other
            // drivers, one that the FIPS mode keeps from callers, one that is
            // still looked for. Compressors are no cryptography.
            ("internal", "yes")
            | ("fips", "no")
            | ("type", "larval" | "compression" | "scomp" | "acomp") => self.closed = true,
            _ => {}
        }
    }

    /// The name that says what it is. `stdrng` is a word for any generator:
    /// which one it is stands in the name of the driver, also where the tool
    /// does not know it (`ansi_cprng`, `qcom-rng`).
    fn says(&self) -> &'a str {
        if self.name == "stdrng" && !self.driver.is_empty() {
            self.driver
        } else {
            self.name
        }
    }
}

/// The blocks of `/proc/crypto` that a program can ask for.
fn blocks(data: &str) -> Vec<Block<'_>> {
    let mut out = Vec::new();
    let mut block = Block::default();
    for (i, line) in data.lines().chain([""]).enumerate() {
        if !line.trim().is_empty() {
            block.take(i + 1, line);
            continue;
        }
        let whole = std::mem::take(&mut block);
        // Kernels before 4.2 mark an internal one by its name only.
        if !whole.name.is_empty() && !whole.closed && !whole.name.starts_with("__") {
            out.push(whole);
        }
    }
    out
}

/// The algorithms that the kernel offers: one entry for each, with every name
/// that the kernel has for it. It is an entry apart from the same algorithm in
/// a file: of this one nobody knows whether it is used.
fn kernel(root: &Path, inv: &mut Inventory) {
    let Ok(data) = read(&root.join("crypto"), MAX_FILE) else {
        inv.scan.add_unreadable(
            "/proc/crypto",
            false,
            "cannot read kernel algorithms".into(),
            20,
        );
        return;
    };
    // Each name once, however many drivers it has.
    let mut names: BTreeMap<&str, u32> = BTreeMap::new();
    for block in blocks(&data) {
        names.entry(block.says()).or_insert(block.line);
    }
    if names.len() > MAX_NAMES {
        inv.scan.add_partly_read("/proc/crypto", 20);
    }
    let mut found: BTreeMap<String, (Asset, Vec<&str>)> = BTreeMap::new();
    let mut unknown = 0usize;
    for (name, line) in names.into_iter().take(MAX_NAMES) {
        let specs = native::entries_of_kernel(name);
        let not_known = specs.iter().any(|spec| spec.family == Family::Unknown)
            || (specs.is_empty() && native::of_kernel(name, 0).is_none());
        unknown += usize::from(not_known);
        for spec in specs {
            let place = Occurrence::at("/proc/crypto").line(line).symbol(name);
            let mut asset = Asset::algorithm(spec, Basis::Read, place.clone());
            asset.bom_ref = asset
                .bom_ref
                .replacen("crypto/algorithm/", "crypto/available/", 1);
            let (held, listed) = found
                .entry(asset.bom_ref.clone())
                .or_insert_with(|| (asset, Vec::new()));
            if !listed.contains(&name) {
                if !listed.is_empty() {
                    held.occurrences.push(place);
                }
                listed.push(name);
            }
        }
    }
    for (asset, listed) in found.into_values() {
        inv.insert(
            asset
                .with("running.kernel", listed.join(", "))
                .with("running.state", "available"),
        );
    }
    inv.scan
        .options
        .insert("running.kernelUnclassified".into(), unknown.to_string());
}

/// Instructions of the processor are no algorithm and no protocol: what it has
/// stands among the facts about the scan.
fn cpu(root: &Path, inv: &mut Inventory) {
    let data = read(&root.join("cpuinfo"), MAX_FILE).unwrap_or_else(|_| {
        inv.scan.add_unreadable(
            "/proc/cpuinfo",
            false,
            "cannot read CPU features".into(),
            20,
        );
        String::new()
    });
    let (mut rows, mut aes, mut sha) = (0usize, 0usize, 0usize);
    for line in data.lines() {
        let Some((field, flags)) = line.split_once(':') else {
            continue;
        };
        if !matches!(field.trim(), "flags" | "Features") {
            continue;
        }
        rows += 1;
        aes += usize::from(flags.split_ascii_whitespace().any(|w| w == "aes"));
        sha += usize::from(
            flags
                .split_ascii_whitespace()
                .any(|w| matches!(w, "sha_ni" | "sha1" | "sha2" | "sha3" | "sha512")),
        );
    }
    for (name, count) in [("AES", aes), ("SHA", sha)] {
        let state = if rows == 0 {
            "not stated"
        } else if count == rows {
            "yes"
        } else if count == 0 {
            "no"
        } else {
            "mixed"
        };
        inv.scan
            .options
            .insert(format!("running.cpu{name}"), state.into());
    }
}

pub(crate) fn collect(root: &Path, inv: &mut Inventory) {
    inv.scan.roots.push("/proc".into());
    inv.scan.options.insert("running".into(), "true".into());
    processes(root, inv);
    kernel(root, inv);
    cpu(root, inv);
}

pub(crate) fn summary(inv: &Inventory, out: &mut String) {
    let option = |name: &str| {
        inv.scan
            .options
            .get(name)
            .map_or("not stated", String::as_str)
    };
    let _ = writeln!(
        out,
        "Linux processes inspected {} ({} unreadable)",
        option("running.processes"),
        option("running.unreadable")
    );
    let _ = writeln!(
        out,
        "CPU instruction flags for AES {}, SHA {}",
        option("running.cpuAES"),
        option("running.cpuSHA")
    );
    for a in inv.assets() {
        if let Some(names) = a.properties.get("running.kernel") {
            let names = crate::error::terminal(names);
            let _ = if a.spec().is_some_and(|spec| spec.family == Family::Unknown) {
                writeln!(out, "  Kernel offers {names}, not identified")
            } else {
                let name = crate::error::terminal(&a.name);
                writeln!(out, "  Kernel offers {name} ({names})")
            };
        } else if a.properties.contains_key("running.library") {
            let _ = writeln!(out, "  {}", crate::error::terminal(&a.name));
        }
    }
    let _ = writeln!(
        out,
        "Unclassified kernel entries {}\n",
        option("running.kernelUnclassified")
    );
}

#[cfg(test)]
mod tests {
    use super::collect;
    use crate::model::{AssetKind, Inventory};
    use std::fs::{create_dir, write};

    #[test]
    fn mapping_uses_the_whole_path_and_only_a_valid_library_basename() {
        let prefix = "1000-1100 r-xp 0 01:02 36 ";
        for path in [
            "/libcrypto.so.3 FILLER",
            "/FILLER\\libcrypto.so.3",
            "/libcrypto.so.3 FILLER/other",
            "other /libcrypto.so.3",
        ] {
            assert!(super::mapping(&format!("{prefix}{path}")).is_none());
        }
        let line = format!("{prefix}/FILLER FILLER/libcrypto.so.3 (deleted)");
        assert_eq!(
            super::mapping(&line).map(|(file, _)| file),
            Some("libcrypto.so.3")
        );
    }

    #[test]
    fn unrelated_files_untrusted_program_strings_and_symlinks_are_not_reported() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let dir = root.join("777");
        create_dir(&dir).unwrap();
        write(dir.join("comm"), "FILLER /FILLER\n").unwrap();
        write(dir.join("maps"),"1000-1100 r-xp 0 01:02 36 /FILLER/libcrypto.so.fake\n1000-1100 r--p 0 01:02 36 /FILLER/libssl.so.2\n1000-1100 r-xp 0 01:02 36 /FILLER/libssl.so.3\n").unwrap();
        std::os::unix::fs::symlink(&dir, root.join("888")).unwrap();
        write(root.join("crypto"), "name : FILLER\ndriver : FILLER\n").unwrap();
        write(root.join("cpuinfo"), "model name: FILLER\n").unwrap();
        let mut inv = Inventory::new(20);
        collect(root, &mut inv);
        assert_eq!(
            inv.assets()
                .filter(|a| matches!(a.kind, AssetKind::Library(_)))
                .count(),
            1
        );
        assert_eq!(inv.scan.options["running.unreadable"], "1");
        assert_eq!(inv.scan.options["running.cpuSHA"], "not stated");
        assert!(!format!("{inv:?}").contains("FILLER"));
    }

    #[test]
    fn running_records_do_not_label_absent_instructions_as_available() {
        let temp = tempfile::tempdir().unwrap();
        write(temp.path().join("cpuinfo"), "flags : fpu sse2\n").unwrap();
        write(temp.path().join("crypto"), "").unwrap();
        let mut inventory = Inventory::new(20);
        collect(temp.path(), &mut inventory);
        assert_eq!(inventory.len(), 0);
        assert_eq!(inventory.scan.options["running.cpuAES"], "no");
    }

    /// The inventory of a kernel with this list, and its entries as
    /// `name [names of the kernel] lines`.
    fn offered(crypto: &str) -> (Inventory, Vec<String>) {
        let temp = tempfile::tempdir().unwrap();
        write(temp.path().join("cpuinfo"), "flags : aes sha_ni\n").unwrap();
        write(temp.path().join("crypto"), crypto).unwrap();
        let mut inv = Inventory::new(20);
        collect(temp.path(), &mut inv);
        let entries = inv
            .assets()
            .map(|a| {
                assert!(matches!(a.kind, AssetKind::Algorithm(_)), "{}", a.name);
                assert!(a.is_offered());
                assert!(a.bom_ref.starts_with("crypto/available/"));
                let lines: Vec<_> = a.occurrences.iter().filter_map(|o| o.line).collect();
                format!("{} [{}] {lines:?}", a.name, a.properties["running.kernel"])
            })
            .collect();
        (inv, entries)
    }

    #[test]
    fn what_the_kernel_offers_is_an_algorithm_that_is_judged() {
        let (mut inv, entries) = offered(
            "name : md5\ndriver : a\n\nname : cbc(aes)\ndriver : b\n\n\
             name : cts(cbc(aes))\n\nname : cbc(aes)\ndriver : c\n\n\
             name : phmac(sha256)\n\nname : hmac(sha256)\n\n\
             name : mldsa65\n\nname : ecdh-nist-p192\n\nname : streebog256\n\n\
             name : authenc(hmac(sha1),cbc(des3_ede))\n",
        );
        assert_eq!(
            entries,
            [
                "3DES-CBC [authenc(hmac(sha1),cbc(des3_ede))] [22]",
                "AES-CBC [cbc(aes)] [4]",
                "AES-CTS [cts(cbc(aes))] [7]",
                "ECDH-P-192 [ecdh-nist-p192] [18]",
                "GOSTR3411-2012 [streebog256] [20]",
                "HMAC-SHA-1 [authenc(hmac(sha1),cbc(des3_ede))] [22]",
                "HMAC-SHA-256 [hmac(sha256), phmac(sha256)] [12, 14]",
                "MD5 [md5] [1]",
                "ML-DSA-65 [mldsa65] [16]",
            ]
        );
        assert_eq!(inv.scan.options["running.kernelUnclassified"], "0");
        assert!(inv
            .assets()
            .all(|asset| crate::plan::evidence(asset) == "offered"));
        // As for a compiled program: it is there, and nobody knows its use.
        crate::assess::assess(&mut inv);
        let findings = &inv.findings;
        let md5 = findings
            .iter()
            .find(|f| f.asset == "crypto/available/md5" && f.rule == "weak/broken-hash")
            .unwrap();
        assert_eq!(md5.severity, crate::model::Severity::Medium);
        assert!(
            md5.message
                .ends_with("The kernel offers it; whether anything uses it is not known."),
            "{}",
            md5.message
        );
        assert!(findings
            .iter()
            .any(|f| f.rule == "weak/triple-des" && f.asset == "crypto/available/3des-cbc"));
        let safe = findings.iter().find(|f| f.rule == "quantum/post-quantum");
        assert_eq!(
            safe.unwrap().message,
            "Names ML-DSA-65, made to withstand a quantum computer. The kernel offers it; whether \
             anything uses it is not known."
        );
        let report = crate::output::text::report(&inv);
        assert!(report.contains("  Kernel offers AES-CTS (cts(cbc(aes)))\n"));
        assert!(report.contains("  Kernel offers HMAC-SHA-256 (hmac(sha256), phmac(sha256))\n"));
        assert!(report.contains("0  distinct algorithms"));
    }

    #[test]
    fn names_that_are_not_known_are_named_and_counted_once() {
        let (inv, entries) = offered(
            "name : cbcmac(aes)\ndriver : a\n\nname : cbcmac(aes)\ndriver : b\n\n\
             name : crc32c\n\nname : ecb(cipher_null)\n\nname : FILLER X\n\nname : aegis128\n",
        );
        assert_eq!(
            entries,
            [
                "Unknown (aegis128) [aegis128] [13]",
                "Unknown (cbcmac(aes)) [cbcmac(aes)] [1]"
            ]
        );
        // The one with letters that no name of the kernel has is counted only.
        assert_eq!(inv.scan.options["running.kernelUnclassified"], "3");
        assert!(!format!("{inv:?}").contains("FILLER"));
        assert!(inv
            .assets()
            .all(|asset| crate::plan::evidence(asset) == "unresolved"));
    }

    #[test]
    fn what_no_program_can_ask_the_kernel_for_is_not_offered() {
        let (inv, entries) = offered(
            "name : __gcm(aes)\ninternal : no\n\nname : rc\ntype : larval\n\n\
             name : ctr(aes)\ninternal : yes\n\nname : md5\nfips : no\n\n\
             name : newpress\ntype : scomp\n\nname : sha256\ninternal : no\nfips : yes\n\n\
             name : stdrng\ndriver : drbg_nopr_hmac_sha512\n\nname : stdrng\ndriver : own\n\n\
             driver : aes\n\nname :\n\nname",
        );
        assert_eq!(
            entries,
            [
                "HMAC_DRBG-SHA-512 [drbg_nopr_hmac_sha512] [20]",
                "SHA-256 [sha256] [16]",
                "Unknown (own) [own] [23]",
            ]
        );
        assert_eq!(inv.scan.options["running.kernelUnclassified"], "1");
    }

    #[test]
    fn a_generator_of_the_kernel_that_is_not_known_is_said_by_its_driver() {
        let (inv, entries) = offered(
            "name : stdrng\ndriver : ansi_cprng\n\nname : stdrng\ndriver : qcom-rng\n\n\
             name : stdrng\ndriver : ansi_cprng\n\nname : stdrng\ndriver : jitterentropy_rng\n\n\
             name : jitterentropy_rng\ndriver : jitterentropy_rng\n\n\
             name : stdrng\ndriver : drbg_pr_ctr_aes256\n\nname : stdrng\ndriver : FILLER X\n\n\
             name : stdrng\ndriver : exynos_rng\ninternal : yes\n\nname : stdrng\n",
        );
        assert_eq!(
            entries,
            [
                "CTR_DRBG-AES-256 [drbg_pr_ctr_aes256] [16]",
                "Unknown (ansi_cprng) [ansi_cprng] [1]",
                "Unknown (qcom-rng) [qcom-rng] [4]",
            ]
        );
        assert_eq!(inv.scan.options["running.kernelUnclassified"], "3");
        assert!(!format!("{inv:?}").contains("FILLER"));
    }

    #[test]
    fn an_algorithm_of_the_kernel_stays_apart_from_the_same_one_in_a_file() {
        let (mut inv, _) = offered("name : md5\n");
        let spec = crate::knowledge::names::parse("MD5").unwrap();
        inv.insert(crate::model::Asset::algorithm(
            spec,
            crate::model::Basis::Read,
            crate::model::Occurrence::at("app.conf").line(1),
        ));
        assert_eq!(inv.len(), 2);
        let used = inv.get("crypto/algorithm/md5").unwrap();
        assert!(!used.is_offered());
        crate::assess::assess(&mut inv);
        let severity = |asset: &str| {
            let of = |f: &&crate::model::Finding| f.asset == asset && f.rule == "weak/broken-hash";
            inv.findings.iter().find(of).map(|f| f.severity)
        };
        assert!(severity("crypto/algorithm/md5") > severity("crypto/available/md5"));
        assert_eq!(crate::output::text::counts(&inv).algorithms, 1);
        assert_eq!(
            crate::output::text::quantum_counts(&inv)
                .values()
                .sum::<usize>(),
            1
        );
    }

    #[test]
    fn mappings_count_each_program_process_once_and_keep_only_the_library_number() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        for id in ["111", "222", "333"] {
            let dir = root.join(id);
            create_dir(&dir).unwrap();
            write(dir.join("comm"), "sample\n").unwrap();
            write(dir.join("cmdline"), "FILLER").unwrap();
            if id != "333" {
                write(dir.join("maps"),"1000-1100 r--p 00000000 01:02 36 /FILLER/libcrypto.so.3\n1100-1210 r-xp 00001000 01:02 36 /FILLER/libcrypto.so.3\n1300-1400 r-xp 00000000 01:02 40 /FILLER/libssl.so.1.1 (deleted)\n1500-1600 r-xp 00000000 01:02 41 /FILLER/libgnutls.so.30\n").unwrap();
            }
        }
        write(root.join("crypto"),"name         : cbc(aes)\ndriver       : FILLER\ntype         : skcipher\n\nname         : sha256\n").unwrap();
        write(
            root.join("cpuinfo"),
            "processor : 0\nflags : xsave aes sha_ni\n",
        )
        .unwrap();
        let mut inv = Inventory::new(50);
        collect(root, &mut inv);
        let loaded: Vec<_> = inv
            .assets()
            .filter(|a| matches!(a.kind, AssetKind::Library(_)))
            .collect();
        assert_eq!(loaded.len(), 3);
        assert!(loaded
            .iter()
            .all(|a| a.properties["running.processes"] == "2"
                && a.properties["running.program"] == "sample"
                && a.name.contains("loaded")));
        assert!(loaded
            .iter()
            .any(|a| matches!(&a.kind,AssetKind::Library(l) if l.version.as_deref()==Some("1.1"))));
        assert!(loaded.iter().any(|a| matches!(&a.kind,
                AssetKind::Library(l) if l.library == "GnuTLS" && l.version.is_none())
            && a.properties["library.fileNumber"] == "30"));
        assert_eq!(inv.scan.options["running.unreadable"], "1");
        assert_eq!(inv.scan.options["running.cpuAES"], "yes");
        assert_eq!(inv.scan.options["running.cpuSHA"], "yes");
        assert!(inv
            .assets()
            .any(|a| a.properties.contains_key("running.kernel")));
        assert!(inv
            .assets()
            .all(|a| a.occurrences.iter().all(|o| o.line.is_some())));
        let report = crate::output::text::report(&inv);
        assert!(
            report.contains("sample") && report.contains("loaded") && report.contains("unreadable")
        );
        assert!(!format!("{:?}{}", inv, report).contains("FILLER"));
    }
    #[test]
    fn cpu_feature_lines_are_whole_tokens_and_mixed_cores_do_not_claim_uniform_support() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        write(
            root.join("cpuinfo"),
            "Features : aes sha2\nFeatures : notaes nosha2\n",
        )
        .unwrap();
        write(root.join("crypto"), "").unwrap();
        let mut inv = Inventory::new(20);
        collect(root, &mut inv);
        assert_eq!(inv.scan.options["running.cpuAES"], "mixed");
        assert_eq!(inv.scan.options["running.cpuSHA"], "mixed");
    }
}
