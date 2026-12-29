//! The report a person reads in a terminal.
//!
//! It answers, in this order: what was scanned and how completely; what is
//! broken today; what can be harvested now and decrypted later; what has a
//! transition date; what could not be identified; what is already
//! post-quantum. There is no score: the counts and the order of work are the
//! result.

use crate::assess::classify::{quantum_of, Quantum};
use crate::model::{AssetKind, Category, Finding, Inventory, MaterialType, ScanFacts, Severity};
use crate::readers::{code, packages, program, unread};
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// The most findings listed per section; the rest are counted.
const MAX_LISTED: usize = 25;

/// A number with what it counts, in the right form.
pub(crate) fn plural(n: usize, one: &str, many: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {many}")
    }
}

/// Counts of assets by kind.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Counts {
    /// Algorithms
    pub algorithms: usize,
    /// Certificates
    pub certificates: usize,
    /// Private and secret keys
    pub private_keys: usize,
    /// Public keys
    pub public_keys: usize,
    /// Encrypted data
    pub encrypted: usize,
    /// Signatures
    pub signatures: usize,
    /// Protocol settings
    pub protocols: usize,
    /// Cryptographic libraries of compiled programs
    pub libraries: usize,
    /// Cryptographic libraries that package files name
    pub packages: usize,
    /// What a device, a kernel or a processor could do, whether it is used
    /// or not
    pub offered: usize,
    /// Everything else (keystores, requests, revocation lists)
    pub other: usize,
}

/// The words for [`Counts::offered`].
pub(super) const OFFERED: &str = "offered by a device, a kernel or a processor, used or not";

/// The words for [`Counts::packages`].
pub(super) const IN_PACKAGE_FILES: &str = "cryptographic libraries that package files name";

/// Count the assets of an inventory by kind.
#[must_use]
pub fn counts(inv: &Inventory) -> Counts {
    let mut c = Counts::default();
    for asset in inv
        .assets()
        .filter(|asset| !crate::hybrids::is_part(asset))
        .filter(|asset| !code::is_listed_twice(inv, asset))
        .filter(|asset| !program::is_listed_twice(inv, asset))
    {
        if asset.is_offered() {
            c.offered += 1;
            continue;
        }
        match &asset.kind {
            AssetKind::Algorithm(_) => c.algorithms += 1,
            AssetKind::Certificate(_) => c.certificates += 1,
            AssetKind::Protocol(_) => c.protocols += 1,
            AssetKind::Library(_) if packages::is_from_package(asset) => c.packages += 1,
            AssetKind::Library(_) => c.libraries += 1,
            AssetKind::Material(m) => match m.kind {
                MaterialType::PrivateKey | MaterialType::SecretKey | MaterialType::Key => {
                    c.private_keys += 1;
                }
                MaterialType::PublicKey => c.public_keys += 1,
                MaterialType::Ciphertext => c.encrypted += 1,
                MaterialType::Signature => c.signatures += 1,
                _ => c.other += 1,
            },
        }
    }
    c
}

/// The number of algorithm assets by their standing against a quantum
/// computer. What a kernel only offers is counted apart, as in [`counts`].
#[must_use]
pub fn quantum_counts(inv: &Inventory) -> BTreeMap<Quantum, usize> {
    let mut out = BTreeMap::new();
    for asset in inv
        .assets()
        .filter(|asset| !crate::hybrids::is_part(asset))
        .filter(|asset| !code::is_listed_twice(inv, asset))
        .filter(|asset| !program::is_listed_twice(inv, asset))
        .filter(|asset| !asset.is_offered())
    {
        if let Some(class) = quantum_of(asset) {
            *out.entry(class).or_insert(0) += 1;
        }
    }
    out
}

/// The report as plain text.
#[must_use]
pub fn report(inv: &Inventory) -> String {
    use crate::error::terminal;
    let mut out = String::new();
    let s = &inv.scan;
    let c = counts(inv);
    let _ = writeln!(out, "{} {}", crate::TOOL_NAME, crate::TOOL_VERSION);
    // An inventory read from a CBOM, not made by a scan of files.
    let from_document = s
        .options
        .get(crate::ingest::SOURCE_OPTION)
        .is_some_and(|v| v == crate::ingest::SOURCE_DOCUMENT);
    let option = |name: &str| s.options.get(name).map_or("0", String::as_str);
    if from_document {
        let _ = writeln!(
            out,
            "Read from: {} (a CBOM; this tool did not scan the files)",
            terminal(&s.roots.join(", "))
        );
        let _ = writeln!(
            out,
            "Cryptographic assets listed: {}; written by other tools: {}",
            option("document.assets"),
            option("document.assetsOfOtherTools")
        );
    } else {
        let _ = writeln!(out, "Scanned: {}", terminal(&s.roots.join(", ")));
        for (word, line) in crate::about::lines(s) {
            let _ = writeln!(out, "{word}: {}", terminal(&line));
        }
        let _ = writeln!(
            out,
            "Files examined: {}; with cryptographic assets: {}",
            s.files_examined, s.files_with_assets
        );
    }
    let _ = writeln!(out);
    #[cfg(target_os = "linux")]
    if !from_document && s.options.contains_key("running") {
        crate::readers::program::running::summary(inv, &mut out);
    }
    let _ = writeln!(out, "Assets found");
    let rows = [
        ("certificates", c.certificates),
        ("private and secret keys", c.private_keys),
        ("public keys", c.public_keys),
        ("encrypted data", c.encrypted),
        ("signatures", c.signatures),
        ("protocol settings", c.protocols),
        ("libraries of programs", c.libraries),
        ("keystores and other", c.other),
        ("distinct algorithms", c.algorithms),
    ];
    for (name, n) in rows {
        let _ = writeln!(out, "  {n:>7}  {name}");
    }
    if c.packages > 0 {
        let _ = writeln!(out, "  {:>7}  {IN_PACKAGE_FILES}", c.packages);
    }
    if c.offered > 0 {
        let _ = writeln!(out, "  {:>7}  {OFFERED}", c.offered);
    }
    let q = quantum_counts(inv);
    if !q.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "Algorithms against a quantum computer");
        for (state, n) in &q {
            let label = match state {
                Quantum::Vulnerable => "broken by a quantum computer (classical public-key)",
                Quantum::Reduced => {
                    "reduced, not broken (symmetric keys and hashes below 256 bits)"
                }
                Quantum::Resistant => "resistant (symmetric keys and hashes of 256 bits and more)",
                Quantum::PostQuantum => "post-quantum (FIPS 203, 204, 205)",
                Quantum::PostQuantumOther => "post-quantum, not a NIST standard",
                Quantum::StatefulHashBased => "stateful hash-based signatures (SP 800-208)",
                Quantum::Hybrid => "hybrid of classical and post-quantum",
                Quantum::NotApplicable => "key derivation, password hashing, MAC",
                Quantum::Unknown => {
                    "not rated: not identified, or of a size or kind this tool does not rate"
                }
            };
            let _ = writeln!(out, "  {n:>7}  {label}");
        }
    }

    super::ready::text(&mut out, inv);

    for category in Category::ALL {
        let list: Vec<&Finding> = inv
            .findings
            .iter()
            .filter(|f| f.category == *category)
            .collect();
        if list.is_empty() {
            continue;
        }
        let _ = writeln!(out);
        let _ = writeln!(out, "{} ({})", category.heading(), list.len());
        // Post-quantum assets are progress, not work: counted, with a few
        // examples.
        let limit = if *category == Category::PostQuantum {
            5
        } else {
            MAX_LISTED
        };
        for f in list.iter().take(limit) {
            let (places, rest) = super::places::of(inv, f).named();
            let sev = if f.severity == Severity::Info {
                String::new()
            } else {
                format!("[{}] ", f.severity.as_str())
            };
            let _ = writeln!(out, "  {sev}{}", terminal(&f.asset_name));
            for place in places.iter().filter(|place| !place.is_empty()) {
                let _ = writeln!(out, "      at {}", terminal(place));
            }
            if let Some(rest) = rest {
                let _ = writeln!(out, "      {rest}");
            }
            if let Some(state) = super::state::said_of(inv, &f.asset) {
                let _ = writeln!(out, "      {}", terminal(&state));
            }
            let _ = writeln!(out, "      {}", terminal(&f.message));
            if *category != Category::PostQuantum {
                let _ = writeln!(out, "      Do: {}", terminal(&f.advice));
            }
        }
        if list.len() > limit {
            let _ = writeln!(
                out,
                "  ... and {} more; every finding is in the CBOM and the other report formats",
                list.len() - limit
            );
        }
    }
    if inv.findings.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "{}", terminal(&no_findings(s)));
    }
    for (heading, words) in super::judged_by(inv) {
        let _ = writeln!(out, "\n{}\n  {}", terminal(&heading), terminal(&words));
    }
    super::seen::text(
        &mut out,
        &crate::seen::seen(inv),
        MAX_LISTED,
        super::seen::IN_THE_CBOM,
    );

    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "{}",
        if from_document {
            "How complete this is"
        } else {
            "How complete this scan is"
        }
    );
    if from_document {
        let _ = writeln!(
            out,
            "  The assets are those the document lists. This tool did not read the files they were found in."
        );
        if option("document.namesNotRecognised") != "0" {
            let _ = writeln!(
                out,
                "  {} algorithm names in it are not known to this tool; they are listed as not identified.",
                option("document.namesNotRecognised")
            );
        }
        for limit in &s.limits_hit {
            let _ = writeln!(
                out,
                "  Limit reached: {limit}{}",
                super::limit_words(limit, s)
            );
        }
    } else if s.is_incomplete() {
        let _ = writeln!(out, "  Incomplete. Not covered:");
        if s.unreadable_total > 0 {
            let _ = writeln!(
                out,
                "    {} could not be read",
                plural(
                    usize::try_from(s.unreadable_total).unwrap_or(usize::MAX),
                    "path",
                    "paths"
                )
            );
            for u in s.unreadable.iter().take(10) {
                let _ = writeln!(out, "      {}: {}", terminal(&u.path), terminal(&u.reason));
            }
            if s.unreadable_total > 10 {
                let _ = writeln!(out, "      ... the rest are in the CBOM");
            }
        }
        if s.partly_read > 0 {
            let _ = writeln!(
                out,
                "    {} read only in part",
                plural(
                    usize::try_from(s.partly_read).unwrap_or(usize::MAX),
                    "file",
                    "files"
                )
            );
            for path in s.partly_read_files.iter().take(10) {
                let _ = writeln!(out, "      {}", terminal(path));
            }
            if s.partly_read > 10 {
                let _ = writeln!(out, "      ... the rest are in the CBOM");
            }
        }
        if let Some(words) = s.not_understood_words() {
            let _ = writeln!(out, "    {words}");
            for file in s.not_understood_files.iter().take(MAX_LISTED) {
                let _ = writeln!(out, "      {}", terminal(&file.listed()));
            }
            if s.not_understood > MAX_LISTED as u64 {
                let _ = writeln!(out, "      ... the rest are in the CBOM");
            }
        }
        if let Some(languages) = code::not_read(&s.code_not_read) {
            let _ = writeln!(out, "    {}", terminal(&languages));
        }
        if s.ignored > 0 {
            let _ = writeln!(out, "    {} left out by ignore patterns", s.ignored);
        }
        if s.other_filesystems_skipped > 0 {
            let _ = writeln!(
                out,
                "    {} folders on other file systems",
                s.other_filesystems_skipped
            );
        }
        if s.internal_errors > 0 {
            let _ = writeln!(
                out,
                "    {} files hit an internal error (please report this)",
                s.internal_errors
            );
        }
        for limit in &s.limits_hit {
            let _ = writeln!(
                out,
                "    limit reached: {}{}",
                terminal(limit),
                super::limit_words(limit, s)
            );
        }
    } else if let Some(languages) = code::not_read(&s.code_not_read) {
        let _ = writeln!(
            out,
            "  Not covered: {}. No cryptography was seen in {}.\n  Every other file that was found \
             could be read.",
            terminal(&languages),
            if s.code_not_read.values().sum::<u64>() == 1 {
                "it"
            } else {
                "them"
            }
        );
    } else {
        let _ = writeln!(out, "  Every file that was found could be read.");
    }
    if let Some(statement) = super::left_out_by_options(s) {
        let _ = writeln!(out, "  {statement}");
    }
    if s.links_skipped > 0 {
        let _ = writeln!(out, "  {} links were not followed.", s.links_skipped);
    }
    if s.special_skipped > 0 {
        let _ = writeln!(
            out,
            "  Pipes, sockets and devices that were not opened: {}.",
            s.special_skipped
        );
    }
    if s.binary_not_searched > 0 {
        let _ = writeln!(
            out,
            "  Binary files of a form that no reader knows: {}. {}",
            s.binary_not_searched,
            super::NOT_SEARCHED
        );
    }
    if !s.not_opened.is_empty() {
        let kinds: Vec<String> = s
            .not_opened
            .iter()
            .map(|(kind, count)| format!("{kind}: {count}"))
            .collect();
        let _ = writeln!(
            out,
            "  Archives of kinds this tool does not open ({}). What is inside them was not examined.",
            terminal(&kinds.join(", "))
        );
    }
    if let Some(statement) = program::statement(s) {
        let _ = writeln!(out, "  {statement}");
    }
    if s.code_files > 0 {
        let _ = writeln!(out, "  {}", code::statement(s.code_files));
    }
    if s.package_files > 0 {
        let _ = writeln!(out, "  {}", packages::statement(s.package_files));
    }
    if let Some(statement) = unread::lists_statement(s.lists, &s.list_files) {
        let _ = writeln!(out, "  {}", terminal(&statement));
    }
    let _ = writeln!(
        out,
        "  A scan finds what this tool recognises. No findings is not proof that no \
         cryptography is present, and no result of this tool is a certification."
    );
    out
}

/// What a report says when there is no finding: "No findings" alone only when
/// nothing was met that this tool does not read.
pub(crate) fn no_findings(s: &ScanFacts) -> String {
    let found = match s.not_understood_words() {
        None => "No findings.".to_string(),
        Some(words) => format!("No findings in what this tool read. {words} (listed below)."),
    };
    found + &not_covered(s)
}

/// What stands beside "No findings": what the scan did not read, so that the
/// words do not stand for more than was looked at. Empty when nothing was
/// left out that is known.
pub(crate) fn not_covered(s: &ScanFacts) -> String {
    let count = |count: u64, one: &str, many: &str| {
        plural(usize::try_from(count).unwrap_or(usize::MAX), one, many)
    };
    let mut parts: Vec<String> = code::not_read(&s.code_not_read).into_iter().collect();
    if s.partly_read > 0 {
        parts.push(format!(
            "{} read only in part",
            count(s.partly_read, "file", "files")
        ));
    }
    if s.unreadable_total > 0 {
        parts.push(format!(
            "{} that could not be read",
            count(s.unreadable_total, "path", "paths")
        ));
    }
    let archives: u64 = s.not_opened.values().sum();
    if archives > 0 {
        parts.push(format!(
            "{} of kinds this tool does not open",
            count(archives, "archive", "archives")
        ));
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!(" Not covered: {}.", parts.join("; "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AlgorithmSpec, Asset, Basis, Family, Occurrence};

    #[test]
    fn input_controls_are_visible_and_cannot_inject_lines() {
        let mut inv = Inventory::new(2);
        inv.scan
            .roots
            .push("a\nb\x1b\u{009b}\u{202e}\u{2069}".into());
        let body = report(&inv);
        assert!(!body.contains("a\nb"));
        assert!(!body.contains(['\x1b', '\u{009b}', '\u{202e}', '\u{2069}']));
    }

    #[test]
    fn an_empty_inventory_says_so_and_states_its_limits() {
        let mut inv = Inventory::new(10);
        inv.scan.roots = vec!["dir".to_string()];
        let text = report(&inv);
        assert!(text.contains("Scanned: dir"));
        assert!(text.contains("No findings."));
        assert!(text.contains("not proof"));
        assert!(text.contains("not a certification") || text.contains("is a certification"));
    }

    #[test]
    fn findings_come_in_report_order_with_place_and_advice() {
        let mut inv = Inventory::new(10);
        inv.insert(Asset::algorithm(
            AlgorithmSpec::new(Family::Dh).bits(1024),
            Basis::Read,
            Occurrence::at("etc/dhparam.pem").line(1),
        ));
        inv.finish();
        crate::assess::assess(&mut inv);
        let text = report(&inv);
        let weak = text.find("Broken or weak today").unwrap();
        let harvest = text.find("Exposed to harvest now").unwrap();
        assert!(weak < harvest);
        assert!(text.contains("at etc/dhparam.pem:1"));
        assert!(text.contains("Do: "));
        assert!(text.contains("[high] FFDH-1024"));
    }

    #[test]
    fn an_incomplete_scan_is_called_incomplete() {
        let mut inv = Inventory::new(10);
        inv.scan
            .add_unreadable("secret/dir", true, "Permission denied".to_string(), 10);
        let text = report(&inv);
        assert!(text.contains("Incomplete"));
        assert!(text.contains("secret/dir: Permission denied"));
    }
}
