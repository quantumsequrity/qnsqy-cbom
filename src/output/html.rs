//! The report as one page of HTML, for a reader who does not open a
//! terminal.
//!
//! The page is one file with its style inside it. It has no script, no
//! image, no font and no link to anything outside the file, and it carries
//! a content security policy that forbids loading any. It can be opened
//! from a disk with no network, mailed, and printed.
//!
//! Every text that comes from a scanned file (a name, a path, a subject) is
//! escaped before it is written, so a file name cannot put markup into the
//! page.

use super::text::{counts, no_findings, quantum_counts};
use crate::assess::classify::Quantum;
use crate::ingest;
use crate::model::{Asset, AssetKind, Category, Finding, Inventory, MaterialType, Severity};
use crate::readers::{code, packages, unread};
use std::fmt::Write as _;

/// The most rows written in one table. The rest are counted: every asset
/// and every finding is in the CBOM.
const MAX_ROWS: usize = 5_000;

/// The style of the page. Colours are given once for a light and once for a
/// dark screen; print uses the light ones.
pub(crate) const STYLE: &str = "
:root{--bg:#ffffff;--fg:#1b1f24;--muted:#5b6470;--line:#d8dde3;--panel:#f5f7f9;--link:#0b5cad;
--critical:#8f1d1d;--high:#b3410e;--medium:#8a6100;--low:#1f5fa8;--info:#56606b}
@media (prefers-color-scheme:dark){:root{--bg:#14171a;--fg:#e7eaee;--muted:#9aa4af;--line:#30363d;--panel:#1c2126;
--link:#7ab8f5;--critical:#f28b82;--high:#f6a56b;--medium:#e5c15d;--low:#8ab8f0;--info:#a9b3be}}
@media print{:root{--bg:#ffffff;--fg:#000000;--muted:#333333;--line:#999999;--panel:#ffffff}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,-apple-system,'Segoe UI',Roboto,sans-serif}
main{max-width:1640px;margin:0 auto;padding:28px 20px 60px}
h1{font-size:26px;margin:0 0 6px}
h2{font-size:19px;margin:36px 0 10px;padding-bottom:6px;border-bottom:1px solid var(--line)}
p{margin:6px 0}
.sub,.note{color:var(--muted)}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin:18px 0 0}
.tile{background:var(--panel);border:1px solid var(--line);border-radius:6px;padding:10px 12px}
.tile b{display:block;font-size:24px;line-height:1.2}
.tile span{color:var(--muted);font-size:13px}
table{border-collapse:collapse;width:100%;margin:8px 0 0;font-size:14px}
th,td{text-align:left;vertical-align:top;padding:7px 9px;border-bottom:1px solid var(--line)}
th{font-weight:600;color:var(--muted);font-size:13px}
td.num{text-align:right;white-space:nowrap}
td.where,div.where{color:var(--muted);font-size:13px}
td.where{word-break:break-all}
td:last-child,.findings td,.assets td,code{overflow-wrap:anywhere}
.findings th:first-child{width:86px}
.assets th:first-child{width:128px}
.assets th:nth-child(3){width:96px}
.findings th:nth-child(2),.assets th:nth-child(2){width:1%}
.name{width:max-content;max-width:min(560px,34vw)}
.sev{display:inline-block;min-width:64px;font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.03em}
.critical{color:var(--critical)}.high{color:var(--high)}.medium{color:var(--medium)}.low{color:var(--low)}.info{color:var(--info)}
.bars{width:55%}
.bar{display:block;height:8px;border-radius:4px;background:var(--line);min-width:2px}
.do{margin-top:4px}
.src{color:var(--muted);font-size:12px;margin-top:3px}
code{font:13px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
footer{margin-top:40px;padding-top:14px;border-top:1px solid var(--line);color:var(--muted);font-size:13px}
@media (min-width:1500px){body{font-size:17px}h1{font-size:30px}h2{font-size:21px}table{font-size:16px}
th,td.where,div.where,.tile span,.src,code,footer{font-size:14px}.sev{font-size:13px}
.findings th:first-child{width:96px}.assets th:first-child{width:150px}.assets th:nth-child(3){width:140px}}
@media (max-width:640px){td{overflow-wrap:anywhere}.name{width:auto;max-width:none}.bars{width:30%}
:is(.findings,.assets),:is(.findings,.assets) :is(tbody,tr,td){display:block}
:is(.findings,.assets) tr:has(th){display:none}
:is(.findings,.assets) tr{padding:12px 0;border-bottom:1px solid var(--line)}
:is(.findings,.assets) td{border:0;padding:2px 0}}
";

/// A text as it may stand in the page: the five characters that have a
/// meaning in HTML are written as references.
pub(crate) fn esc(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 8);
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            // Control characters have no place in a page.
            c if c.is_control() && c != '\n' && c != '\t' => out.push('\u{fffd}'),
            c if crate::error::turns_text(c) => out.extend(c.escape_unicode()),
            c => out.push(c),
        }
    }
    out
}

fn quantum_label(state: &Quantum) -> &'static str {
    match state {
        Quantum::Vulnerable => "Broken by a quantum computer (classical public-key)",
        Quantum::Reduced => "Reduced, not broken (symmetric keys and hashes below 256 bits)",
        Quantum::Resistant => "Resistant (symmetric keys and hashes of 256 bits and more)",
        Quantum::PostQuantum => "Post-quantum (FIPS 203, 204, 205)",
        Quantum::PostQuantumOther => "Post-quantum, not a NIST standard",
        Quantum::StatefulHashBased => "Stateful hash-based signatures (SP 800-208)",
        Quantum::Hybrid => "Hybrid of classical and post-quantum",
        Quantum::NotApplicable => "Key derivation, password hashing, MAC",
        Quantum::Unknown => {
            "Not rated: not identified, or of a size or kind this tool does not rate"
        }
    }
}

fn kind_label(asset: &Asset) -> &'static str {
    if asset.is_offered() {
        return "offered";
    }
    match &asset.kind {
        AssetKind::Algorithm(_) => "algorithm",
        AssetKind::Certificate(_) => "certificate",
        AssetKind::Protocol(_) => "protocol setting",
        AssetKind::Library(_) => "library",
        AssetKind::Material(m) => match m.kind {
            MaterialType::PrivateKey => "private key",
            MaterialType::SecretKey => "secret key",
            MaterialType::Key => "key",
            MaterialType::PublicKey => "public key",
            MaterialType::Ciphertext => "encrypted data",
            MaterialType::Signature => "signature",
            _ => "other",
        },
    }
}

fn tile(out: &mut String, count: usize, label: &str) {
    let _ = write!(
        out,
        "<div class=\"tile\"><b>{count}</b><span>{}</span></div>",
        esc(label)
    );
}

fn left_out(out: &mut String, shown: usize, total: usize, what: &str, columns: usize) {
    if total > shown {
        let _ = writeln!(
            out,
            "<tr><td colspan=\"{columns}\" class=\"note\">{} more {what} are not shown here. Every one is in the CBOM.</td></tr>",
            total - shown
        );
    }
}

/// The report as one page of HTML.
#[must_use]
pub fn report(inv: &Inventory, timestamp: &str) -> String {
    let s = &inv.scan;
    let c = counts(inv);
    let from_document = s
        .options
        .get(ingest::SOURCE_OPTION)
        .is_some_and(|v| v == ingest::SOURCE_DOCUMENT);
    let option = |name: &str| s.options.get(name).map_or("0", String::as_str);
    let roots = if s.roots.is_empty() {
        "nothing".to_string()
    } else {
        s.roots.join(", ")
    };
    let mut out = String::with_capacity(64 * 1024);
    let _ = write!(
        out,
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" \
         content=\"width=device-width, initial-scale=1\">\n<meta http-equiv=\"Content-Security-Policy\" \
         content=\"default-src 'none'; style-src 'unsafe-inline'\">\n<meta name=\"referrer\" \
         content=\"no-referrer\">\n<meta name=\"generator\" content=\"{} {}\">\n<title>Cryptography inventory: \
         {}</title>\n<style>{STYLE}</style>\n</head>\n<body>\n<main>\n",
        esc(crate::TOOL_NAME),
        esc(crate::TOOL_VERSION),
        esc(&roots)
    );
    let _ = writeln!(out, "<h1>Cryptography inventory</h1>");
    if from_document {
        let _ = writeln!(
            out,
            "<p class=\"sub\">Read from <code>{}</code>, a CBOM. This tool did not scan the files. Cryptographic \
             assets listed: {}; written by other tools: {}.</p>",
            esc(&roots),
            esc(option("document.assets")),
            esc(option("document.assetsOfOtherTools"))
        );
    } else {
        let _ = writeln!(
            out,
            "<p class=\"sub\">Scanned <code>{}</code>. Files examined: {}; with cryptographic assets: {}.</p>",
            esc(&roots),
            s.files_examined,
            s.files_with_assets
        );
        for (word, line) in crate::about::lines(s) {
            let _ = writeln!(out, "<p class=\"sub\">{word}: {}.</p>", esc(&line));
        }
    }
    let _ = writeln!(
        out,
        "<p class=\"sub\">Made {} by {} {}.</p>",
        esc(timestamp),
        esc(crate::TOOL_NAME),
        esc(crate::TOOL_VERSION)
    );

    // What was found, in numbers.
    out.push_str("<div class=\"tiles\">");
    tile(&mut out, c.certificates, "certificates");
    tile(&mut out, c.private_keys, "private and secret keys");
    tile(&mut out, c.public_keys, "public keys");
    tile(&mut out, c.encrypted, "encrypted data");
    tile(&mut out, c.signatures, "signatures");
    tile(&mut out, c.protocols, "protocol settings");
    if c.libraries > 0 {
        tile(&mut out, c.libraries, "libraries of programs");
    }
    if c.packages > 0 {
        tile(&mut out, c.packages, "libraries in package files");
    }
    if c.offered > 0 {
        tile(&mut out, c.offered, "offered, used or not");
    }
    tile(&mut out, c.other, "keystores and other");
    tile(&mut out, c.algorithms, "distinct algorithms");
    out.push_str("</div>\n");

    // The findings by severity.
    let _ = writeln!(out, "<h2>Findings ({})</h2>", inv.findings.len());
    if inv.findings.is_empty() {
        let _ = writeln!(out, "<p>{}</p>", esc(&no_findings(s)));
    } else {
        out.push_str("<div class=\"tiles\">");
        for severity in [
            Severity::Critical,
            Severity::High,
            Severity::Medium,
            Severity::Low,
            Severity::Info,
        ] {
            let n = inv
                .findings
                .iter()
                .filter(|f| f.severity == severity)
                .count();
            let _ = write!(
                out,
                "<div class=\"tile\"><b class=\"{0}\">{n}</b><span>{0}</span></div>",
                severity.as_str()
            );
        }
        out.push_str("</div>\n");
    }

    // The algorithms against a quantum computer.
    let quantum = quantum_counts(inv);
    let most = quantum.values().copied().max().unwrap_or(0).max(1);
    if !quantum.is_empty() {
        let _ = writeln!(
            out,
            "<h2>Algorithms against a quantum computer</h2>\n<table>\n<tr><th>Standing</th><th>Algorithms</th><th \
             class=\"bars\"></th></tr>"
        );
        for (state, n) in &quantum {
            let width = (n * 100 / most).max(1);
            let _ = writeln!(
                out,
                "<tr><td>{}</td><td class=\"num\">{n}</td><td><span class=\"bar\" style=\"width:{width}%\"></span></td></tr>",
                esc(quantum_label(state))
            );
        }
        out.push_str("</table>\n");
    }

    super::ready::html(&mut out, inv);

    // The findings, in the order of work.
    for category in Category::ALL {
        let list: Vec<&Finding> = inv
            .findings
            .iter()
            .filter(|f| f.category == *category)
            .collect();
        if list.is_empty() {
            continue;
        }
        let _ = writeln!(
            out,
            "<h2>{} ({})</h2>\n<table class=\"findings\">\n<tr><th>Severity</th><th>Asset</th><th>What and what to do</th></tr>",
            esc(category.heading()),
            list.len()
        );
        for f in list.iter().take(MAX_ROWS) {
            let (places, rest) = super::places::of(inv, f).named();
            let _ = write!(
                out,
                "<tr><td><span class=\"sev {0}\">{0}</span></td><td><div class=\"name\">{1}",
                f.severity.as_str(),
                esc(&f.asset_name)
            );
            for place in places.iter().chain(&rest).filter(|p| !p.is_empty()) {
                let _ = write!(out, "<div class=\"where\">{}</div>", esc(place));
            }
            if let Some(state) = super::state::said_of(inv, &f.asset) {
                let _ = write!(out, "<div class=\"where\">{}</div>", esc(&state));
            }
            let _ = write!(out, "</div></td><td>{}", esc(&f.message));
            if !f.advice.is_empty() && *category != Category::PostQuantum {
                let _ = write!(out, "<div class=\"do\"><b>Do:</b> {}</div>", esc(&f.advice));
            }
            let _ = write!(out, "<div class=\"src\"><code>{}</code>", esc(f.rule));
            if !f.source.is_empty() {
                let _ = write!(out, " &middot; {}", esc(f.source));
            }
            out.push_str("</div></td></tr>\n");
        }
        left_out(
            &mut out,
            list.len().min(MAX_ROWS),
            list.len(),
            "findings",
            3,
        );
        out.push_str("</table>\n");
    }

    super::seen::html(
        &mut out,
        &crate::seen::seen(inv),
        MAX_ROWS,
        super::seen::IN_THE_CBOM,
    );

    // Every asset.
    let _ = writeln!(
        out,
        "<h2>Assets ({})</h2>\n<table class=\"assets\">\n<tr><th>Kind</th><th>Name</th><th>How it is known</th><th>Where</th></tr>",
        inv.len()
    );
    for asset in inv.assets().take(MAX_ROWS) {
        let first = asset
            .occurrences
            .first()
            .map_or(String::new(), |o| match o.line {
                Some(line) => format!("{}:{line}", o.location),
                None => o.location.clone(),
            });
        let more = asset.occurrence_total.saturating_sub(1);
        let state = super::state::said(asset).map_or(String::new(), |state| {
            format!("<div class=\"where\">{}</div>", esc(&state))
        });
        let _ = write!(
            out,
            "<tr><td>{}</td><td><div class=\"name\">{}{state}</div></td><td>{}</td><td class=\"where\">{}",
            kind_label(asset),
            esc(&asset.name),
            esc(asset.basis.as_str()),
            esc(&first)
        );
        if more > 0 {
            let _ = write!(out, " and {more} more");
        }
        out.push_str("</td></tr>\n");
    }
    left_out(&mut out, inv.len().min(MAX_ROWS), inv.len(), "assets", 4);
    out.push_str("</table>\n");

    for (heading, words) in super::judged_by(inv) {
        let _ = writeln!(out, "<h2>{}</h2>\n<p>{}</p>", esc(&heading), esc(&words));
    }

    // How complete it is.
    let _ = writeln!(out, "<h2>How complete this is</h2>");
    if from_document {
        let _ = writeln!(
            out,
            "<p>The assets are those the document lists. This tool did not read the files they were found in.</p>"
        );
        if option("document.namesNotRecognised") != "0" {
            let _ = writeln!(
                out,
                "<p>{} algorithm names in it are not known to this tool. They are listed as not identified.</p>",
                esc(option("document.namesNotRecognised"))
            );
        }
        for limit in &s.limits_hit {
            let _ = writeln!(
                out,
                "<p>Limit reached: {}{}</p>",
                esc(limit),
                esc(&super::limit_words(limit, s))
            );
        }
    } else if s.is_incomplete() {
        let _ = writeln!(out, "<p><b>Incomplete.</b> Not covered:</p>\n<table>");
        let mut row = |count: u64, what: &str| {
            if count > 0 {
                let _ = writeln!(
                    out,
                    "<tr><td class=\"num\">{count}</td><td>{}</td></tr>",
                    esc(what)
                );
            }
        };
        row(
            s.unreadable_total,
            "files or folders that could not be read",
        );
        row(s.partly_read, "files read only in part");
        row(
            s.not_understood
                .saturating_sub(s.not_understood_by_program)
                .saturating_sub(s.programs_without_names)
                .saturating_sub(s.imports_without_calls),
            "settings files that name cryptography in a form that this tool does not read",
        );
        row(
            s.not_understood_by_program,
            "settings files of programs that use cryptography, which this tool does not read",
        );
        row(
            s.programs_without_names,
            "programs with cryptography that was built in without the names of its functions",
        );
        row(
            s.imports_without_calls,
            "files of program code that import a cryptographic library of which no call was read",
        );
        if let Some(languages) = code::not_read(&s.code_not_read) {
            // The number stands in a column of its own.
            let names = languages.split_once(' ').map_or("", |(_, names)| names);
            row(s.code_not_read.values().sum(), names);
        }
        row(s.ignored, "paths left out by ignore patterns");
        row(s.other_filesystems_skipped, "folders on other file systems");
        row(
            s.internal_errors,
            "files that hit an internal error (please report this)",
        );
        for limit in &s.limits_hit {
            let _ = writeln!(
                out,
                "<tr><td></td><td>limit reached: {}{}</td></tr>",
                esc(limit),
                esc(&super::limit_words(limit, s))
            );
        }
        out.push_str("</table>\n");
        for unreadable in s.unreadable.iter().take(50) {
            let _ = writeln!(
                out,
                "<p class=\"where\"><code>{}</code>: {}</p>",
                esc(&unreadable.path),
                esc(&unreadable.reason)
            );
        }
        for path in s.partly_read_files.iter().take(50) {
            let _ = writeln!(
                out,
                "<p class=\"where\"><code>{}</code>: read only in part</p>",
                esc(path)
            );
        }
        for file in s.not_understood_files.iter().take(200) {
            let _ = writeln!(
                out,
                "<p class=\"where\"><code>{}</code>: {}</p>",
                esc(&file.place()),
                esc(&file.says())
            );
        }
        if s.unreadable.len() > 50
            || s.partly_read_files.len() > 50
            || s.not_understood_files.len() > 200
        {
            let _ = writeln!(out, "<p>The complete list is in the CBOM.</p>");
        }
    } else {
        let _ = writeln!(out, "<p>Every file that was found could be read.</p>");
    }
    if let Some(statement) = super::left_out_by_options(s) {
        let _ = writeln!(out, "<p>{}</p>", esc(&statement));
    }
    if s.links_skipped > 0 {
        let _ = writeln!(out, "<p>{} links were not followed.</p>", s.links_skipped);
    }
    if s.special_skipped > 0 {
        let _ = writeln!(
            out,
            "<p>Pipes, sockets and devices that were not opened: {}.</p>",
            s.special_skipped
        );
    }
    if s.binary_not_searched > 0 {
        let _ = writeln!(
            out,
            "<p>Binary files of a form that no reader knows: {}. {}</p>",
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
            "<p>Archives of kinds this tool does not open ({}). What is inside them was not examined.</p>",
            esc(&kinds.join(", "))
        );
    }
    if let Some(statement) = crate::readers::program::statement(s) {
        let _ = writeln!(out, "<p>{}</p>", esc(&statement));
    }
    if s.code_files > 0 {
        let _ = writeln!(out, "<p>{}</p>", esc(&code::statement(s.code_files)));
    }
    if s.package_files > 0 {
        let _ = writeln!(out, "<p>{}</p>", packages::statement(s.package_files));
    }
    if let Some(statement) = unread::lists_statement(s.lists, &s.list_files) {
        let _ = writeln!(out, "<p>{}</p>", esc(&statement));
    }
    let _ = writeln!(
        out,
        "<footer>A scan finds what this tool recognises. No finding is not proof that no cryptography is present, \
         and no result of this tool is a certification. The CBOM in CycloneDX holds every asset and every finding \
         of this report in a form that other tools read.</footer>\n</main>\n</body>\n</html>"
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AlgorithmSpec, Basis, Family, Occurrence};

    fn inventory() -> Inventory {
        let mut inv = Inventory::new(10);
        // A name and a place as a hostile file tree would give them.
        inv.insert(Asset::algorithm(
            AlgorithmSpec::new(Family::Rsa).bits(1024),
            Basis::Read,
            Occurrence::at("keys/<script>alert(1)</script>.pem").line(3),
        ));
        inv.insert(Asset::algorithm(
            AlgorithmSpec::new(Family::MlKem).set("ML-KEM-768"),
            Basis::Read,
            Occurrence::at("keys/new & \"good\".pem"),
        ));
        inv.finish();
        inv.scan.roots = vec!["project <x>".to_string()];
        inv.scan.files_examined = 2;
        inv.scan.files_with_assets = 2;
        crate::assess::assess(&mut inv);
        inv
    }

    #[test]
    fn the_page_is_one_file_that_loads_nothing() {
        let page = report(&inventory(), "2027-01-15T08:00:00Z");
        assert!(page.starts_with("<!doctype html>"));
        assert!(page.contains("default-src 'none'; style-src 'unsafe-inline'"));
        for forbidden in [
            "<script",
            "<img",
            "<link",
            "<iframe",
            "http://",
            "https://",
            "url(",
            "@import",
            "javascript:",
        ] {
            assert!(!page.contains(forbidden), "{forbidden}");
        }
        assert!(page.trim_end().ends_with("</html>"));
        // No dash that some readers of documents do not want.
        assert!(!page.contains('\u{2014}'));
    }

    #[test]
    fn a_mark_that_turns_the_text_around_is_shown_and_not_obeyed() {
        for mark in ['\u{61c}', '\u{200e}', '\u{202e}', '\u{2028}', '\u{2069}'] {
            let name = format!("a{mark}b");
            let shown = format!("a\\u{{{:x}}}b", u32::from(mark));
            assert_eq!(esc(&name), shown);
            assert_eq!(
                crate::output::tables::markdown_text(&name),
                shown.replace('\\', "\\\\")
            );
        }
        // Letters that are written from right to left stay as they are.
        assert_eq!(esc("\u{5e9}\u{5dc} <b>"), "\u{5e9}\u{5dc} &lt;b&gt;");
    }

    #[test]
    fn text_from_scanned_files_is_escaped() {
        let page = report(&inventory(), "2027-01-15T08:00:00Z");
        assert!(page.contains("keys/&lt;script&gt;alert(1)&lt;/script&gt;.pem:3"));
        assert!(page.contains("keys/new &amp; &quot;good&quot;.pem"));
        assert!(page.contains("project &lt;x&gt;"));
        assert_eq!(esc("a\u{1b}[31mb"), "a\u{fffd}[31mb");
        assert_eq!(esc("it's"), "it&#39;s");
    }

    #[test]
    fn the_page_gives_the_counts_the_findings_and_the_assets() {
        let inv = inventory();
        let page = report(&inv, "2027-01-15T08:00:00Z");
        assert!(page.contains(&format!("<h2>Findings ({})</h2>", inv.findings.len())));
        assert!(page.contains("<h2>Assets (2)</h2>"));
        assert!(page.contains("RSA-1024"));
        assert!(page.contains("ML-KEM-768"));
        assert!(page.contains("Broken by a quantum computer"));
        assert!(page.contains("Post-quantum (FIPS 203, 204, 205)"));
        assert!(page.contains("Every file that was found could be read."));
        assert!(page.contains("not proof that no cryptography is present"));
        // Each finding has its rule and what to do.
        for finding in &inv.findings {
            assert!(
                page.contains(&format!("<code>{}</code>", finding.rule)),
                "{}",
                finding.rule
            );
        }
        // The same inventory gives the same page.
        assert_eq!(page, report(&inv, "2027-01-15T08:00:00Z"));
    }

    #[test]
    fn a_name_and_its_places_stand_in_one_box() {
        let inv = inventory();
        let page = report(&inv, "2027-01-15T08:00:00Z");
        // The box is as wide as the longest of them, and what to do gets the
        // rest of the page. One for each finding and one for each asset.
        assert_eq!(
            page.matches("<td><div class=\"name\">").count(),
            inv.findings.len() + inv.len()
        );
        // The place stands in the box, not behind it.
        let place = "keys/&lt;script&gt;alert(1)&lt;/script&gt;.pem:3";
        assert!(page.contains(&format!(
            "<div class=\"where\">{place}</div></div></td><td>"
        )));
        // Every box is closed.
        assert_eq!(page.matches("<div").count(), page.matches("</div>").count());
    }

    #[test]
    fn an_empty_inventory_and_an_incomplete_scan_are_said_plainly() {
        let mut inv = Inventory::new(10);
        inv.scan.roots = vec!["empty".to_string()];
        let page = report(&inv, "2027-01-15T08:00:00Z");
        assert!(page.contains("<p>No findings.</p>"));
        assert!(page.contains("<h2>Assets (0)</h2>"));
        inv.scan.partly_read = 3;
        inv.scan
            .add_unreadable("secret/<dir>", true, "permission denied".to_string(), 10);
        let page = report(&inv, "2027-01-15T08:00:00Z");
        assert!(page.contains("<b>Incomplete.</b>"));
        assert!(page.contains("files read only in part"));
        assert!(page.contains("secret/&lt;dir&gt;"));
    }
}
