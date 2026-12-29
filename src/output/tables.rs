//! Reports for people and spreadsheets: Markdown and CSV.
//!
//! Names in these reports come from the files that were scanned (a
//! certificate's subject, a key's comment). They are escaped for the format,
//! and a CSV cell that a spreadsheet would run as a formula is made plain
//! text.

use super::text;
use crate::model::{Asset, AssetKind, Category, Finding, Inventory};
use crate::readers::{code, packages, unread};
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// The most findings listed under one heading of the Markdown report. The
/// CBOM holds all of them.
const MAX_LISTED: usize = 200;

/// Text for a Markdown table cell or paragraph: no line break, and the
/// characters Markdown reads as markup are escaped.
#[must_use]
pub fn markdown_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\r' => {}
            '\n' | '\t' => out.push(' '),
            '|' | '\\' | '`' | '*' | '_' | '[' | ']' | '<' | '>' | '#' => {
                out.push('\\');
                out.push(c);
            }
            c if c.is_control() => {}
            c if crate::error::turns_text(c) => {
                out.push('\\');
                out.extend(c.escape_unicode());
            }
            c => out.push(c),
        }
    }
    out
}

pub(crate) fn asset_kind(asset: &Asset) -> &'static str {
    if asset.is_offered() {
        return "offered";
    }
    match &asset.kind {
        AssetKind::Algorithm(_) => "algorithm",
        AssetKind::Certificate(_) => "certificate",
        AssetKind::Protocol(_) => "protocol settings",
        AssetKind::Library(_) => "library",
        AssetKind::Material(m) => m.kind.as_str(),
    }
}

/// The inventory as a Markdown report.
#[must_use]
pub fn markdown(inv: &Inventory) -> String {
    let mut out = String::new();
    let s = &inv.scan;
    let _ = writeln!(out, "# Cryptography inventory\n");
    let roots: Vec<String> = s.roots.iter().map(|r| markdown_text(r)).collect();
    let from_document = s
        .options
        .get(crate::ingest::SOURCE_OPTION)
        .is_some_and(|v| v == crate::ingest::SOURCE_DOCUMENT);
    if from_document {
        let option = |name: &str| s.options.get(name).map_or("0", String::as_str);
        let _ = writeln!(
            out,
            "Read from: {} (a CBOM; this tool did not scan the files). Cryptographic assets listed: {}; written \
             by other tools: {}; algorithm names not known to this tool: {}.",
            roots.join(", "),
            option("document.assets"),
            option("document.assetsOfOtherTools"),
            option("document.namesNotRecognised")
        );
        for limit in &s.limits_hit {
            let _ = writeln!(
                out,
                "\nLimit reached: {limit}{}.",
                super::limit_words(limit, s)
            );
        }
    } else {
        let _ = writeln!(
            out,
            "Scanned: {}. Files examined: {}; with cryptographic assets: {}.",
            if roots.is_empty() {
                "nothing".to_string()
            } else {
                roots.join(", ")
            },
            s.files_examined,
            s.files_with_assets
        );
        for (word, line) in crate::about::lines(s) {
            let _ = writeln!(out, "\n{word}: {}.", markdown_text(&line));
        }
    }
    let _ = writeln!(
        out,
        "\nMade by {} {}. It reads files only. No finding is not proof that no cryptography is \
         present, and nothing here is a certification.",
        crate::TOOL_NAME,
        crate::TOOL_VERSION
    );
    if s.is_incomplete() {
        let _ = writeln!(
            out,
            "\n**The scan is incomplete:** {} unreadable, {} partly read, {} ignored, limits reached: {}.",
            s.unreadable_total,
            s.partly_read,
            s.ignored,
            if s.limits_hit.is_empty() {
                "none".to_string()
            } else {
                s.limits_hit.iter().cloned().collect::<Vec<_>>().join(", ")
            }
        );
        if let Some(languages) = code::not_read(&s.code_not_read) {
            let _ = writeln!(out, "* {}", markdown_text(&languages));
        }
        for path in s.partly_read_files.iter().take(50) {
            let _ = writeln!(out, "* Read only in part: {}", markdown_text(path));
        }
        if s.partly_read_files.len() > 50 {
            let _ = writeln!(out, "* The rest are in the CBOM.");
        }
    }

    if let Some(words) = s.not_understood_words() {
        let _ = writeln!(out, "\n**{words}:**\n");
        for file in s.not_understood_files.iter().take(MAX_LISTED) {
            let _ = writeln!(out, "* {}", markdown_text(&file.listed()));
        }
        if s.not_understood_files.len() > MAX_LISTED {
            let _ = writeln!(out, "* The rest are in the CBOM.");
        }
    }

    if let Some(statement) = super::left_out_by_options(s) {
        let _ = writeln!(out, "\n{statement}");
    }
    if s.links_skipped > 0 {
        let _ = writeln!(out, "\n{} links were not followed.", s.links_skipped);
    }
    if s.special_skipped > 0 {
        let _ = writeln!(
            out,
            "\nPipes, sockets and devices that were not opened: {}.",
            s.special_skipped
        );
    }
    if s.binary_not_searched > 0 {
        let _ = writeln!(
            out,
            "\nBinary files of a form that no reader knows: {}. {}",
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
            "\nArchives of kinds this tool does not open ({}). What is inside them was not examined.",
            kinds.join(", ")
        );
    }
    if let Some(statement) = crate::readers::program::statement(s) {
        let _ = writeln!(out, "\n{statement}");
    }
    if s.code_files > 0 {
        let _ = writeln!(out, "\n{}", code::statement(s.code_files));
    }
    if s.package_files > 0 {
        let _ = writeln!(out, "\n{}", packages::statement(s.package_files));
    }
    if let Some(statement) = unread::lists_statement(s.lists, &s.list_files) {
        let _ = writeln!(out, "\n{}", markdown_text(&statement));
    }

    let c = text::counts(inv);
    let _ = writeln!(out, "\n## Assets\n\n| Kind | Count |\n|---|---:|");
    for (kind, count) in [
        ("Certificates", c.certificates),
        ("Private and secret keys", c.private_keys),
        ("Public keys", c.public_keys),
        ("Encrypted data", c.encrypted),
        ("Signatures", c.signatures),
        ("Protocol settings", c.protocols),
        ("Libraries of programs", c.libraries),
        ("Keystores and other", c.other),
        ("Distinct algorithms", c.algorithms),
    ] {
        let _ = writeln!(out, "| {kind} | {count} |");
    }
    if c.packages > 0 {
        let _ = writeln!(out, "| {} | {} |", text::IN_PACKAGE_FILES, c.packages);
    }
    if c.offered > 0 {
        let _ = writeln!(out, "| {} | {} |", text::OFFERED, c.offered);
    }
    super::ready::markdown(&mut out, inv);

    let mut by_category: BTreeMap<Category, Vec<&Finding>> = BTreeMap::new();
    for finding in &inv.findings {
        by_category
            .entry(finding.category)
            .or_default()
            .push(finding);
    }
    let _ = writeln!(out, "\n## Findings\n");
    if inv.findings.is_empty() {
        let _ = writeln!(
            out,
            "{}{}",
            if s.not_understood > 0 {
                "None in what this tool read. The files that it does not read and that have to do \
                 with cryptography are listed above."
            } else {
                "None."
            },
            markdown_text(&text::not_covered(s))
        );
    }
    for category in Category::ALL {
        let Some(list) = by_category.get(category) else {
            continue;
        };
        let _ = writeln!(
            out,
            "### {} ({})\n\n| Severity | Asset | Where | What | What to do |\n|---|---|---|---|---|",
            category.heading(),
            list.len()
        );
        for finding in list.iter().take(MAX_LISTED) {
            let (mut places, rest) = super::places::of(inv, finding).named();
            places.extend(rest);
            let name = match super::state::said_of(inv, &finding.asset) {
                Some(state) => format!("{} ({state})", finding.asset_name),
                None => finding.asset_name.clone(),
            };
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} | {} |",
                finding.severity.as_str(),
                markdown_text(&name),
                markdown_text(&places.join("; ")),
                markdown_text(&finding.message),
                markdown_text(&finding.advice)
            );
        }
        if list.len() > MAX_LISTED {
            let _ = writeln!(out, "\n{} more are in the CBOM.", list.len() - MAX_LISTED);
        }
        out.push('\n');
    }
    for (heading, words) in super::judged_by(inv) {
        let _ = writeln!(
            out,
            "### {}\n\n{}\n",
            markdown_text(&heading),
            markdown_text(&words)
        );
    }
    super::seen::markdown(
        &mut out,
        &crate::seen::seen(inv),
        MAX_LISTED,
        super::seen::IN_THE_CBOM,
    );
    out
}

/// Whether a spreadsheet can take a cell that begins like this for a formula.
/// Some take the wide forms of the signs like the plain ones.
fn starts_a_formula(text: &str) -> bool {
    text.starts_with([
        '=', '+', '-', '@', '\u{ff1d}', '\u{ff0b}', '\u{ff0d}', '\u{ff20}',
    ])
}

/// Quote every cell, including headers, for comma and semicolon importers.
/// Guard formula prefixes before escaping control characters for display.
#[must_use]
pub fn csv_cell(text: &str) -> String {
    let formula = text.starts_with(['\t', '\r', '\n']) || starts_a_formula(text.trim_start());
    let escaped = crate::error::terminal(text);
    let mut out = String::with_capacity(escaped.len() + 3);
    out.push('"');
    if formula {
        out.push('\'');
    }
    for (at, c) in escaped.char_indices() {
        // A semicolon reader sees opening quotes after commas as ordinary
        // characters. Keep a delimiter inside a name from starting a cell
        // with a formula. In a sentence it stays.
        let behind = escaped.get(at + 1..).unwrap_or("");
        let behind = behind.trim_start_matches(|c: char| c.is_whitespace() || "\"'".contains(c));
        if c == ';' && starts_a_formula(behind) {
            out.push_str(r"\u{3b}");
            continue;
        }
        if c == '"' {
            out.push('"');
        }
        out.push(c);
    }
    out.push('"');
    out
}

fn csv_row(cells: &[&str]) -> String {
    let mut row = cells
        .iter()
        .map(|c| csv_cell(c))
        .collect::<Vec<_>>()
        .join(",");
    row.push_str("\r\n");
    row
}

/// The inventory as CSV: one row for each asset, and after them one row for
/// each settings file that names cryptography and that no reader knows, and
/// one for each limit that was reached and each kind of thing that was passed
/// over.
#[must_use]
pub fn csv(inv: &Inventory) -> String {
    let mut by_asset: BTreeMap<&str, Vec<&Finding>> = BTreeMap::new();
    for finding in &inv.findings {
        by_asset
            .entry(finding.asset.as_str())
            .or_default()
            .push(finding);
    }
    let mut out = csv_row(&[
        "kind",
        "name",
        "basis",
        "first_location",
        "line",
        "places",
        "highest_severity",
        "findings",
        "id",
        "seen_in",
        "state",
    ]);
    for asset in inv.assets() {
        let first = asset.occurrences.first();
        let findings = by_asset.get(asset.bom_ref.as_str());
        let highest = findings
            .and_then(|list| list.iter().map(|f| f.severity).max())
            .map_or("", |s| s.as_str());
        let rules: Vec<&str> = findings
            .map(|list| list.iter().map(|f| f.rule).collect())
            .unwrap_or_default();
        out.push_str(&csv_row(&[
            asset_kind(asset),
            &asset.name,
            asset.basis.as_str(),
            first.map_or("", |o| o.location.as_str()),
            &first
                .and_then(|o| o.line)
                .map_or(String::new(), |l| l.to_string()),
            &asset.occurrence_total.to_string(),
            highest,
            &rules.join(" "),
            &asset.bom_ref,
            &crate::seen::ids(&crate::seen::kinds(asset)),
            super::state::word(asset).unwrap_or(""),
        ]));
    }
    for file in &inv.scan.not_understood_files {
        out.push_str(&csv_row(&[
            "not read",
            &file.says(),
            "",
            &file.path,
            &file.line().map_or(String::new(), |line| line.to_string()),
            "1",
            "",
            "",
            "",
            "",
            "",
        ]));
    }
    for (language, count) in &inv.scan.code_not_read {
        out.push_str(&csv_row(&[
            "not read",
            &format!("program code in {language}, a language this tool does not read"),
            "",
            "",
            "",
            &count.to_string(),
            "",
            "",
            "",
            "",
            "",
        ]));
    }
    if let Some(statement) = super::left_out_by_options(&inv.scan) {
        out.push_str(&csv_row(&[
            "not read", &statement, "", "", "", "", "", "", "", "", "",
        ]));
    }
    for limit in &inv.scan.limits_hit {
        let count = super::suites_left_whole(&inv.scan)
            .filter(|_| limit == crate::limits::hit::CIPHER_SUITES)
            .map_or(String::new(), |count| count.to_string());
        out.push_str(&csv_row(&[
            "not read",
            &format!(
                "limit reached: {limit}{}",
                super::limit_words(limit, &inv.scan)
            ),
            "",
            "",
            "",
            &count,
            "",
            "",
            "",
            "",
            "",
        ]));
    }
    for (count, first, words) in super::passed_over(&inv.scan) {
        out.push_str(&csv_row(&[
            "not read",
            words,
            "",
            first.unwrap_or(""),
            "",
            &count.to_string(),
            "",
            "",
            "",
            "",
            "",
        ]));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AlgorithmSpec, Basis, Family, Found, Occurrence};
    use crate::readers::keys::{self, KeyProtection};

    fn sample() -> Inventory {
        let mut found = Found::new();
        let facts = keys::bare_facts(AlgorithmSpec::new(Family::Rsa).bits(1024), Basis::Read);
        keys::emit_private_key(
            &mut found,
            &facts,
            "PKCS#8",
            KeyProtection::Clear,
            b"filler",
            &Occurrence::at("keys/a|b.key").line(3),
        );
        let mut inv = Inventory::new(100);
        inv.absorb(found);
        inv.scan.roots.push("project_x".to_string());
        inv.scan.files_examined = 4;
        inv.finish();
        crate::assess::assess(&mut inv);
        inv
    }

    #[test]
    fn the_markdown_report_lists_findings_by_category() {
        let report = markdown(&sample());
        assert!(report.starts_with("# Cryptography inventory\n"));
        assert!(report.contains("Scanned: project\\_x. Files examined: 4"));
        assert!(report.contains("| Private and secret keys | 1 |"));
        assert!(report.contains("### Broken or weak today (1)"));
        // A pipe in a file name does not break the table.
        assert!(report.contains("keys/a\\|b.key:3"));
        assert!(report.contains("| high | RSA-1024 private key |"));
        assert!(!report.contains('\u{2014}'));
    }

    #[test]
    fn markdown_markup_from_scanned_names_is_escaped() {
        assert_eq!(markdown_text("a|b\nc"), "a\\|b c");
        assert_eq!(
            markdown_text("<script>*x*</script>"),
            "\\<script\\>\\*x\\*\\</script\\>"
        );
        assert_eq!(markdown_text("[link](http://x)"), "\\[link\\](http://x)");
        assert_eq!(markdown_text("plain text 1.5"), "plain text 1.5");
    }

    #[test]
    fn repair_formats_csv_quotes_separators_and_escapes_controls() {
        for name in [
            "x;=1+1;y.pem",
            "CN=a;=2+3;b",
            "x,=1+1,y",
            "a; =1+1",
            "a;\u{a0}@f;+1",
            "a;\"=1+1\"",
            "a;'-1",
            "a;\u{ff1d}1",
        ] {
            let cell = csv_cell(name);
            // A reader that splits at semicolons finds no cell with a formula.
            for part in cell.split(';').skip(1) {
                let part =
                    part.trim_start_matches(|c: char| c.is_whitespace() || matches!(c, '"' | '\''));
                assert!(!starts_a_formula(part), "{cell}");
            }
            assert_eq!(
                cell.replace(r"\u{3b}", ";"),
                format!("\"{}\"", name.replace('"', "\"\""))
            );
        }
        // In a sentence it stays as it is.
        assert_eq!(csv_cell("one; two"), "\"one; two\"");
        for name in ["\n=1+2", "  +3", "\ttext", " \r@f", "\u{2003}-2"] {
            let cell = csv_cell(name);
            assert!(cell.starts_with("\"'") && !cell.contains(char::is_control));
        }
        let name = "a\x1b\x07\0b";
        assert_eq!(
            csv_cell(name),
            format!("\"{}\"", crate::error::terminal(name))
        );
    }

    #[test]
    fn csv_cells_are_quoted_and_formulas_made_plain() {
        assert_eq!(csv_cell("plain"), "\"plain\"");
        assert_eq!(csv_cell("a,b"), "\"a,b\"");
        assert_eq!(csv_cell("say \"x\""), "\"say \"\"x\"\"\"");
        assert_eq!(
            csv_cell("=HYPERLINK(\"http://x\")"),
            "\"'=HYPERLINK(\"\"http://x\"\")\""
        );
        assert_eq!(csv_cell("+1"), "\"'+1\"");
        assert_eq!(csv_cell("@cmd"), "\"'@cmd\"");
        assert_eq!(csv_cell("-2"), "\"'-2\"");
    }

    #[test]
    fn the_csv_has_one_row_for_each_asset() {
        let table = csv(&sample());
        let rows: Vec<&str> = table.split("\r\n").filter(|r| !r.is_empty()).collect();
        assert_eq!(rows.len(), 3);
        assert!(rows[0].starts_with("\"kind\",\"name\",\"basis\",\"first_location\""));
        let key = rows
            .iter()
            .find(|r| r.contains("RSA-1024 private key"))
            .unwrap();
        assert!(key.starts_with("\"private-key\",\"RSA-1024 private key\",\"read\",\"keys/a|b.key\",\"3\",\"1\",\"high\","));
        assert!(key.contains("weak/key-size"));
    }
}
