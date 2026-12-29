//! Writers: an inventory in each output format.
//!
//! Every machine-readable output is checked against its official schema
//! before it leaves this module. An output that does not validate is an
//! error, never a file.

pub mod cyclonedx;
pub mod html;
pub mod identity;
pub mod lines;
#[cfg(test)]
pub(crate) mod names;
pub mod parts;
#[cfg(test)]
mod passed_over_tests;
mod places;
mod ready;
pub mod sarif;
pub(crate) mod seen;
pub mod spdx;
pub(crate) mod spdx3;
mod state;
pub mod tables;
pub mod text;

use crate::error::{turns_text, Error, Result};
use crate::model::Inventory;
use crate::validate::{self, Schema};
use cyclonedx::{CdxOptions, SpecVersion};
use parts::CryptoParts;
use serde_json::Value;
use sha2::{Digest, Sha256};

/// An output format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// The report for a terminal
    Text,
    /// CycloneDX 1.7 JSON
    CycloneDx,
    /// CycloneDX 1.6 JSON
    CycloneDx16,
    /// SPDX 2.3 JSON
    Spdx,
    /// SPDX 3.0.1 JSON-LD
    Spdx301,
    /// SARIF 2.1.0 (the findings)
    Sarif,
    /// A report in Markdown
    Markdown,
    /// One row for each asset, as comma-separated values
    Csv,
    /// A report as one page of HTML
    Html,
    /// JSON Lines: one object for each asset, finding and file not read
    JsonLines,
}

impl Format {
    /// The format for a name given on the command line.
    ///
    /// # Errors
    ///
    /// When the name is not a format.
    pub fn parse(name: &str) -> Result<Self> {
        match name.to_ascii_lowercase().as_str() {
            "text" | "txt" => Ok(Self::Text),
            "cyclonedx" | "cyclonedx-json" | "cdx" | "cbom" | "cyclonedx-1.7" => {
                Ok(Self::CycloneDx)
            }
            "cyclonedx-1.6" | "cdx-1.6" => Ok(Self::CycloneDx16),
            "spdx" | "spdx-json" | "spdx-2.3" => Ok(Self::Spdx),
            "spdx-3.0.1" => Ok(Self::Spdx301),
            "sarif" | "sarif-2.1.0" => Ok(Self::Sarif),
            "markdown" | "md" => Ok(Self::Markdown),
            "csv" => Ok(Self::Csv),
            "html" | "htm" => Ok(Self::Html),
            "jsonl" | "ndjson" | "json-lines" => Ok(Self::JsonLines),
            other => Err(Error::Usage(format!(
                "unknown format {other:?}; the formats are: {}",
                Self::NAMES.join(", ")
            ))),
        }
    }

    /// The names of the formats.
    pub const NAMES: &'static [&'static str] = &[
        "text",
        "cyclonedx",
        "cyclonedx-1.6",
        "spdx",
        "spdx-3.0.1",
        "sarif",
        "markdown",
        "csv",
        "html",
        "jsonl",
    ];

    /// The format a file name suggests, from its extension.
    #[must_use]
    pub fn from_file_name(name: &str) -> Option<Self> {
        let lower = name.to_ascii_lowercase();
        if lower.ends_with(".txt") {
            Some(Self::Text)
        } else if lower.ends_with(".sarif") || lower.ends_with(".sarif.json") {
            Some(Self::Sarif)
        } else if lower.ends_with(".jsonld") || lower.ends_with(".spdx-3.0.1.json") {
            // Of the formats here only SPDX 3 is written as JSON-LD.
            Some(Self::Spdx301)
        } else if lower.ends_with(".spdx.json") || lower.ends_with(".spdx") {
            Some(Self::Spdx)
        } else if lower.ends_with(".md") {
            Some(Self::Markdown)
        } else if lower.ends_with(".csv") {
            Some(Self::Csv)
        } else if lower.ends_with(".html") || lower.ends_with(".htm") {
            Some(Self::Html)
        } else if lower.ends_with(".jsonl") || lower.ends_with(".ndjson") {
            Some(Self::JsonLines)
        } else if lower.ends_with(".json") || lower.ends_with(".cdx") {
            Some(Self::CycloneDx)
        } else {
            None
        }
    }
}

/// What a writer needs besides the inventory.
#[derive(Debug, Clone)]
pub struct RenderOptions {
    /// The timestamp of the documents, RFC 3339
    pub timestamp: String,
    /// The serial number of a CycloneDX document; when `None` one is derived
    /// from the content (reproducible) or drawn at random
    pub serial: Option<String>,
    /// Derive the serial number from the content instead of drawing it at
    /// random, so that the same scan gives the same bytes
    pub reproducible: bool,
    /// The SHA-256 of the running program
    pub tool_sha256: Option<String>,
    /// Also write findings as CycloneDX `vulnerabilities`
    pub findings_as_vulnerabilities: bool,
}

/// Whether a serial number that was given has the form that CycloneDX asks
/// for.
pub(crate) fn check_serial(given: &str) -> Result<()> {
    let valid = given.len() == 45
        && given.starts_with("urn:uuid:")
        && given.bytes().skip(9).enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_digit() || (b'a'..=b'f').contains(&b),
        });
    if valid {
        return Ok(());
    }
    Err(Error::Usage(format!(
        "serial number {given:?} is not of the form urn:uuid:xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx \
         (lower-case hexadecimal)"
    )))
}

/// A CycloneDX serial number: the one given, one derived from the content,
/// or a random one.
fn serial(inv: &Inventory, version: SpecVersion, options: &RenderOptions) -> Result<String> {
    if let Some(given) = &options.serial {
        check_serial(given)?;
        return Ok(given.clone());
    }
    if options.reproducible {
        content_serial(
            inv,
            &options.timestamp,
            &cyclonedx::components(inv, version),
        )
    } else {
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).map_err(|e| {
            Error::Internal(format!("no random bytes from the operating system: {e}"))
        })?;
        Ok(cyclonedx::serial_from_bytes(bytes, 4))
    }
}

// Hash the same JSON as the serial number of a reproducible CycloneDX
// document. Reuse components a writer already has, without buffering their
// serialized form or calling the component writer a second time.
fn content_serial(inv: &Inventory, timestamp: &str, components: &[Value]) -> Result<String> {
    let mut bytes = [0u8; 16];
    let mut hasher = Sha256::new();
    hasher.update(b"qnsqy-cbom serial number v1\0");
    hasher.update(timestamp.as_bytes());
    hasher.update([0]);
    serde_json::to_writer(&mut hasher, components).map_err(|e| Error::Internal(e.to_string()))?;
    // Two documents that differ in this alone are two.
    let about = crate::about::lines(&inv.scan);
    if !about.is_empty() {
        hasher.update(format!("{about:?} {:?}", inv.scan.about));
    }
    let digest = hasher.finalize();
    for (slot, byte) in bytes.iter_mut().zip(digest.iter()) {
        *slot = *byte;
    }
    Ok(cyclonedx::serial_from_bytes(bytes, 8))
}

/// A JSON document as the bytes of a file: indented, with a final line
/// break.
///
/// # Errors
///
/// Only when the document cannot be written as JSON, which is a defect of
/// this tool.
pub fn json_bytes(doc: &Value) -> Result<Vec<u8>> {
    let text = serde_json::to_string_pretty(doc).map_err(|e| Error::Internal(e.to_string()))?;
    let mut bytes = escaped(text).into_bytes();
    bytes.push(b'\n');
    Ok(bytes)
}

/// A JSON text in which the control characters above U+007E and the marks
/// that nobody sees stand as `\\uXXXX`. JSON lets them stand as they are, and
/// a terminal or an editor that shows the text would follow them. The value is
/// the same: such a character can only stand inside a string.
fn escaped(json: String) -> String {
    let acts = |c: char| (c.is_control() && !c.is_ascii()) || c == '\u{7f}' || turns_text(c);
    if !json.contains(acts) {
        return json;
    }
    let mut out = String::with_capacity(json.len() + 64);
    for c in json.chars() {
        if acts(c) {
            for unit in c.encode_utf16(&mut [0; 2]) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Refuse an inventory in which a reference points at nothing.
fn require_whole(inv: &Inventory) -> Result<()> {
    match inv.dangling_references().first() {
        Some(first) => Err(Error::Internal(format!(
            "a reference points at an asset that is not in the inventory: {first}"
        ))),
        None => Ok(()),
    }
}

/// The parts of an inventory for a merge or an SPDX document, in the
/// CycloneDX version given.
///
/// # Errors
///
/// When a reference of the inventory points at nothing (a defect of this
/// tool).
pub fn crypto_parts(
    inv: &Inventory,
    version: SpecVersion,
    options: &RenderOptions,
) -> Result<CryptoParts> {
    require_whole(inv)?;
    Ok(CryptoParts::from_inventory(
        inv,
        version,
        options.tool_sha256.as_deref(),
        options.findings_as_vulnerabilities,
    ))
}

/// An inventory in a format, as the bytes of the file.
///
/// # Errors
///
/// When the output does not meet its schema (a defect of this tool: nothing
/// is written), or when the serial number given is malformed.
pub fn render(inv: &Inventory, format: Format, options: &RenderOptions) -> Result<Vec<u8>> {
    match format {
        Format::Text => Ok(text::report(inv).into_bytes()),
        Format::Markdown => Ok(tables::markdown(inv).into_bytes()),
        Format::Csv => Ok(tables::csv(inv).into_bytes()),
        Format::Html => Ok(html::report(inv, &options.timestamp).into_bytes()),
        Format::JsonLines => Ok(lines::report(inv, &options.timestamp).into_bytes()),
        Format::CycloneDx | Format::CycloneDx16 => {
            let (version, schema) = if format == Format::CycloneDx {
                (SpecVersion::V1_7, Schema::CycloneDx17)
            } else {
                (SpecVersion::V1_6, Schema::CycloneDx16)
            };
            require_whole(inv)?;
            let doc = cyclonedx::document(
                inv,
                &CdxOptions {
                    spec: version,
                    serial: serial(inv, version, options)?,
                    timestamp: options.timestamp.clone(),
                    tool_sha256: options.tool_sha256.clone(),
                    findings_as_vulnerabilities: options.findings_as_vulnerabilities,
                },
            );
            validate::require_valid(&doc, schema, "the CBOM this tool was about to write")?;
            json_bytes(&doc)
        }
        Format::Spdx => {
            let parts = crypto_parts(inv, SpecVersion::V1_7, options)?;
            // The namespace of the document: the same unique name a
            // CycloneDX output of this scan would get as its serial number.
            let namespace = serial(inv, SpecVersion::V1_7, options)?;
            let doc = spdx::document(&parts, &options.timestamp, &namespace);
            validate::require_valid(
                &doc,
                Schema::Spdx23,
                "the SPDX document this tool was about to write",
            )?;
            json_bytes(&doc)
        }
        Format::Spdx301 => spdx3::render(inv, options, None),
        Format::Sarif => {
            let doc = sarif::document(inv);
            validate::require_valid(
                &doc,
                Schema::Sarif210,
                "the SARIF log this tool was about to write",
            )?;
            json_bytes(&doc)
        }
    }
}

/// What stands behind the number of binary files that no reader knows.
pub(crate) const NOT_SEARCHED: &str = "Only their beginning was looked at: --deep searches them \
     for certificates, keys and the tables of algorithms.";

/// What a policy is, what it says of itself and the document that it rests
/// on, as the value of one property.
pub(crate) fn what_a_policy_is(policy: &crate::model::JudgedBy) -> String {
    let note = policy.note.as_deref().unwrap_or_default();
    format!("{}. {note} Source: {}", policy.title, policy.source)
}

/// The policies that a result was judged by, for a report: a heading for each,
/// and what the policy says of itself. Whoever reads "no finding" under a list
/// has to see what the list does not say.
pub(crate) fn judged_by(inv: &Inventory) -> Vec<(String, String)> {
    let said = |policy: &crate::model::JudgedBy| {
        let rule = format!("policy/{}", policy.id);
        let mut words = Vec::new();
        if !inv.findings.iter().any(|finding| finding.rule == rule) {
            words.push("Nothing that was read is against it.".to_string());
        }
        words.extend(policy.note.clone());
        if !policy.source.is_empty() {
            words.push(format!("Source: {}.", policy.source));
        }
        let heading = format!("Judged by the policy {}", policy.title);
        (heading, words.join(" "))
    };
    inv.scan.judged_by.iter().map(said).collect()
}

/// What an option of the call left out of a scan. Nobody who gets the report
/// alone sees the call.
pub(crate) fn left_out_by_options(scan: &crate::model::ScanFacts) -> Option<String> {
    left_out_where(|name| scan.options.get(name).map(String::as_str))
}

/// The same, where `value` knows what the option of a name was set to.
pub(crate) fn left_out_where<'a>(value: impl Fn(&str) -> Option<&'a str>) -> Option<String> {
    let parts: Vec<&str> = [
        ("recursive", "the folders inside a folder (--no-recursive)"),
        ("archives", "what is inside archives (--no-archives)"),
        ("programs", "compiled programs (--no-programs)"),
        ("code", "program code (--no-code)"),
    ]
    .into_iter()
    .filter(|(name, _)| value(name) == Some("false"))
    .map(|(_, words)| words)
    .collect();
    (!parts.is_empty())
        .then(|| format!("Left out because an option says so: {}.", parts.join("; ")))
}

/// How many cipher suites, groups and signature schemes of a CBOM were left
/// whole, when there are any.
pub(crate) fn suites_left_whole(scan: &crate::model::ScanFacts) -> Option<u64> {
    let count = scan.options.get(crate::ingest::SUITES_LEFT_WHOLE)?;
    count.parse().ok()
}

/// What a limit that was reached means, in words, with the number of what was
/// left out where it was counted.
pub(crate) fn limit_words(limit: &str, scan: &crate::model::ScanFacts) -> String {
    crate::limits::hit::words_with(limit, suites_left_whole(scan))
}

/// What a scan passed over on purpose, for the outputs with one entry for each
/// thing that was not read: how many, where the first one is, and the words.
pub(crate) fn passed_over(
    scan: &crate::model::ScanFacts,
) -> Vec<(u64, Option<&str>, &'static str)> {
    let mut out = Vec::new();
    if scan.links_skipped > 0 {
        out.push((scan.links_skipped, None, "links, which are not followed"));
    }
    if scan.special_skipped > 0 {
        out.push((
            scan.special_skipped,
            None,
            "pipes, sockets and devices, which are not opened",
        ));
    }
    if scan.binary_not_searched > 0 {
        out.push((
            scan.binary_not_searched,
            None,
            "binary files of a form that no reader knows, which only --deep searches",
        ));
    }
    if scan.lists > 0 {
        out.push((
            scan.lists,
            scan.list_files.first().map(String::as_str),
            "a list of software, cryptography or findings itself, such as an SBOM or a CBOM: what \
             it names is not counted as used here",
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_holds_no_character_that_a_terminal_follows_or_nobody_sees() {
        let text = "a\u{9b}31m\u{85}\u{7f}\u{202e}b\u{200b}c\u{e0041}d \u{1b}[31m é鍵🔑";
        let doc = serde_json::json!({ text: [text] });
        let bytes = json_bytes(&doc).unwrap();
        let shown = String::from_utf8(bytes.clone()).unwrap();
        assert!(!shown.contains(|c: char| c != '\n' && (c.is_control() || turns_text(c))));
        assert!(
            shown.contains(r"a\u009b31m\u0085\u007f\u202eb\u200bc\udb40\udc41d \u001b[31m é鍵🔑")
        );
        // The value is the same.
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
            doc
        );
    }
    use crate::model::Unread;

    /// A list that is passed says less than it seems to: every report says
    /// what the list does not cover, also when nothing is against it.
    #[test]
    fn every_report_says_what_the_policy_says_of_itself() {
        use crate::assess::policy::{self, Policy};
        use crate::model::{Basis, Found, HashAlg, Occurrence};
        for (hash, passes) in [(HashAlg::Sha384, true), (HashAlg::Sha1, false)] {
            let mut found = Found::new();
            let place = Occurrence::at("a.conf");
            let spec = hash.spec();
            crate::readers::keys::emit_algorithm(&mut found, &spec, Basis::Read, &place, &[], None);
            let mut inv = Inventory::new(10);
            inv.absorb(found);
            inv.finish();
            let said = |inv: &Inventory, format: Format| {
                String::from_utf8(render(inv, format, &plain()).unwrap()).unwrap()
            };
            let formats = [
                Format::Text,
                Format::Markdown,
                Format::Html,
                Format::JsonLines,
                Format::Sarif,
                Format::CycloneDx,
                Format::Spdx,
                Format::Spdx301,
            ];
            // Without a policy, no report speaks of one.
            for format in formats {
                let text = said(&inv, format);
                assert!(!text.contains("This is the older list"), "{format:?}");
                assert!(!text.contains("Judged by"), "{format:?}");
            }
            policy::apply(&mut inv, &[Policy::built_in("cnsa-1.0").unwrap().unwrap()]);
            assert_eq!(inv.findings.is_empty(), passes);
            for format in formats {
                let text = said(&inv, format);
                for part in [
                    "This is the older list",
                    "not an assessment by NSA",
                    "PP-26-4956",
                ] {
                    // SARIF has the document at the findings of the policy.
                    let elsewhere = part == "PP-26-4956" && format == Format::Sarif && passes;
                    assert!(elsewhere || text.contains(part), "{format:?} {part}");
                }
                if matches!(format, Format::Text | Format::Markdown | Format::Html) {
                    let nothing = text.contains("Nothing that was read is against it.");
                    assert_eq!(nothing, passes, "{format:?}: {text}");
                }
            }
        }
    }

    #[test]
    fn spdx3_is_explicit_and_keeps_the_existing_spdx_output() {
        let mut inv = Inventory::new(10);
        inv.finish();
        assert_eq!(json(&inv, "spdx")["spdxVersion"], "SPDX-2.3");
        let doc = json(&inv, "spdx-3.0.1");
        assert_eq!(
            doc["@context"],
            "https://spdx.org/rdf/3.0.1/spdx-context.jsonld"
        );
        assert_eq!(validate::detect(&doc), Some(Schema::Spdx301));
        validate::require_valid(&doc, Schema::Spdx301, "empty inventory").unwrap();
        assert!(Format::parse("spdx-3.0.2").is_err());
        assert_eq!(
            Format::from_file_name("report.spdx-3.0.1.jsonld"),
            Some(Format::Spdx301)
        );
        assert_eq!(
            Format::from_file_name("a.spdx.jsonld"),
            Some(Format::Spdx301)
        );
        assert_eq!(Format::from_file_name("a.spdx.json"), Some(Format::Spdx));
        let graph = doc["@graph"].as_array().unwrap();
        for kind in [
            "SpdxDocument",
            "CreationInfo",
            "Tool",
            "SoftwareAgent",
            "software_Sbom",
        ] {
            assert_eq!(
                graph.iter().filter(|node| node["type"] == kind).count(),
                1,
                "{kind}"
            );
        }
        assert!(!graph
            .iter()
            .any(|node| node["type"] == "software_Package" || node["type"] == "software_File"));
    }

    #[test]
    fn spdx3_names_the_given_creators_and_the_tool_separately() {
        let dir = a_folder();
        let mut inv = crate::scan::scan(
            &[dir.path().to_path_buf()],
            &crate::scan::ScanOptions::at(1_800_000_000),
        )
        .unwrap();
        inv.scan.about = crate::about::About::given(
            Some("Shop"),
            Some("4.2"),
            Some("Filler Works"),
            &["A. Person <a.person@example.org>".into()],
            Some("Filler Audit"),
        )
        .unwrap();
        let mut options = plain();
        options.tool_sha256 = Some("ab".repeat(32));
        let doc: Value =
            serde_json::from_slice(&render(&inv, Format::Spdx301, &options).unwrap()).unwrap();
        validate::require_valid(&doc, Schema::Spdx301, "scan with authors").unwrap();
        let graph = doc["@graph"].as_array().unwrap();
        let one = |kind: &str| graph.iter().find(|n| n["type"] == kind).unwrap();
        let creation = one("CreationInfo");
        assert_eq!(creation["specVersion"], "3.0.1");
        assert_eq!(creation["created"], options.timestamp);
        assert_eq!(creation["createdUsing"][0], one("Tool")["spdxId"]);
        assert_eq!(
            one("Tool")["verifiedUsing"][0]["hashValue"],
            "ab".repeat(32)
        );
        assert_eq!(creation["createdBy"][0], one("Person")["spdxId"]);
        assert_eq!(creation["createdBy"][1], one("Organization")["spdxId"]);
        assert_eq!(
            one("Person")["externalIdentifier"][0]["identifier"],
            "a.person@example.org"
        );
        assert!(!graph.iter().any(|n| n["type"] == "SoftwareAgent"));
        let sbom = one("software_Sbom");
        assert_eq!(one("SpdxDocument")["rootElement"][0], sbom["spdxId"]);
        assert_eq!(
            sbom["externalRef"][0]["locator"][0],
            "https://example.org/app.git"
        );
        assert!(sbom["software_sbomType"]
            .as_array()
            .unwrap()
            .contains(&Value::from("source")));
        assert!(!doc.to_string().contains("FILLERSECRET"));
    }

    #[test]
    fn formats_by_name_and_by_file_name() {
        for name in Format::NAMES {
            assert!(Format::parse(name).is_ok(), "{name}");
        }
        assert_eq!(Format::parse("SPDX-2.3").unwrap(), Format::Spdx);
        assert!(Format::parse("yaml").is_err());
        for (file, want) in [
            ("out.cdx.json", Format::CycloneDx),
            ("out.json", Format::CycloneDx),
            ("out.spdx.json", Format::Spdx),
            ("findings.sarif", Format::Sarif),
            ("findings.sarif.json", Format::Sarif),
            ("report.md", Format::Markdown),
            ("assets.CSV", Format::Csv),
            ("report.html", Format::Html),
            ("report.txt", Format::Text),
            ("app.jsonl", Format::JsonLines),
            ("app.NDJSON", Format::JsonLines),
        ] {
            assert_eq!(Format::from_file_name(file), Some(want), "{file}");
        }
        assert_eq!(Format::from_file_name("out.bin"), None);
    }

    #[test]
    fn every_format_lists_the_settings_files_that_were_not_understood() {
        let mut inv = Inventory::new(10);
        let names = |line, what| Unread::Names { line, what };
        for (path, why) in [
            ("conf/server.xml", names(12, "a version of SSL or TLS")),
            ("conf/app.yml", names(3, "a cipher suite")),
            ("conf/named.conf", Unread::Of("BIND")),
        ] {
            inv.scan.add_not_understood(path, why, 10);
        }
        inv.finish();
        assert!(inv.scan.is_cut_short() && inv.scan.is_incomplete());
        let options = RenderOptions {
            timestamp: "2026-01-01T00:00:00Z".to_string(),
            serial: None,
            reproducible: true,
            tool_sha256: None,
            findings_as_vulnerabilities: true,
        };
        for name in Format::NAMES {
            let format = Format::parse(name).unwrap();
            let body = String::from_utf8(render(&inv, format, &options).unwrap()).unwrap();
            for want in [
                "conf/server.xml",
                "conf/app.yml",
                "12",
                "a version of SSL or TLS",
                "a cipher suite",
                "cryptography in a form that this tool does not read",
                "conf/named.conf",
                "BIND",
                "cryptography, and this tool found nothing there that it reads",
            ] {
                assert!(body.contains(want), "{name} does not say {want:?}: {body}");
            }
            // "No findings" and "None" alone would say that all is well.
            assert!(!body.contains("No findings.\n"), "{name}");
            assert!(!body.contains("None.\n"), "{name}");
        }
    }

    fn plain() -> RenderOptions {
        RenderOptions {
            timestamp: "2026-01-01T00:00:00Z".to_string(),
            serial: None,
            reproducible: true,
            tool_sha256: None,
            findings_as_vulnerabilities: false,
        }
    }

    fn json(inv: &Inventory, format: &str) -> serde_json::Value {
        let format = Format::parse(format).unwrap();
        serde_json::from_slice(&render(inv, format, &plain()).unwrap()).unwrap()
    }

    /// A folder with the files of an operating system, a git repository, one
    /// source file and one settings file.
    fn a_folder() -> tempfile::TempDir {
        let dir = tempfile::TempDir::new().unwrap();
        for (name, text) in [
            (
                "etc/os-release",
                "NAME=\"Filler Linux\"\nVERSION_ID=12.3\n\
                 CPE_NAME=\"cpe:2.3:o:filler:linux:12.3:*:*:*:*:*:*:*\"\n",
            ),
            (".git/HEAD", "ref: refs/heads/main\n"),
            (
                ".git/refs/heads/main",
                "0123456789abcdef0123456789abcdef01234567\n",
            ),
            (
                ".git/config",
                "[remote \"origin\"]\n\turl = https://who:FILLERSECRET@example.org/app.git?t=FILLERSECRET\n",
            ),
            ("app.py", "import hashlib\nhashlib.sha256(b'x')\n"),
            (
                "etc/nginx.conf",
                "server {\n    ssl_protocols TLSv1.3;\n}\n",
            ),
        ] {
            let path = dir.path().join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        dir
    }

    #[test]
    fn a_document_says_what_it_is_about_and_who_made_it() {
        let dir = a_folder();
        let mut inv = crate::scan::scan(
            &[dir.path().to_path_buf()],
            &crate::scan::ScanOptions::at(1_800_000_000),
        )
        .unwrap();
        inv.scan.about = crate::about::About::given(
            Some("Shop"),
            Some("4.2"),
            Some("Filler Works"),
            &["A. Person <a.person@example.org>".to_string()],
            Some("Filler Audit"),
        )
        .unwrap();
        for format in ["cyclonedx-1.6", "cyclonedx-1.7"] {
            let doc = json(&inv, format);
            let metadata = &doc["metadata"];
            assert_eq!(metadata["component"]["name"], "Shop");
            assert_eq!(metadata["component"]["version"], "4.2");
            assert_eq!(
                metadata["component"]["manufacturer"]["name"],
                "Filler Works"
            );
            assert_eq!(metadata["authors"][0]["name"], "A. Person");
            assert_eq!(metadata["authors"][0]["email"], "a.person@example.org");
            assert_eq!(metadata["manufacturer"]["name"], "Filler Audit");
            assert_eq!(
                metadata["lifecycles"],
                serde_json::json!([{ "phase": "pre-build" }, { "phase": "operations" }])
            );
            let link = &metadata["component"]["externalReferences"][0];
            assert_eq!(link["type"], "vcs");
            assert_eq!(link["url"], "https://example.org/app.git");
            assert!(link["comment"]
                .as_str()
                .unwrap()
                .contains("0123456789abcdef0123456789abcdef01234567"));
            let system = doc["components"]
                .as_array()
                .unwrap()
                .iter()
                .find(|c| c["type"] == "operating-system")
                .unwrap();
            assert_eq!(system["name"], "Filler Linux");
            assert_eq!(system["version"], "12.3");
            assert_eq!(system["cpe"], "cpe:2.3:o:filler:linux:12.3:*:*:*:*:*:*:*");
            assert_eq!(
                system["evidence"]["occurrences"][0]["location"],
                "etc/os-release"
            );
        }
        let spdx = json(&inv, "spdx");
        let creators = spdx["creationInfo"]["creators"].to_string();
        assert!(creators.contains("Person: A. Person (a.person@example.org)"));
        assert!(creators.contains("Organization: Filler Audit"));
        let packages = spdx["packages"].as_array().unwrap();
        let root = packages.iter().find(|p| p["name"] == "Shop").unwrap();
        assert_eq!(root["versionInfo"], "4.2");
        assert_eq!(root["originator"], "Organization: Filler Works");
        assert_eq!(
            root["downloadLocation"],
            "git+https://example.org/app.git@0123456789abcdef0123456789abcdef01234567"
        );
        assert!(packages.iter().any(|p| p["name"] == "Filler Linux"));
        for name in Format::NAMES {
            let format = Format::parse(name).unwrap();
            let body = String::from_utf8(render(&inv, format, &plain()).unwrap()).unwrap();
            assert!(!body.contains("FILLERSECRET"), "{name}");
            if !matches!(format, Format::Sarif | Format::Csv) {
                for want in ["Shop", "Filler Linux", "example.org/app.git"] {
                    assert!(body.contains(want), "{name} does not say {want}");
                }
            }
        }
    }

    #[test]
    fn nothing_is_invented_about_a_folder_that_says_nothing() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(dir.path().join("a.txt"), "nothing\n").unwrap();
        // The name of an operating system counts at its own place only.
        std::fs::create_dir_all(dir.path().join("docs/etc")).unwrap();
        std::fs::write(dir.path().join("docs/etc/os-release"), "NAME=Other\n").unwrap();
        let inv = crate::scan::scan(
            &[dir.path().to_path_buf()],
            &crate::scan::ScanOptions::at(1_800_000_000),
        )
        .unwrap();
        for format in ["cyclonedx-1.6", "cyclonedx-1.7"] {
            let doc = json(&inv, format);
            let metadata = doc["metadata"].as_object().unwrap();
            for member in ["authors", "manufacturer", "supplier", "lifecycles"] {
                assert!(!metadata.contains_key(member), "{member}");
            }
            let main = metadata["component"].as_object().unwrap();
            for member in ["version", "manufacturer", "externalReferences", "cpe"] {
                assert!(!main.contains_key(member), "{member}");
            }
            assert_eq!(doc["components"], serde_json::json!([]));
        }
        let spdx = json(&inv, "spdx").to_string();
        assert!(!spdx.contains("Person:") && !spdx.contains("originator"));
    }

    #[test]
    fn every_format_renders_an_empty_inventory() {
        let mut inv = Inventory::new(10);
        inv.finish();
        let options = RenderOptions {
            timestamp: "2026-01-01T00:00:00Z".to_string(),
            serial: None,
            reproducible: true,
            tool_sha256: None,
            findings_as_vulnerabilities: true,
        };
        for name in Format::NAMES {
            let format = Format::parse(name).unwrap();
            let bytes = render(&inv, format, &options).unwrap();
            assert!(!bytes.is_empty(), "{name}");
            // The same input gives the same bytes.
            assert_eq!(bytes, render(&inv, format, &options).unwrap(), "{name}");
        }
    }
}
