//! The `assess` command: judge a CBOM that exists.

use super::outputs::Outputs;
use super::scan::{load_policies, own_hash, sandbox_mode};
use super::{format_of, read_json, say_left_out, threshold_from, time_from, AssessArgs};
use crate::assess::{assess, policy};
use crate::error::{exit, Error, Result};
use crate::ingest;
use crate::limits::Limits;
use crate::output::cyclonedx::SpecVersion;
use crate::output::{self, Format, RenderOptions};
use crate::readers::x509::rfc3339;
use crate::sandbox;
use crate::validate;

/// Run `assess`.
pub fn run(args: &AssessArgs) -> Result<u8> {
    let threshold = threshold_from(args.fail_on.as_deref())?;
    let sandbox_mode = sandbox_mode(args.sandbox.as_deref())?;
    let main_format = match (&args.format, &args.output) {
        (Some(name), _) => Format::parse(name)?,
        (None, Some(path)) => format_of(path, args.quiet),
        (None, None) => Format::Text,
    };
    let mut outputs = Outputs::of(
        args.output.as_ref(),
        &args.write,
        args.force,
        std::iter::once(&args.cbom),
        &args.policy,
    )?;
    let (time, fixed) = time_from(args.timestamp.as_deref())?;
    let policies = load_policies(&args.policy)?;
    let name = args.cbom.display().to_string();
    // The document is someone else's file: the process gives up what it
    // does not need before it reads it.
    sandbox::enter(sandbox_mode, &outputs.folders())?;
    let json = read_json(&args.cbom)?;
    // Whether the document meets its schema, checked before anything is
    // added to it. A document that is not CycloneDX is refused by the
    // reading below.
    let problems = match validate::detect(&json) {
        Some(schema) => validate::errors(&json, schema)?,
        None => Vec::new(),
    };
    let mut document = ingest::read(json, &name, time, Limits::default().max_occurrences)?;
    // The CycloneDX result is the document itself with the findings added,
    // in the version it was written in. A request for the other version
    // cannot be met, and a file in another version than the one asked for
    // is not written without a word.
    let (own, other) = match document.spec {
        SpecVersion::V1_7 => ("1.7", "1.6"),
        SpecVersion::V1_6 => ("1.6", "1.7"),
    };
    let asked_for_other = args
        .format
        .iter()
        .map(String::as_str)
        .chain(
            args.write
                .iter()
                .map(|item| item.split('=').next().unwrap_or("")),
        )
        .any(|format| {
            let format = format.trim().to_ascii_lowercase();
            (format.starts_with("cyclonedx") || format.starts_with("cdx"))
                && format.ends_with(other)
        });
    if asked_for_other {
        return Err(Error::Refused(format!(
            "{name} is CycloneDX {own}, and assess writes it back in that version with the findings added: it \
             cannot write it as CycloneDX {other}. Ask for the format cyclonedx, or for a report format"
        )));
    }
    assess(&mut document.inventory);
    if !policies.is_empty() {
        policy::apply(&mut document.inventory, &policies);
        let names: Vec<&str> = policies.iter().map(|p| p.id.as_str()).collect();
        document
            .inventory
            .scan
            .options
            .insert("policy".to_string(), names.join(","));
    }
    let render_options = RenderOptions {
        timestamp: rfc3339(time).unwrap_or_default(),
        serial: None,
        reproducible: fixed,
        tool_sha256: own_hash(),
        findings_as_vulnerabilities: false,
    };
    let render = |format: Format| -> Result<Vec<u8>> {
        match format {
            // The document itself, in the version it was written in, with
            // the findings added.
            Format::CycloneDx | Format::CycloneDx16 => {
                if let Some(first) = problems.first() {
                    return Err(Error::invalid(
                        &name,
                        format!(
                            "it does not meet its CycloneDX schema ({} problems; the first: {first}), so it is \
                             not written back with the findings added. The report formats (text, markdown, \
                             sarif, csv) can still be written",
                            problems.len()
                        ),
                    ));
                }
                let annotated = ingest::annotate(&document, &render_options.timestamp);
                if let Some(schema) = validate::detect(&annotated) {
                    validate::require_valid(
                        &annotated,
                        schema,
                        "the document with the findings added",
                    )?;
                }
                output::json_bytes(&annotated)
            }
            Format::Spdx301 => {
                // Keep the original cryptographic fields only from a document
                // checked against its schema. Never echo a rejected value.
                if !problems.is_empty() {
                    return Err(Error::invalid(
                        &name,
                        "the input must meet its CycloneDX schema to retain its fields in SPDX 3",
                    ));
                }
                output::spdx3::render(&document.inventory, &render_options, Some(&document))
            }
            other => output::render(&document.inventory, other, &render_options),
        }
    };
    let main_bytes = render(main_format)?;
    let extra_bytes = outputs.formats().map(render).collect::<Result<Vec<_>>>()?;
    outputs.deliver(&main_bytes, &extra_bytes, args.quiet)?;
    if !args.quiet {
        say_left_out(&name, document.secrets_left_out);
        let name = crate::error::terminal(&name);
        if !problems.is_empty() {
            eprintln!(
                "note: {name} does not meet its CycloneDX schema ({} problems); it was read as far as it could be",
                problems.len()
            );
        }
        let written_back = std::iter::once(main_format)
            .chain(outputs.formats())
            .any(|format| matches!(format, Format::CycloneDx | Format::CycloneDx16));
        if written_back && document.json.get("signature").is_some() {
            eprintln!(
                "note: {name} is signed. Its signature was left out of the document with the \
                 findings, because it does not hold for a changed document"
            );
        }
        if !outputs.to_standard_output() {
            let unknown = if document.not_recognised.is_empty() {
                String::new()
            } else {
                format!(
                    "; {} algorithm names are not known to this tool",
                    document.not_recognised.len()
                )
            };
            let scan = &document.inventory.scan;
            let limits: String = scan
                .limits_hit
                .iter()
                .map(|limit| {
                    let words = crate::output::limit_words(limit, scan);
                    format!("; limit reached: {limit}{words}")
                })
                .collect();
            eprintln!(
                "{} cryptographic assets read from {name}, {} of them written by other tools; {} findings{unknown}{limits}",
                document.assets,
                document.of_other_tools,
                document.inventory.findings.len()
            );
        }
    }
    if let Some(level) = threshold {
        if document
            .inventory
            .findings
            .iter()
            .any(|f| f.severity >= level)
        {
            return Ok(exit::FINDINGS);
        }
    }
    Ok(exit::OK)
}
