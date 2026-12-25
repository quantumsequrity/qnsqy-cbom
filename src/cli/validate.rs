//! The `validate` command.

use super::{out, ValidateArgs, MAX_DOCUMENT_BYTES};
use crate::error::{exit, Error, Result};
use crate::fsio;
use crate::validate::{
    detect, errors, missing_targets, repeated_refs, repeated_spdx_ids, Schema, FORMAT_ONLY,
};

/// Run `validate`.
pub fn run(args: &ValidateArgs) -> Result<u8> {
    let bytes = fsio::read_document(&args.file, MAX_DOCUMENT_BYTES)?;
    let doc: serde_json::Value = serde_json::from_slice(&bytes).map_err(|e| {
        Error::invalid(
            args.file.display().to_string(),
            format!("not valid JSON: {e}"),
        )
    })?;
    let schema = match &args.schema {
        Some(name) => Schema::from_name(name).ok_or_else(|| {
            Error::Usage(format!(
                "unknown schema {name:?}; use cyclonedx-1.4, cyclonedx-1.5, cyclonedx-1.6, \
                 cyclonedx-1.7, spdx-2.3, spdx-3.0.1 or sarif-2.1.0"
            ))
        })?,
        None => detect(&doc).ok_or_else(|| {
            Error::invalid(
                args.file.display().to_string(),
                "not a document this tool has a schema for (CycloneDX 1.4 to 1.7, SPDX 2.2, \
                 2.3 or 3.0, SARIF 2.1.0); name one with --schema",
            )
        })?,
    };
    let mut problems = errors(&doc, schema)?;
    let cyclonedx = matches!(
        schema,
        Schema::CycloneDx14 | Schema::CycloneDx15 | Schema::CycloneDx16 | Schema::CycloneDx17
    );
    if cyclonedx {
        // What the specification requires and its schema cannot state.
        for reference in repeated_refs(&doc) {
            problems.push(format!(
                "(document): the identifier {reference:?} (bom-ref) is on more than one component \
                 or service; CycloneDX requires every bom-ref to be unique in a document"
            ));
        }
    }
    let spdx_2 = schema == Schema::Spdx23;
    if spdx_2 {
        for id in repeated_spdx_ids(&doc) {
            problems.push(format!(
                "(document): the identifier {id:?} (SPDXID) is on more than one element; SPDX \
                 requires every SPDXID to be unique in a document"
            ));
        }
    }
    if problems.is_empty() {
        out(&format!(
            "{}: valid {} (checked offline against the vendored official schema{})",
            crate::error::terminal(&args.file.display().to_string()),
            schema.name(),
            if cyclonedx {
                "; no identifier is on two components or services"
            } else {
                ""
            }
        ));
        if cyclonedx {
            // The schema cannot state it, and the document still meets it: a
            // link that points at nothing is said.
            let (missing, count) = missing_targets(&doc);
            if count > 0 {
                out(&format!(
                    "  {count} link{} at no entry of this document:",
                    if count == 1 { " points" } else { "s point" }
                ));
                for link in &missing {
                    out(&format!("    {}", crate::error::terminal(link)));
                }
                if count > missing.len() {
                    out(&format!("    ... and {} more", count - missing.len()));
                }
            }
        }
        if args.empty_fields {
            empty_fields(&doc, cyclonedx)?;
        }
        Ok(exit::OK)
    } else {
        let formats = problems.iter().filter(|p| p.contains(FORMAT_ONLY)).count();
        out(&format!(
            "{}: NOT valid {}: {} error{}{}",
            crate::error::terminal(&args.file.display().to_string()),
            schema.name(),
            problems.len(),
            if problems.len() == 1 { "" } else { "s" },
            match formats {
                0 => String::new(),
                n if n == problems.len() =>
                    ", only in how a value is written: the structure is valid".to_string(),
                n => format!(", {n} of them only in how a value is written"),
            }
        ));
        for problem in &problems {
            out(&format!("  {}", crate::error::terminal(problem)));
        }
        if args.empty_fields {
            empty_fields(&doc, cyclonedx)?;
        }
        Ok(exit::INVALID)
    }
}

/// Print which fields of a CBOM are empty.
fn empty_fields(doc: &serde_json::Value, cyclonedx: bool) -> Result<()> {
    if !cyclonedx {
        return Err(Error::Usage(
            "--empty-fields reads a CycloneDX document: other formats have no fields for \
             cryptographic assets"
                .to_string(),
        ));
    }
    out(crate::fields::text(doc).trim_end());
    Ok(())
}
