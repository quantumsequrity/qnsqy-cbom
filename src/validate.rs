//! Validation against the official JSON schemas.
//!
//! The schemas are vendored in `schemas/` (with their SHA-256 in
//! `schemas/MANIFEST.sha256`; `scripts/update-schemas.sh` holds where each
//! comes from) and compiled into the program. Nothing is fetched: a reference to a schema that is not vendored
//! is an error.
//!
//! One point needs care. The CycloneDX cryptography registry, which the 1.7
//! schema refers to for `algorithmFamily` and `ellipticCurve`, is a living
//! file, and its published copies differ. When this tool checks a document it
//! accepts a value that any vendored copy of the registry accepts, so that a
//! document valid for its producer is not called invalid here. (When this
//! tool writes a document it uses only values that every copy accepts.)

use crate::error::{Error, Result};
use serde_json::Value;
use std::collections::BTreeSet;

const BOM_1_7: &str = include_str!("../schemas/bom-1.7.schema.json");
const BOM_1_6: &str = include_str!("../schemas/bom-1.6.schema.json");
const BOM_1_5: &str = include_str!("../schemas/bom-1.5.schema.json");
const BOM_1_4: &str = include_str!("../schemas/bom-1.4.schema.json");
const CDX_SPDX: &str = include_str!("../schemas/spdx.schema.json");
const CDX_JSF: &str = include_str!("../schemas/jsf-0.82.schema.json");
const CRYPTO_DEFS_LIVE: &str = include_str!("../schemas/cryptography-defs.schema.json");
const CRYPTO_DEFS_TAG: &str = include_str!("../schemas/cryptography-defs.tag-1.7.schema.json");
const SPDX_2_3: &str = include_str!("../schemas/spdx-2.3.schema.json");
const SPDX_3_0_1: &str = include_str!("../schemas/spdx-3.0.1.schema.json");
const SARIF_2_1_0: &str = include_str!("../schemas/sarif-2.1.0.schema.json");

/// The most errors listed for one document.
const MAX_ERRORS: usize = 200;

/// A schema this tool can check a document against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Schema {
    /// CycloneDX 1.4
    CycloneDx14,
    /// CycloneDX 1.5
    CycloneDx15,
    /// CycloneDX 1.6
    CycloneDx16,
    /// CycloneDX 1.7
    CycloneDx17,
    /// SPDX 2.3 (also used for SPDX 2.2 documents)
    Spdx23,
    /// SPDX 3.0.1
    Spdx301,
    /// SARIF 2.1.0
    Sarif210,
}

impl Schema {
    /// A name for messages.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::CycloneDx14 => "CycloneDX 1.4",
            Self::CycloneDx15 => "CycloneDX 1.5",
            Self::CycloneDx16 => "CycloneDX 1.6",
            Self::CycloneDx17 => "CycloneDX 1.7",
            Self::Spdx23 => "SPDX 2.3",
            Self::Spdx301 => "SPDX 3.0.1",
            Self::Sarif210 => "SARIF 2.1.0",
        }
    }

    /// The schema for a name given on the command line.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().replace(['_', ' '], "-").as_str() {
            "cyclonedx-1.4" | "cdx-1.4" => Some(Self::CycloneDx14),
            "cyclonedx-1.5" | "cdx-1.5" => Some(Self::CycloneDx15),
            "cyclonedx-1.6" | "cdx-1.6" => Some(Self::CycloneDx16),
            "cyclonedx-1.7" | "cdx-1.7" | "cyclonedx" => Some(Self::CycloneDx17),
            "spdx-2.3" | "spdx-2.2" | "spdx-2" => Some(Self::Spdx23),
            "spdx-3.0.1" | "spdx-3.0" | "spdx-3" => Some(Self::Spdx301),
            "sarif-2.1.0" | "sarif" => Some(Self::Sarif210),
            _ => None,
        }
    }

    fn text(self) -> &'static str {
        match self {
            Self::CycloneDx14 => BOM_1_4,
            Self::CycloneDx15 => BOM_1_5,
            Self::CycloneDx16 => BOM_1_6,
            Self::CycloneDx17 => BOM_1_7,
            Self::Spdx23 => SPDX_2_3,
            Self::Spdx301 => SPDX_3_0_1,
            Self::Sarif210 => SARIF_2_1_0,
        }
    }
}

/// What kind of document this is, from its own first fields. `None` when it
/// is none of the formats this tool knows, or a version it has no schema
/// for.
#[must_use]
pub fn detect(doc: &Value) -> Option<Schema> {
    if doc.get("bomFormat").and_then(Value::as_str) == Some("CycloneDX") {
        return match doc.get("specVersion").and_then(Value::as_str)? {
            "1.4" => Some(Schema::CycloneDx14),
            "1.5" => Some(Schema::CycloneDx15),
            "1.6" => Some(Schema::CycloneDx16),
            "1.7" => Some(Schema::CycloneDx17),
            _ => None,
        };
    }
    if let Some(version) = doc.get("spdxVersion").and_then(Value::as_str) {
        return match version {
            "SPDX-2.2" | "SPDX-2.3" => Some(Schema::Spdx23),
            _ => None,
        };
    }
    if doc.get("@context").is_some() && doc.get("@graph").is_some() {
        let context = doc
            .get("@context")
            .map(Value::to_string)
            .unwrap_or_default();
        if context.contains("spdx.org/rdf/3.0") {
            return Some(Schema::Spdx301);
        }
    }
    if doc.get("runs").is_some() && doc.get("version").and_then(Value::as_str) == Some("2.1.0") {
        return Some(Schema::Sarif210);
    }
    None
}

fn parse_schema(text: &str, what: &str) -> Result<Value> {
    serde_json::from_str(text)
        .map_err(|e| Error::Internal(format!("the vendored schema {what} is not valid JSON: {e}")))
}

/// The cryptography registry schema that accepts what any vendored copy
/// accepts.
fn merged_registry() -> Result<Value> {
    let mut merged = parse_schema(CRYPTO_DEFS_LIVE, "cryptography-defs")?;
    let tag = parse_schema(CRYPTO_DEFS_TAG, "cryptography-defs (1.7 tag)")?;
    for definition in ["algorithmFamiliesEnum", "ellipticCurvesEnum"] {
        let extra: Vec<Value> = tag
            .pointer(&format!("/definitions/{definition}/enum"))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if let Some(list) = merged
            .pointer_mut(&format!("/definitions/{definition}/enum"))
            .and_then(Value::as_array_mut)
        {
            for value in extra {
                if !list.contains(&value) {
                    list.push(value);
                }
            }
        }
    }
    Ok(merged)
}

/// Check a document against a schema. Returns the errors, each with the
/// place in the document; an empty list means the document is valid.
///
/// # Errors
///
/// Only when a vendored schema itself cannot be used, which is a defect of
/// this tool.
pub fn errors(doc: &Value, schema: Schema) -> Result<Vec<String>> {
    check(doc, schema, false)
}

/// Like [`errors`], and no message repeats a value of the document: it says
/// `value` in its place. For a reader who is told what is wrong with a
/// document, and not what stands in it.
///
/// # Errors
///
/// As for [`errors`].
pub fn errors_without_values(doc: &Value, schema: Schema) -> Result<Vec<String>> {
    check(doc, schema, true)
}

fn check(doc: &Value, schema: Schema, without_values: bool) -> Result<Vec<String>> {
    let schema_json = parse_schema(schema.text(), schema.name())?;
    let internal = |e: String| Error::Internal(format!("{}: {e}", schema.name()));
    let mut builder = jsonschema::Registry::new();
    if matches!(
        schema,
        Schema::CycloneDx14 | Schema::CycloneDx15 | Schema::CycloneDx16 | Schema::CycloneDx17
    ) {
        builder = builder
            .add(
                "http://cyclonedx.org/schema/spdx.schema.json",
                parse_schema(CDX_SPDX, "spdx.schema.json")?,
            )
            .map_err(|e| internal(e.to_string()))?
            .add(
                "http://cyclonedx.org/schema/jsf-0.82.schema.json",
                parse_schema(CDX_JSF, "jsf-0.82.schema.json")?,
            )
            .map_err(|e| internal(e.to_string()))?
            .add(
                "http://cyclonedx.org/schema/cryptography-defs.schema.json",
                merged_registry()?,
            )
            .map_err(|e| internal(e.to_string()))?;
    }
    let registry = builder.prepare().map_err(|e| internal(e.to_string()))?;
    let validator = jsonschema::options()
        .with_registry(&registry)
        .should_validate_formats(true)
        // The schema library leaves this format unchecked without a further
        // library.
        .with_format("idn-email", may_be_an_email)
        .build(&schema_json)
        .map_err(|e| internal(e.to_string()))?;
    let mut out = Vec::new();
    for error in validator.iter_errors(doc) {
        if out.len() >= MAX_ERRORS {
            out.push(format!(
                "... more than {MAX_ERRORS} errors; the rest are not listed"
            ));
            break;
        }
        let place = error.instance_path().to_string();
        let mut message = if without_values || may_tell_a_secret(&error) {
            error.masked().to_string()
        } else {
            error.to_string()
        };
        if message.len() > 400 {
            let mut cut = 400;
            while !message.is_char_boundary(cut) && cut > 0 {
                cut -= 1;
            }
            message.truncate(cut);
            message.push_str(" ...");
        }
        let place = if place.is_empty() {
            "(document)".to_string()
        } else {
            place
        };
        out.push(match format_of(&error) {
            Some(format) => format!("{place}: {message}{FORMAT_ONLY}{format})"),
            None => format!("{place}: {message}"),
        });
    }
    Ok(out)
}

/// Whether a message about this value would repeat a secret: an address with a
/// password or a token in it. The value of a property is not repeated, because
/// its name stands beside it, and neither is a part of the document with
/// several members.
fn may_tell_a_secret(error: &jsonschema::ValidationError<'_>) -> bool {
    match error.instance().as_ref() {
        Value::Object(_) | Value::Array(_) => true,
        Value::String(text) if crate::handed_on::has_a_secret(text) => true,
        _ => error.instance_path().to_string().ends_with("/value"),
    }
}

/// What stands behind an error that is only about how a value is written, and
/// not about the structure of the document, before the name of the format.
pub const FORMAT_ONLY: &str = " (format only: the value is not written as ";

/// The format that a value misses, when that is all that is wrong with it.
fn format_of(error: &jsonschema::ValidationError<'_>) -> Option<String> {
    use jsonschema::error::ValidationErrorKind as Kind;
    match error.kind() {
        Kind::Format { format } => Some(format.clone()),
        Kind::AnyOf { context } | Kind::OneOfNotValid { context } => {
            context.iter().find_map(|branch| {
                let formats: Option<Vec<String>> = branch.iter().map(format_of).collect();
                formats.and_then(|list| list.into_iter().next())
            })
        }
        _ => None,
    }
}

/// Whether a text can be an e-mail address: something, an `@`, and a domain
/// without white space.
fn may_be_an_email(text: &str) -> bool {
    text.rsplit_once('@').is_some_and(|(local, domain)| {
        let plain = |part: &str| !part.is_empty() && !part.contains(char::is_whitespace);
        plain(domain) && (plain(local) || (local.len() > 2 && local.starts_with('"')))
    })
}

/// The most links to nothing that are listed.
const MAX_MISSING: usize = 20;

/// The links among the entries of a CycloneDX document that point at an
/// identifier (`bom-ref`) that is nowhere in it, with their places, at most
/// [`MAX_MISSING`] of them, and how many there are. A link into another
/// document (`urn:cdx:`) is not judged.
#[must_use]
pub fn missing_targets(doc: &Value) -> (Vec<String>, usize) {
    /// The members whose texts are links.
    const LINKS: &[&str] = &[
        "algorithmRef",
        "signatureAlgorithmRef",
        "subjectPublicKeyRef",
        "cryptoRefArray",
        "dependsOn",
        "provides",
    ];
    fn walk<'a>(value: &'a Value, depth: usize, see: &mut dyn FnMut(&'a str, &'a Value)) {
        if depth > 2 * MAX_NESTING {
            return;
        }
        match value {
            Value::Object(members) => {
                for (name, member) in members {
                    see(name, member);
                    walk(member, depth + 1, see);
                }
            }
            Value::Array(items) => {
                for item in items {
                    walk(item, depth + 1, see);
                }
            }
            _ => {}
        }
    }
    let mut given = BTreeSet::new();
    walk(doc, 0, &mut |name, member| {
        if name == "bom-ref" {
            given.extend(member.as_str());
        }
    });
    let mut missing: Vec<String> = Vec::new();
    let mut count = 0usize;
    let mut check = |name: &str, target: Option<&str>| {
        if let Some(target) = target {
            if !given.contains(target) && !target.starts_with("urn:cdx:") {
                count += 1;
                if missing.len() < MAX_MISSING {
                    let shown: String = target.chars().take(120).collect();
                    missing.push(format!("{name} {shown:?}"));
                }
            }
        }
    };
    walk(doc, 0, &mut |name, member| match name {
        "dependencies" => {
            for entry in member.as_array().into_iter().flatten() {
                check("dependencies/ref", entry.get("ref").and_then(Value::as_str));
            }
        }
        "affects" => {
            for entry in member.as_array().into_iter().flatten() {
                check("affects/ref", entry.get("ref").and_then(Value::as_str));
            }
        }
        // In 1.6 lists of links, in 1.7 lists of entries with a link each.
        "ikev2TransformTypes" => {
            for (kind, list) in member.as_object().into_iter().flatten() {
                for entry in list.as_array().into_iter().flatten() {
                    let target = entry.as_str().or_else(|| entry.get("algorithm")?.as_str());
                    check(&format!("{name}/{kind}"), target);
                }
            }
        }
        "relatedCryptographicAssets" => {
            for entry in member.as_array().into_iter().flatten() {
                check(name, entry.get("ref").and_then(Value::as_str));
            }
        }
        "cipherSuites" => {
            for suite in member.as_array().into_iter().flatten() {
                let algorithms = suite.get("algorithms").and_then(Value::as_array);
                for target in algorithms.into_iter().flatten() {
                    check("cipherSuites/algorithms", target.as_str());
                }
            }
        }
        _ if LINKS.contains(&name) => match member {
            Value::Array(targets) => {
                for target in targets {
                    check(name, target.as_str());
                }
            }
            target => check(name, target.as_str()),
        },
        _ => {}
    });
    (missing, count)
}

/// How deep components may lie in components when identifiers are compared.
const MAX_NESTING: usize = 64;
/// The most repeated identifiers that are listed.
const MAX_REPEATED: usize = 20;

/// The identifiers (`bom-ref`) that more than one component or service of a
/// CycloneDX document carries, in order, at most [`MAX_REPEATED`] of them.
///
/// CycloneDX requires every `bom-ref` to be unique in its document. The
/// JSON schema cannot state that, so a document can meet the schema and
/// still name two components with one identifier; whoever follows a
/// reference then cannot know which one is meant.
#[must_use]
pub fn repeated_refs(doc: &Value) -> Vec<String> {
    repeated(doc, None, MAX_REPEATED)
}

/// The identifiers (`SPDXID`) that more than one element of an SPDX 2 document
/// carries, in order, at most [`MAX_REPEATED`] of them (SPDX 2.3, clause 7.2:
/// the identifier of a package is unique in its document; 8.2 and 9.1 say the
/// same of files and snippets).
#[must_use]
pub fn repeated_spdx_ids(doc: &Value) -> Vec<String> {
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut twice: BTreeSet<&str> = BTreeSet::new();
    let of_lists = ["packages", "files", "snippets"]
        .into_iter()
        .filter_map(|list| doc.get(list).and_then(Value::as_array))
        .flatten();
    for element in std::iter::once(doc).chain(of_lists) {
        if let Some(id) = element.get("SPDXID").and_then(Value::as_str) {
            if !seen.insert(id) {
                twice.insert(id);
            }
        }
    }
    twice
        .into_iter()
        .take(MAX_REPEATED)
        .map(str::to_string)
        .collect()
}

/// The first repeated identifier (see [`repeated_refs`]) that is one of these.
#[must_use]
pub fn repeated_refs_of(doc: &Value, wanted: &BTreeSet<&str>) -> Option<String> {
    repeated(doc, Some(wanted), 1).into_iter().next()
}

fn repeated(doc: &Value, wanted: Option<&BTreeSet<&str>>, most: usize) -> Vec<String> {
    fn walk<'a>(list: Option<&'a Value>, inside: &str, depth: usize, see: &mut dyn FnMut(&'a str)) {
        if depth > MAX_NESTING {
            return;
        }
        for item in list.and_then(Value::as_array).into_iter().flatten() {
            if let Some(reference) = item.get("bom-ref").and_then(Value::as_str) {
                see(reference);
            }
            walk(item.get(inside), inside, depth.saturating_add(1), see);
        }
    }
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut repeated: BTreeSet<&str> = BTreeSet::new();
    let mut see = |reference| {
        if !seen.insert(reference)
            && repeated.len() < most
            && wanted.is_none_or(|wanted| wanted.contains(reference))
        {
            repeated.insert(reference);
        }
    };
    if let Some(main) = doc.pointer("/metadata/component") {
        if let Some(reference) = main.get("bom-ref").and_then(Value::as_str) {
            see(reference);
        }
        walk(main.get("components"), "components", 0, &mut see);
    }
    walk(doc.get("components"), "components", 0, &mut see);
    walk(doc.get("services"), "services", 0, &mut see);
    repeated.into_iter().map(str::to_string).collect()
}

/// Check a document and return an error when it does not meet its schema.
///
/// # Errors
///
/// [`Error::Validation`] with every problem found.
pub fn require_valid(doc: &Value, schema: Schema, what: &str) -> Result<()> {
    let problems = errors(doc, schema)?;
    if problems.is_empty() {
        Ok(())
    } else {
        Err(Error::Validation {
            what: format!("{what} ({})", schema.name()),
            errors: problems,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn minimal(version: &str) -> Value {
        json!({ "bomFormat": "CycloneDX", "specVersion": version, "version": 1 })
    }

    #[test]
    fn every_vendored_schema_compiles_and_accepts_a_minimal_document() {
        for (schema, version) in [
            (Schema::CycloneDx14, "1.4"),
            (Schema::CycloneDx15, "1.5"),
            (Schema::CycloneDx16, "1.6"),
            (Schema::CycloneDx17, "1.7"),
        ] {
            let problems = errors(&minimal(version), schema).unwrap();
            assert!(problems.is_empty(), "{}: {problems:?}", schema.name());
        }
        let sarif = json!({ "version": "2.1.0", "runs": [] });
        assert!(errors(&sarif, Schema::Sarif210).unwrap().is_empty());
    }

    #[test]
    fn a_document_that_breaks_the_schema_is_reported_with_the_place() {
        let mut doc = minimal("1.7");
        doc["components"] = json!([{ "type": "not-a-type", "name": "x" }]);
        let problems = errors(&doc, Schema::CycloneDx17).unwrap();
        assert!(!problems.is_empty());
        assert!(
            problems.iter().any(|p| p.starts_with("/components/0")),
            "{problems:?}"
        );
        let err = require_valid(&doc, Schema::CycloneDx17, "test").unwrap_err();
        assert_eq!(err.exit_code(), crate::error::exit::INVALID);
    }

    #[test]
    fn the_document_component_and_nested_components_share_a_reference_space() {
        let mut doc = minimal("1.7");
        doc["metadata"] = json!({"component":{"bom-ref":"a","components":[{"bom-ref":"b"}]}});
        doc["components"] = json!([{"bom-ref":"a"},{"bom-ref":"b"}]);
        assert_eq!(repeated_refs(&doc), vec!["a", "b"]);
    }

    #[test]
    fn identifiers_on_two_components_are_found_also_inside_other_components() {
        let mut doc = minimal("1.6");
        doc["components"] = json!([
            { "type": "library", "name": "a", "bom-ref": "one" },
            { "type": "library", "name": "b", "bom-ref": "two",
              "components": [ { "type": "library", "name": "c", "bom-ref": "one" } ] },
            { "type": "library", "name": "d" },
            { "type": "library", "name": "e" }
        ]);
        doc["services"] = json!([ { "name": "s", "bom-ref": "two" } ]);
        // The schema has no way to say it.
        assert!(errors(&doc, Schema::CycloneDx16).unwrap().is_empty());
        assert_eq!(
            repeated_refs(&doc),
            vec!["one".to_string(), "two".to_string()]
        );
        doc["components"][1]["components"][0]["bom-ref"] = json!("three");
        doc["services"][0]["bom-ref"] = json!("four");
        assert!(repeated_refs(&doc).is_empty());
        assert!(repeated_refs(&minimal("1.7")).is_empty());
    }

    #[test]
    fn an_unknown_field_is_an_error() {
        let mut doc = minimal("1.7");
        doc["notAField"] = json!(1);
        assert!(!errors(&doc, Schema::CycloneDx17).unwrap().is_empty());
    }

    fn with_family(family: &str) -> Value {
        let mut doc = minimal("1.7");
        doc["components"] = json!([{
            "type": "cryptographic-asset",
            "name": "x",
            "cryptoProperties": {
                "assetType": "algorithm",
                "algorithmProperties": { "primitive": "hash", "algorithmFamily": family }
            }
        }]);
        doc
    }

    #[test]
    fn a_family_of_either_registry_copy_is_accepted_and_an_invented_one_is_not() {
        // In both copies.
        assert!(errors(&with_family("SHA-2"), Schema::CycloneDx17)
            .unwrap()
            .is_empty());
        // Only in the newer copy.
        assert!(errors(&with_family("scrypt"), Schema::CycloneDx17)
            .unwrap()
            .is_empty());
        // Only in the 1.7 tag copy.
        assert!(errors(&with_family("KMAC"), Schema::CycloneDx17)
            .unwrap()
            .is_empty());
        // In neither.
        assert!(!errors(&with_family("NotAFamily"), Schema::CycloneDx17)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn an_error_does_not_repeat_a_secret_of_the_document() {
        let told = |component: Value| {
            let doc = json!({
                "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                "components": [component]
            });
            errors(&doc, Schema::CycloneDx16).unwrap().join("\n")
        };
        let address = |url: &str| {
            json!({ "type": "library", "name": "a",
                "externalReferences": [{ "type": "other", "url": url }] })
        };
        let text = told(address("my link ?token=FILLER-1"));
        assert!(text.starts_with("/components/0/externalReferences/0/url: "));
        assert!(!text.contains("FILLER"), "{text}");
        let text = told(address("https://u:FILLER-1@h/a b"));
        assert!(!text.is_empty() && !text.contains("FILLER"), "{text}");
        let text = told(json!({ "type": "library", "name": "a",
            "properties": [{ "name": "password", "value": 47114711 }] }));
        assert!(!text.is_empty() && !text.contains("4711"), "{text}");
        // What holds none is told as before.
        let text = told(address("my link"));
        assert!(text.contains("\"my link\""), "{text}");
    }

    #[test]
    fn a_bad_timestamp_is_an_error() {
        let mut doc = minimal("1.7");
        doc["metadata"] = json!({ "timestamp": "yesterday" });
        assert!(!errors(&doc, Schema::CycloneDx17).unwrap().is_empty());
        doc["metadata"] = json!({ "timestamp": "2026-11-28T12:00:00Z" });
        assert!(errors(&doc, Schema::CycloneDx17).unwrap().is_empty());
    }

    #[test]
    fn documents_are_recognised_by_their_own_fields() {
        assert_eq!(detect(&minimal("1.6")), Some(Schema::CycloneDx16));
        assert_eq!(detect(&minimal("1.7")), Some(Schema::CycloneDx17));
        assert_eq!(detect(&minimal("9.9")), None);
        assert_eq!(
            detect(&json!({ "spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT" })),
            Some(Schema::Spdx23)
        );
        assert_eq!(
            detect(
                &json!({ "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": [] })
            ),
            Some(Schema::Spdx301)
        );
        assert_eq!(
            detect(&json!({ "version": "2.1.0", "runs": [] })),
            Some(Schema::Sarif210)
        );
        assert_eq!(detect(&json!({ "hello": 1 })), None);
    }

    #[test]
    fn schema_names_from_the_command_line() {
        assert_eq!(
            Schema::from_name("cyclonedx-1.7"),
            Some(Schema::CycloneDx17)
        );
        assert_eq!(
            Schema::from_name("CycloneDX 1.6"),
            Some(Schema::CycloneDx16)
        );
        assert_eq!(Schema::from_name("spdx-2.3"), Some(Schema::Spdx23));
        assert_eq!(Schema::from_name("sarif"), Some(Schema::Sarif210));
        assert_eq!(Schema::from_name("nope"), None);
    }

    #[test]
    fn an_error_of_a_format_is_told_apart_from_one_of_the_structure() {
        let document = |url: &str, kind: &str, email: &str| {
            serde_json::json!({
                "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                "metadata": {"authors": [{"name": "x", "email": email}]},
                "components": [{
                    "type": "cryptographic-asset", "name": "AES",
                    "cryptoProperties": {"assetType": kind},
                    "externalReferences": [{"type": "website", "url": url}]
                }]
            })
        };
        let of = |url: &str, kind: &str, email: &str| {
            errors(&document(url, kind, email), Schema::CycloneDx16).unwrap()
        };
        let good = "https://example.com/a";
        assert!(of(good, "algorithm", "a@example.com").is_empty());
        let found = of("https://{hostname}/a", "algorithm", "a@example.com");
        assert_eq!(found.len(), 1);
        assert!(
            found[0].ends_with(&format!("{FORMAT_ONLY}iri-reference)")),
            "{found:?}"
        );
        let found = of(good, "not-a-type", "a@example.com");
        assert_eq!(found.len(), 1);
        assert!(!found[0].contains(FORMAT_ONLY), "{found:?}");
        let found = of(good, "algorithm", "not an email");
        assert_eq!(found.len(), 1);
        assert!(
            found[0].ends_with(&format!("{FORMAT_ONLY}idn-email)")),
            "{found:?}"
        );
        for text in ["a@b", "\u{e9}@\u{e9}.example", "\"a b\"@c.example"] {
            assert!(may_be_an_email(text), "{text}");
        }
        for text in ["", "a", "@", "a@", "@b", "a b@c", "a@b c"] {
            assert!(!may_be_an_email(text), "{text}");
        }
    }

    #[test]
    fn identifiers_on_two_elements_of_an_spdx_document_are_found() {
        let doc = serde_json::json!({
            "SPDXID": "SPDXRef-DOCUMENT",
            "packages": [{"SPDXID": "SPDXRef-a"}, {"SPDXID": "SPDXRef-b"}],
            "files": [{"SPDXID": "SPDXRef-a"}, {"SPDXID": "SPDXRef-a"}],
            "snippets": [{"SPDXID": "SPDXRef-c"}, {"SPDXID": "SPDXRef-DOCUMENT"}],
            "relationships": [{"spdxElementId": "SPDXRef-b", "relatedSpdxElement": "SPDXRef-c"}]
        });
        assert_eq!(repeated_spdx_ids(&doc), ["SPDXRef-DOCUMENT", "SPDXRef-a"]);
        let doc = serde_json::json!({
            "SPDXID": "SPDXRef-DOCUMENT",
            "packages": [{"SPDXID": "SPDXRef-a"}, {"SPDXID": "SPDXRef-A"}, {"name": "none"}]
        });
        assert!(repeated_spdx_ids(&doc).is_empty());
    }

    #[test]
    fn links_of_findings_and_of_ikev2_transforms_that_point_at_nothing_are_listed() {
        for transforms in [
            // As version 1.6 writes them, and as version 1.7 does.
            serde_json::json!(["alg", "gone"]),
            serde_json::json!([{"algorithm": "alg", "keyLength": 256}, {"algorithm": "gone"}]),
        ] {
            let doc = serde_json::json!({
                "components": [
                    {"type": "cryptographic-asset", "bom-ref": "alg", "name": "AES"},
                    {"type": "cryptographic-asset", "bom-ref": "ike", "name": "IKE",
                     "cryptoProperties": {"protocolProperties": {
                        "type": "ike",
                        "ikev2TransformTypes": {"encr": transforms, "esn": true}}}}],
                "vulnerabilities": [{"affects": [{"ref": "alg"}, {"ref": "lost"}]}]
            });
            let (mut missing, count) = missing_targets(&doc);
            missing.sort();
            assert_eq!(
                missing,
                ["affects/ref \"lost\"", "ikev2TransformTypes/encr \"gone\""]
            );
            assert_eq!(count, 2);
        }
    }

    #[test]
    fn links_that_point_at_nothing_are_listed() {
        let doc = serde_json::json!({
            "bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
            "metadata": {"component": {"type": "application", "bom-ref": "app", "name": "a"}},
            "components": [
                {"type": "library", "bom-ref": "lib", "name": "l", "components": [
                    {"type": "cryptographic-asset", "bom-ref": "alg", "name": "RSA"}]},
                {"type": "cryptographic-asset", "bom-ref": "key", "name": "k", "cryptoProperties": {
                    "relatedCryptoMaterialProperties": {
                        "algorithmRef": "ALG", "securedBy": {"algorithmRef": "alg"},
                        "relatedCryptographicAssets": [{"type": "publicKey", "ref": "gone"}]}}},
                {"type": "cryptographic-asset", "bom-ref": "cert", "name": "c", "cryptoProperties": {
                    "certificateProperties": {
                        "signatureAlgorithmRef": "alg", "subjectPublicKeyRef": "nowhere"}}},
                {"type": "cryptographic-asset", "bom-ref": "tls", "name": "t", "cryptoProperties": {
                    "protocolProperties": {
                        "cipherSuites": [{"name": "x", "algorithms": ["alg", "none"]}],
                        "cryptoRefArray": ["key", "lost"]}}}
            ],
            "dependencies": [
                {"ref": "app", "dependsOn": ["lib", "ghost", "urn:cdx:1/1#x"]},
                {"ref": "alien", "provides": ["alg"]}
            ]
        });
        let (missing, count) = missing_targets(&doc);
        let mut missing = missing;
        missing.sort();
        assert_eq!(
            missing,
            [
                "algorithmRef \"ALG\"",
                "cipherSuites/algorithms \"none\"",
                "cryptoRefArray \"lost\"",
                "dependencies/ref \"alien\"",
                "dependsOn \"ghost\"",
                "relatedCryptographicAssets \"gone\"",
                "subjectPublicKeyRef \"nowhere\"",
            ]
        );
        assert_eq!(count, 7);
        let many: Vec<String> = (0..50).map(|n| format!("x{n}")).collect();
        let doc = serde_json::json!({"dependencies": [{"ref": "a", "dependsOn": many}]});
        let (missing, count) = missing_targets(&doc);
        assert_eq!((missing.len(), count), (MAX_MISSING, 51));
    }
}
