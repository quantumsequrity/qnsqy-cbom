//! SPDX 3.0.1 JSON-LD. Build the graph from the same components and
//! dependency edges as CycloneDX. The extension keeps the cryptographic
//! fields together, including their references into the original inventory.

use super::parts::{self, CryptoParts};
use super::{crypto_parts, json_bytes, serial, RenderOptions, SpecVersion};
use crate::about::Author;
use crate::error::{Error, Result};
use crate::ingest;
use crate::model::Inventory;
use crate::parse::sha256_hex;
use serde_json::{json, Map, Value};

const CONTEXT: &str = "https://spdx.org/rdf/3.0.1/spdx-context.jsonld";
const CREATION: &str = "_:creation";
const WHOLE_CERTIFICATE: &str = "qnsqy-cbom:x509.sha256";
const VALUE_LEFT_OUT: &str = "qnsqy-cbom:value.leftOut";
const PROFILES: &[&str] = &["core", "software", "extension", "simpleLicensing"];

type Object = Map<String, Value>;

fn element(kind: &str, id: &str) -> Object {
    Object::from_iter([
        ("type".into(), Value::from(kind)),
        ("spdxId".into(), Value::from(id)),
        ("creationInfo".into(), Value::from(CREATION)),
    ])
}

fn entry(name: &str, value: &str) -> Value {
    json!({
        "type": "extension_CdxPropertyEntry",
        "extension_cdxPropName": name,
        "extension_cdxPropValue": value,
    })
}

// Keep repeated properties (in particular each separate finding) in order.
fn property_entry(p: &Value) -> Option<Value> {
    Some(entry(p.get("name")?.as_str()?, p.get("value")?.as_str()?))
}

fn extend(node: &mut Object, properties: Vec<Value>) {
    let mut extension = Object::new();
    extension.insert("type".into(), "extension_CdxPropertiesExtension".into());
    extension.insert("extension_cdxProperty".into(), Value::Array(properties));
    node.insert(
        "extension".into(),
        Value::Array(vec![Value::Object(extension)]),
    );
}

fn hash(algorithm: &str, value: &str) -> Value {
    json!({"type": "Hash", "algorithm": algorithm, "hashValue": value})
}

fn cdx_hash(value: &Value) -> Option<Value> {
    let name = value.get("alg")?.as_str()?;
    let algorithm = match name {
        "MD5" => "md5",
        "SHA-1" => "sha1",
        "SHA-256" => "sha256",
        "SHA-384" => "sha384",
        "SHA-512" => "sha512",
        "SHA3-256" => "sha3_256",
        "SHA3-384" => "sha3_384",
        "SHA3-512" => "sha3_512",
        "BLAKE2b-256" => "blake2b256",
        "BLAKE2b-384" => "blake2b384",
        "BLAKE2b-512" => "blake2b512",
        "BLAKE3" => "blake3",
        _ => "other",
    };
    let mut digest = hash(algorithm, value.get("content")?.as_str()?);
    if let Some(map) = digest.as_object_mut().filter(|_| algorithm == "other") {
        map.insert("comment".into(), name.into());
    }
    Some(digest)
}

fn hashes(node: &mut Object, source: &Value) {
    let mut hashes: Vec<_> = source
        .get("hashes")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(cdx_hash)
        .collect();
    // The certificate fingerprint in cryptoProperties covers only the
    // signed part. Only the whole-certificate digest verifies the asset.
    let fingerprint = match source
        .pointer("/cryptoProperties/assetType")
        .and_then(Value::as_str)
    {
        Some("certificate") => parts::property(source, WHOLE_CERTIFICATE)
            .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .map(|whole| hash("sha256", whole)),
        Some("related-crypto-material") => source
            .pointer("/cryptoProperties/relatedCryptoMaterialProperties/fingerprint")
            .and_then(cdx_hash),
        _ => None,
    };
    if let Some(fp) = fingerprint.filter(|fp| !hashes.contains(fp)) {
        hashes.push(fp);
    }
    if !hashes.is_empty() {
        node.insert("verifiedUsing".into(), Value::Array(hashes));
    }
}

/// An address of a document as it may be written: without what can hold a
/// password, or the name of another document (`urn:cdx:...`).
fn shown_address(url: &str) -> Option<String> {
    let of_a_document = url.len() <= 1024
        && url.strip_prefix("urn:cdx:").is_some_and(|rest| {
            rest.chars()
                .all(|c| c.is_ascii_alphanumeric() || "-/#.:_%".contains(c))
        });
    if of_a_document {
        return Some(url.to_string());
    }
    crate::about::repository::address(url)
}

/// Write the external references. Returns how many were left out, because
/// their address is none that can be written safely.
fn addresses(node: &mut Object, source: &Value) -> usize {
    let mut addresses = Vec::new();
    let mut left_out = 0;
    for link in source
        .get("externalReferences")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(url) = link
            .get("url")
            .and_then(Value::as_str)
            .and_then(shown_address)
        else {
            left_out += 1;
            continue;
        };
        let kind = match link.get("type").and_then(Value::as_str) {
            Some("vcs") => "vcs",
            Some("website") => "altWebPage",
            Some("documentation") => "documentation",
            Some("distribution") => "altDownloadLocation",
            Some("license") => "license",
            _ => "other",
        };
        addresses.push(json!({"type":"ExternalRef","externalRefType":kind,"locator":[url]}));
    }
    if !addresses.is_empty() {
        node.insert("externalRef".into(), Value::Array(addresses));
    }
    left_out
}

// A license without an acknowledgement does not say it was declared.
// Only a supplied SPDX identifier or expression can be used as an
// expression. In particular a free-form license name is not one.
fn licenses(graph: &mut Vec<Value>, asset: &str, source: &Value, properties: &mut Vec<Value>) {
    for (index, item) in source
        .get("licenses")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
    {
        let license = item.get("license").unwrap_or(item);
        let kind = match license.get("acknowledgement").and_then(Value::as_str) {
            Some("declared") => Some("hasDeclaredLicense"),
            Some("concluded") => Some("hasConcludedLicense"),
            _ => None,
        };
        let expression = license
            .get("id")
            .or_else(|| license.get("expression"))
            .and_then(Value::as_str);
        if let (Some(kind), Some(expression)) = (kind, expression) {
            let id = format!("{asset}-license-{index}");
            let mut value = element("simplelicensing_LicenseExpression", &id);
            value.insert(
                "simplelicensing_licenseExpression".into(),
                expression.into(),
            );
            graph.push(Value::Object(value));
            graph.push(relationship(&format!("{id}-link"), asset, kind, &id));
        } else {
            let name = expression.or_else(|| license.get("name").and_then(Value::as_str));
            if let Some(name) = name {
                properties.push(entry("qnsqy-cbom:license", name));
            }
        }
    }
}

fn asset_id(namespace: &str, reference: &str) -> String {
    format!("{namespace}#asset-{}", sha256_hex(reference.as_bytes()))
}

fn asset(
    graph: &mut Vec<Value>,
    namespace: &str,
    component: &Value,
    original: Option<&Value>,
) -> Result<()> {
    let source = original.unwrap_or(component);
    let reference = parts::bom_ref(component)
        .ok_or_else(|| Error::Internal("an SPDX asset has no component reference".into()))?;
    let kind = component.get("type").and_then(Value::as_str);
    let file = kind == Some("file");
    let asset_id = asset_id(namespace, reference);
    let mut node = element(
        if file {
            "software_File"
        } else {
            "software_Package"
        },
        &asset_id,
    );
    for key in ["name", "description"] {
        if let Some(value) = component.get(key) {
            node.insert(key.into(), value.clone());
        }
    }
    if let Some(version) = source.get("version").filter(|_| !file) {
        node.insert("software_packageVersion".into(), version.clone());
    }
    let purpose = match kind {
        Some("library") => Some("library"),
        Some("operating-system") => Some("operatingSystem"),
        Some("file") => Some("file"),
        _ => None,
    };
    if let Some(purpose) = purpose {
        node.insert("software_primaryPurpose".into(), purpose.into());
    }
    hashes(&mut node, source);
    let addresses_left_out = addresses(&mut node, source);
    let mut properties = vec![entry("qnsqy-cbom:bom-ref", reference)];
    if addresses_left_out > 0 {
        properties.push(entry(
            "qnsqy-cbom:externalReferences.leftOut",
            &addresses_left_out.to_string(),
        ));
    }
    licenses(graph, &asset_id, source, &mut properties);
    if let Some(crypto) = source.get("cryptoProperties") {
        // The value of a key or a password that a document holds is not
        // copied into another one. That it was there is said.
        let mut crypto = crypto.clone();
        let value = crypto
            .pointer_mut("/relatedCryptoMaterialProperties")
            .and_then(Value::as_object_mut)
            .and_then(|material| material.remove("value"));
        properties.push(entry("qnsqy-cbom:cryptoProperties", &crypto.to_string()));
        if value.is_some() || crate::handed_on::is_marked(source) {
            properties.push(entry("qnsqy-cbom:value.leftOut", "true"));
        }
    }
    if let Some(evidence) = component.get("evidence") {
        properties.push(entry(
            "qnsqy-cbom:component.evidence",
            &evidence.to_string(),
        ));
    }
    if let Some(cpe) = source.get("cpe").and_then(Value::as_str) {
        let kind = if cpe.starts_with("cpe:2.3:") {
            "cpe23"
        } else {
            "cpe22"
        };
        node.insert(
            "externalIdentifier".into(),
            json!([{
                "type": "ExternalIdentifier", "externalIdentifierType": kind, "identifier": cpe
            }]),
        );
    }
    if let Some(list) = component.get("properties").and_then(Value::as_array) {
        // The reader also accepts older CBOMs that used the fingerprint
        // field for a whole certificate. During assessment keep that field
        // as given, without promoting it to a whole-certificate property.
        let has_whole = original.is_none_or(|c| parts::property(c, WHOLE_CERTIFICATE).is_some());
        for p in list {
            // A document that calls itself managed can supply its own
            // properties. They must not shadow the fields above.
            match p.get("name").and_then(Value::as_str) {
                Some(WHOLE_CERTIFICATE) if !has_whole => continue,
                // Said above, when it is so.
                Some(VALUE_LEFT_OUT) if crate::handed_on::is_marked(source) => {}
                Some(
                    "qnsqy-cbom:bom-ref"
                    | "qnsqy-cbom:cryptoProperties"
                    | "qnsqy-cbom:component.evidence"
                    | "qnsqy-cbom:externalReferences.leftOut"
                    | "qnsqy-cbom:license"
                    | VALUE_LEFT_OUT,
                ) => {
                    node.insert("comment".into(), Value::from(
                        "Some supplied properties conflict with SPDX extension fields. Their values were omitted."
                    ));
                }
                _ => properties.extend(property_entry(p)),
            }
        }
    }
    extend(&mut node, properties);
    graph.push(Value::Object(node));
    Ok(())
}

fn relationship(id: &str, from: &str, kind: &str, to: &str) -> Value {
    let mut link = element("Relationship", id);
    link.insert("from".into(), from.into());
    link.insert("to".into(), json!([to]));
    link.insert("relationshipType".into(), kind.into());
    if kind == "other" {
        link.insert("comment".into(), "implements".into());
    }
    Value::Object(link)
}

fn links(graph: &mut Vec<Value>, namespace: &str, sbom: &str, parts: &CryptoParts) {
    let mut next = 0;
    let mut add = |from: &str, kind, reference| {
        next += 1;
        let id = format!("{namespace}#link-{next}");
        graph.push(relationship(
            &id,
            from,
            kind,
            &asset_id(namespace, reference),
        ));
    };
    for target in &parts.top_level {
        add(sbom, "contains", target);
    }
    for dependency in &parts.dependencies {
        if let Some(reference) = dependency.get("ref").and_then(Value::as_str) {
            let from = asset_id(namespace, reference);
            // An implementation does not imply use of what it implements.
            for (field, kind) in [("dependsOn", "dependsOn"), ("provides", "other")] {
                for target in dependency
                    .get(field)
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                {
                    add(&from, kind, target);
                }
            }
        }
    }
}

/// A person or an organization that made the inventory.
fn maker(kind: &str, id: &str, maker: &Author) -> Value {
    let mut node = element(kind, id);
    node.insert("name".into(), Value::from(maker.name.as_str()));
    if let Some(email) = &maker.email {
        node.insert(
            "externalIdentifier".into(),
            json!([{
                "type": "ExternalIdentifier", "externalIdentifierType": "email", "identifier": email
            }]),
        );
    }
    Value::Object(node)
}

fn creators(graph: &mut Vec<Value>, namespace: &str, parts: &CryptoParts, timestamp: &str) {
    let tool_id = format!("{namespace}#tool");
    let tool_name = format!("{} {}", crate::TOOL_NAME, crate::TOOL_VERSION);
    let mut tool = element("Tool", &tool_id);
    tool.insert("name".into(), Value::from(tool_name.as_str()));
    if let Some(digest) = parts
        .tool
        .pointer("/hashes/0/content")
        .and_then(Value::as_str)
    {
        tool.insert(
            "verifiedUsing".into(),
            Value::Array(vec![hash("sha256", digest)]),
        );
    }
    graph.push(Value::Object(tool));
    let mut authors = Vec::new();
    for (i, author) in parts.about.authors.iter().enumerate() {
        let id = format!("{namespace}#author-{i}");
        graph.push(maker("Person", &id, author));
        authors.push(id);
    }
    if let Some(organization) = &parts.about.organization {
        let id = format!("{namespace}#organization");
        graph.push(maker("Organization", &id, organization));
        authors.push(id);
    }
    if authors.is_empty() {
        let id = format!("{namespace}#agent");
        let mut agent = element("SoftwareAgent", &id);
        agent.insert("name".into(), tool_name.into());
        graph.push(Value::Object(agent));
        authors.push(id);
    }
    graph.push(json!({
        "type": "CreationInfo", "@id": CREATION, "specVersion": "3.0.1",
        "created": timestamp, "createdBy": authors, "createdUsing": [tool_id]
    }));
}

fn inventory(id: &str, inv: &Inventory, parts: &CryptoParts) -> Object {
    let mut sbom = element("software_Sbom", id);
    sbom.insert("name".into(), Value::from(parts.root_name.as_str()));
    let mut kinds = vec!["analyzed"];
    if parts.phases.iter().any(|p| p == "pre-build") {
        kinds.push("source");
    }
    // A settings file alone also gives the operations phase. It cannot
    // show that a program is running.
    if inv.scan.options.contains_key("running") {
        kinds.push("runtime");
    }
    sbom.insert("software_sbomType".into(), json!(kinds));
    sbom.insert("profileConformance".into(), json!(PROFILES));
    let mut summary = if parts.incomplete {
        String::from("The cryptography inventory is incomplete.")
    } else {
        String::from("The scan does not establish that all cryptography was found.")
    };
    if !parts.phases.is_empty() {
        summary.push_str(&format!(
            " Lifecycle phases recorded by the scan: {}.",
            parts.phases.join(", ")
        ));
    }
    sbom.insert("summary".into(), summary.into());
    let repositories: Vec<_> = inv
        .scan
        .repositories
        .iter()
        .filter_map(|repo| {
            let url = repo.url()?;
            Some(json!({
                "type": "ExternalRef", "externalRefType": "vcs",
                "locator": [url], "comment": repo.line()
            }))
        })
        .collect();
    if !repositories.is_empty() {
        sbom.insert("externalRef".into(), Value::Array(repositories));
    }
    let mut properties: Vec<_> = parts.properties.iter().filter_map(property_entry).collect();
    if let Some(version) = &parts.about.version {
        properties.push(entry("qnsqy-cbom:scan.version", version));
    }
    if let Some(producer) = &parts.about.producer {
        let mut name = producer.name.clone();
        if let Some(email) = &producer.email {
            name.push_str(&format!(" <{email}>"));
        }
        properties.push(entry("qnsqy-cbom:scan.producer", &name));
    }
    extend(&mut sbom, properties);
    sbom
}

fn ids(nodes: &[Value]) -> Value {
    Value::Array(
        nodes
            .iter()
            .filter_map(|n| n.get("spdxId").cloned())
            .collect(),
    )
}

pub(crate) fn render(
    inv: &Inventory,
    options: &RenderOptions,
    original: Option<&ingest::Document>,
) -> Result<Vec<u8>> {
    let mut parts = crypto_parts(inv, SpecVersion::V1_7, options)?;
    let namespace = &if options.serial.is_some() {
        serial(inv, SpecVersion::V1_7, options)?
    } else {
        super::content_serial(inv, &options.timestamp, &parts.components)?
    };
    let listed = original
        .map(ingest::Document::listed_assets)
        .unwrap_or_default();
    let mut graph = Vec::new();
    let sbom_id = format!("{namespace}#sbom");
    creators(&mut graph, namespace, &parts, &options.timestamp);
    let mut sbom = inventory(&sbom_id, inv, &parts);
    let start = graph.len();
    for component in parts.components.drain(..).chain(parts.systems.drain(..)) {
        let original = parts::bom_ref(&component)
            .and_then(|id| listed.get(id))
            .copied();
        asset(&mut graph, namespace, &component, original)?;
    }
    links(&mut graph, namespace, &sbom_id, &parts);
    sbom.insert(
        "element".into(),
        ids(graph.get(start..).unwrap_or_default()),
    );
    graph.push(Value::Object(sbom));
    let mut doc = element("SpdxDocument", &format!("{namespace}#document"));
    doc.insert(
        "name".into(),
        format!("Cryptography inventory of {}", parts.root_name).into(),
    );
    doc.insert(
        "dataLicense".into(),
        "https://spdx.org/licenses/CC0-1.0".into(),
    );
    doc.insert("rootElement".into(), json!([sbom_id]));
    doc.insert("profileConformance".into(), json!(PROFILES));
    doc.insert("element".into(), ids(&graph));
    graph.push(Value::Object(doc));
    let document = Value::Object(Object::from_iter([
        ("@context".into(), Value::from(CONTEXT)),
        ("@graph".into(), Value::Array(graph)),
    ]));
    crate::validate::require_valid(
        &document,
        crate::validate::Schema::Spdx301,
        "the SPDX document this tool was about to write",
    )?;
    json_bytes(&document)
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::validate::{self, Schema};

    fn options() -> RenderOptions {
        RenderOptions {
            timestamp: "2026-01-01T00:00:00Z".into(),
            serial: None,
            reproducible: true,
            tool_sha256: None,
            findings_as_vulnerabilities: false,
        }
    }

    fn assessed(component: Value) -> ingest::Document {
        let source = json!({
            "bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
            "components": [component]
        });
        validate::require_valid(&source, Schema::CycloneDx17, "filler CBOM").unwrap();
        ingest::read(source, "filler.json", 1_800_000_000, 10).unwrap()
    }

    fn property_values<'a>(node: &'a Value, name: &str) -> Vec<&'a str> {
        node["extension"][0]["extension_cdxProperty"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|entry| entry["extension_cdxPropName"] == name)
            .map(|entry| entry["extension_cdxPropValue"].as_str().unwrap())
            .collect()
    }

    fn sample() -> Inventory {
        use crate::model::{
            Asset, AssetKind, Basis, CertificateAsset, Fingerprint, Found, HashAlg, LibraryAsset,
            MaterialAsset, MaterialType, Occurrence, ProtocolAsset, ProtocolType,
        };

        let mut found = Found::new();
        let place = |line| Occurrence::at("filler/例.txt").line(line);
        let digest = found.add(Asset::algorithm(HashAlg::Md5.spec(), Basis::Read, place(1)));
        let mut material = MaterialAsset::new(MaterialType::Digest);
        material.algorithm = Some(digest.clone());
        material.fingerprint = Some(Fingerprint {
            alg: "SHA-256",
            hex: "cd".repeat(32),
        });
        let material = found.add(Asset::new(
            "material".into(),
            "Digest".into(),
            AssetKind::Material(Box::new(material)),
            Basis::Read,
            place(2),
        ));
        found.uses(&material, &digest);
        let cert = CertificateAsset {
            subject: Some("CN=Filler".into()),
            fingerprint: Some(Fingerprint {
                alg: "SHA-256",
                hex: "ab".repeat(32),
            }),
            ..CertificateAsset::default()
        };
        found.add(Asset::new(
            "cert".into(),
            "例\n\"Ω\u{1b}\tع".into(),
            AssetKind::Certificate(Box::new(cert)),
            Basis::Read,
            place(3),
        ));
        found.add(Asset::new(
            "protocol".into(),
            "TLS 1.0".into(),
            AssetKind::Protocol(Box::new(ProtocolAsset::new(ProtocolType::Tls, Some("1.0")))),
            Basis::Read,
            place(4),
        ));
        let library = found.add(Asset::new(
            "library".into(),
            "Filler".into(),
            AssetKind::Library(LibraryAsset {
                library: "Filler".into(),
                version: Some("2.0".into()),
            }),
            Basis::Read,
            place(5),
        ));
        found.implements(&library, &digest);
        let mut inv = Inventory::new(10);
        inv.absorb(found);
        inv.finish();
        crate::assess::assess(&mut inv);
        inv
    }

    #[test]
    fn spdx3_matches_the_components_links_and_findings_of_the_same_scan() {
        use crate::output::Format;
        use std::collections::BTreeSet;
        let inv = sample();
        let cdx: Value = serde_json::from_slice(
            &crate::output::render(&inv, Format::CycloneDx, &options()).unwrap(),
        )
        .unwrap();
        let bytes = render(&inv, &options(), None).unwrap();
        assert!(!bytes.contains(&0x1b));
        let doc: Value = serde_json::from_slice(&bytes).unwrap();
        let graph = doc["@graph"].as_array().unwrap();
        let ids: BTreeSet<_> = graph.iter().filter_map(|n| n["spdxId"].as_str()).collect();
        assert_eq!(ids.len() + 1, graph.len()); // CreationInfo uses @id.
        let packages: Vec<_> = graph
            .iter()
            .filter(|n| n["type"] == "software_Package")
            .collect();
        let components = cdx["components"].as_array().unwrap();
        assert_eq!(components.len(), 5);
        assert_eq!(packages.len(), components.len());
        let mut findings = 0;
        for component in components {
            let reference = parts::bom_ref(component).unwrap();
            let package = packages
                .iter()
                .find(|n| property_values(n, "qnsqy-cbom:bom-ref") == [reference])
                .unwrap();
            assert_eq!(package["name"], component["name"]);
            let crypto = property_values(package, "qnsqy-cbom:cryptoProperties");
            match component.get("cryptoProperties") {
                Some(expected) => {
                    assert_eq!(crypto.len(), 1);
                    assert_eq!(serde_json::from_str::<Value>(crypto[0]).unwrap(), *expected);
                }
                None => assert!(crypto.is_empty()),
            }
            let evidence = property_values(package, "qnsqy-cbom:component.evidence");
            assert_eq!(
                serde_json::from_str::<Value>(evidence[0]).unwrap(),
                component["evidence"]
            );
            let reported = property_values(package, "qnsqy-cbom:finding");
            assert_eq!(reported, parts::properties(component, "qnsqy-cbom:finding"));
            findings += reported.len();
            match reference {
                "cert" => assert_eq!(package["verifiedUsing"][0]["hashValue"], "ab".repeat(32)),
                "material" => assert_eq!(package["verifiedUsing"][0]["hashValue"], "cd".repeat(32)),
                "library" => {
                    assert_eq!(package["software_primaryPurpose"], "library");
                    assert_eq!(package["software_packageVersion"], "2.0");
                }
                _ => assert!(package.get("software_primaryPurpose").is_none()),
            }
        }
        assert!(findings > 0);
        assert_eq!(findings, inv.findings.len());
        let relationships: Vec<_> = graph
            .iter()
            .filter(|n| n["type"] == "Relationship")
            .collect();
        let mut edges = 0;
        let id = |reference: &str| {
            if reference == crate::output::cyclonedx::ROOT_REF {
                graph.iter().find(|n| n["type"] == "software_Sbom").unwrap()["spdxId"].clone()
            } else {
                packages
                    .iter()
                    .find(|n| property_values(n, "qnsqy-cbom:bom-ref") == [reference])
                    .unwrap()["spdxId"]
                    .clone()
            }
        };
        for row in cdx["dependencies"].as_array().unwrap() {
            let from = row["ref"].as_str().unwrap();
            for field in ["dependsOn", "provides"] {
                for target in row[field].as_array().into_iter().flatten() {
                    let to = id(target.as_str().unwrap());
                    let link = relationships
                        .iter()
                        .find(|n| n["from"] == id(from) && n["to"] == json!([to]))
                        .unwrap();
                    if field == "provides" {
                        assert_eq!(link["relationshipType"], "other");
                        assert_eq!(link["comment"], "implements");
                    } else if from == crate::output::cyclonedx::ROOT_REF {
                        assert_eq!(link["relationshipType"], "contains");
                    } else {
                        assert_eq!(link["relationshipType"], "dependsOn");
                    }
                    edges += 1;
                }
            }
        }
        assert_eq!(relationships.len(), edges);
    }

    #[test]
    fn spdx3_an_assessed_certificate_keeps_the_partial_fingerprint_distinct() {
        let input = assessed(json!({
            "type":"cryptographic-asset","name":"Filler","bom-ref":"cert",
            "cryptoProperties":{"assetType":"certificate","certificateProperties":{
                "fingerprint":{"alg":"SHA-256","content":"ab".repeat(32)}
            }}
        }));
        let bytes = render(&input.inventory, &options(), Some(&input)).unwrap();
        let doc: Value = serde_json::from_slice(&bytes).unwrap();
        let cert = doc["@graph"]
            .as_array()
            .unwrap()
            .iter()
            .find(|n| n["type"] == "software_Package")
            .unwrap();
        assert!(cert.get("verifiedUsing").is_none());
        assert!(property_values(cert, "qnsqy-cbom:x509.sha256").is_empty());
    }

    #[test]
    fn spdx3_only_an_explicit_file_is_a_file_even_with_the_same_name() {
        let mut graph = Vec::new();
        for kind in ["file", "library"] {
            let component = json!({
                "type": kind, "name": "filler.so", "bom-ref": kind,
                "evidence":{"occurrences":[{"location":"filler.so","line":1}]}
            });
            asset(&mut graph, "urn:test", &component, None).unwrap();
        }
        assert_eq!(graph[0]["type"], "software_File");
        assert_eq!(graph[0]["software_primaryPurpose"], "file");
        assert_eq!(graph[1]["type"], "software_Package");
        assert_ne!(graph[0]["spdxId"], graph[1]["spdxId"]);
        validate::require_valid(
            &json!({"@context":CONTEXT,"@graph":graph}),
            Schema::Spdx301,
            "file and library",
        )
        .unwrap();
    }

    #[test]
    fn spdx3_twenty_thousand_assets_have_one_element_and_one_root_link_each() {
        use crate::model::{Asset, Basis, HashAlg, Occurrence};
        const COUNT: usize = 20_000;
        let mut inv = Inventory::new(1);
        let mut algorithm = Asset::algorithm(
            HashAlg::Sha256.spec(),
            Basis::Read,
            Occurrence::at("filler.txt").line(1),
        );
        for i in 0..COUNT {
            algorithm.bom_ref = format!("algorithm/{i}");
            inv.insert(algorithm.clone());
        }
        inv.finish();
        // The renderer checks the graph against the schema. Count in the
        // bytes instead of keeping another copy of the full graph alive.
        let bytes = render(&inv, &options(), None).unwrap();
        let text = std::str::from_utf8(&bytes).unwrap();
        assert_eq!(text.matches(r#""type": "software_Package""#).count(), COUNT);
        assert_eq!(
            text.matches(r#""relationshipType": "contains""#).count(),
            COUNT
        );
        assert_eq!(
            text.matches(r#""extension_cdxPropName": "qnsqy-cbom:cryptoProperties""#)
                .count(),
            COUNT
        );
        assert!(bytes.len() < COUNT * 8192);
    }

    #[test]

    fn spdx3_checks_the_graph_before_returning_any_bytes() {
        let mut opts = options();
        opts.timestamp = "not a timestamp".into();
        let inv = Inventory::new(10);
        assert!(matches!(
            render(&inv, &opts, None),
            Err(Error::Validation { .. })
        ));
    }

    #[test]

    fn spdx3_rejects_a_timestamp_with_a_valid_prefix_and_trailing_text() {
        let mut opts = options();
        opts.timestamp.push_str("FILLER");
        assert!(matches!(
            render(&Inventory::new(10), &opts, None),
            Err(Error::Validation { .. })
        ));
    }

    #[test]
    fn spdx3_the_same_time_always_gives_the_same_identifiers_and_bytes() {
        let mut inv = Inventory::new(10);
        inv.finish();
        let mut opts = options();
        // A library caller can supply a timestamp without requesting stable
        // serial numbers for its other formats.
        opts.reproducible = false;
        let first = render(&inv, &opts, None).unwrap();
        assert!(first == render(&inv, &opts, None).unwrap());
        opts.reproducible = true;
        let old: Value = serde_json::from_slice(
            &crate::output::render(&inv, crate::output::Format::Spdx, &opts).unwrap(),
        )
        .unwrap();
        let prefix = format!("{}#", old["documentNamespace"].as_str().unwrap());
        let doc: Value = serde_json::from_slice(&first).unwrap();
        assert!(doc["@graph"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|n| n["spdxId"].as_str())
            .all(|id| id.starts_with(&prefix)));
        opts.timestamp = "2026-01-02T00:00:00Z".into();
        let later: Value = serde_json::from_slice(&render(&inv, &opts, None).unwrap()).unwrap();
        assert_ne!(doc["@graph"][0]["spdxId"], later["@graph"][0]["spdxId"]);
    }

    #[test]

    fn spdx3_identifiers_cannot_be_forged_by_lookalike_references() {
        let literal = asset_id("urn:test", "a/b");
        let escaped = asset_id("urn:test", "a%2Fb");
        assert_ne!(literal, escaped);
        assert!(!literal.contains('/'));
        assert!(!escaped.contains('%'));
        let mut opts = options();
        opts.serial = Some("urn:uuid:00000000-0000-4000-8000-000000000000".into());
        let inv = Inventory::new(10);
        let doc: Value = serde_json::from_slice(&render(&inv, &opts, None).unwrap()).unwrap();
        assert_eq!(
            doc["@graph"][0]["spdxId"],
            "urn:uuid:00000000-0000-4000-8000-000000000000#tool"
        );
        opts.serial = Some("urn:test#bad".into());
        assert!(matches!(render(&inv, &opts, None), Err(Error::Usage(_))));
    }

    #[test]
    fn spdx3_untrusted_properties_cannot_replace_the_reference_or_crypto_fields() {
        let input = assessed(json!({
            "type":"cryptographic-asset", "name":"SHA-256", "bom-ref":"actual",
            "cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"hash"}},
            "properties":[
                {"name":"qnsqy-cbom:managed","value":"true"},
                {"name":"qnsqy-cbom:bom-ref","value":"lookalike"},
                {"name":"qnsqy-cbom:cryptoProperties","value":"{}"},
                {"name":"qnsqy-cbom:component.evidence","value":"{}"},
                {"name":"qnsqy-cbom:component.evidenceDetail","value":"filler"}
            ]
        }));
        let bytes = render(&input.inventory, &options(), Some(&input)).unwrap();
        let doc: Value = serde_json::from_slice(&bytes).unwrap();
        let package = doc["@graph"]
            .as_array()
            .unwrap()
            .iter()
            .find(|n| n["type"] == "software_Package")
            .unwrap();
        assert_eq!(property_values(package, "qnsqy-cbom:bom-ref"), ["actual"]);
        assert_eq!(
            property_values(package, "qnsqy-cbom:cryptoProperties").len(),
            1
        );
        assert_eq!(
            property_values(package, "qnsqy-cbom:component.evidence").len(),
            1
        );
        assert!(package["comment"].as_str().unwrap().contains("conflict"));
        assert_eq!(
            property_values(package, "qnsqy-cbom:component.evidenceDetail"),
            ["filler"]
        );
        assert!(!package.to_string().contains("lookalike"));
    }

    #[test]
    fn spdx3_assessment_leaves_a_value_out_and_says_so() {
        let input = assessed(json!({
            "type": "cryptographic-asset", "bom-ref":"item", "name":"Filler",
            "cryptoProperties": {
                "assetType":"related-crypto-material",
                "relatedCryptoMaterialProperties":{"type":"salt","value":"FILLER-MARKER"}
            }
        }));
        let bytes = render(&input.inventory, &options(), Some(&input)).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert!(!text.contains("FILLER-MARKER"));
        let doc: Value = serde_json::from_str(&text).unwrap();
        let package = doc["@graph"]
            .as_array()
            .unwrap()
            .iter()
            .find(|n| n["type"] == "software_Package")
            .unwrap();
        assert_eq!(
            property_values(package, "qnsqy-cbom:value.leftOut"),
            ["true"]
        );
        assert_eq!(
            property_values(package, "qnsqy-cbom:cryptoProperties"),
            ["{\"assetType\":\"related-crypto-material\",\"relatedCryptoMaterialProperties\":{\"type\":\"salt\"}}"]
        );
    }

    #[test]
    fn spdx3_an_address_that_cannot_be_shown_is_counted() {
        let component = json!({
            "type":"cryptographic-asset","name":"Filler","bom-ref":"a",
            "externalReferences":[
                {"type":"bom","url":"urn:cdx:3e671687-395b-41f5-a30f-a58921a69b79/1#a"},
                {"type":"other","url":"file:///srv/filler/a"},
                {"type":"other","url":"urn:cdx:a b"},
                {"type":"website","url":"https://example.org/a"}
            ]
        });
        let mut graph = Vec::new();
        asset(&mut graph, "urn:test", &component, None).unwrap();
        let shown: Vec<_> = graph[0]["externalRef"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["locator"][0].as_str().unwrap())
            .collect();
        assert_eq!(
            shown,
            [
                "urn:cdx:3e671687-395b-41f5-a30f-a58921a69b79/1#a",
                "https://example.org/a"
            ]
        );
        assert_eq!(
            property_values(&graph[0], "qnsqy-cbom:externalReferences.leftOut"),
            ["2"]
        );
        assert!(!graph[0].to_string().contains("filler/a"));
    }

    #[test]
    fn spdx3_assessment_removes_credentials_and_does_not_verify_a_partial_hash() {
        let component = json!({
            "type":"cryptographic-asset","name":"Filler","bom-ref":"cert",
            "cryptoProperties":{"assetType":"certificate","certificateProperties":{
                "fingerprint":{"alg":"SHA-256","content":"ab".repeat(32)}
            }},
            "externalReferences":[{"type":"vcs","url":"https://FILLER@example.org/repo?FILLER"}]
        });
        let mut graph = Vec::new();
        asset(&mut graph, "urn:test", &component, None).unwrap();
        assert!(graph[0].get("verifiedUsing").is_none());
        assert_eq!(
            graph[0]["externalRef"][0]["locator"][0],
            "https://example.org/repo"
        );
        assert!(!graph[0].to_string().contains("FILLER"));
    }

    #[test]
    fn spdx3_assessment_preserves_the_input_properties_and_declared_license() {
        let crypto = json!({
            "assetType": "algorithm",
            "algorithmProperties": {"primitive": "hash", "classicalSecurityLevel": 97}
        });
        let input = assessed(json!({
            "type": "cryptographic-asset", "bom-ref": "item", "name": "SHA-256",
            "cryptoProperties": crypto,
            "licenses": [{"license":{"id":"MIT", "acknowledgement":"declared"}},
                         {"license":{"id":"Apache-2.0"}}],
            "hashes": [{"alg":"SHA-256", "content":"01".repeat(32)}],
            "externalReferences": [{"type":"vcs","url":"https://example.org/filler.git"}]
        }));
        let bytes = render(&input.inventory, &options(), Some(&input)).unwrap();
        let doc: Value = serde_json::from_slice(&bytes).unwrap();
        validate::require_valid(&doc, Schema::Spdx301, "assessed CBOM").unwrap();
        let graph = doc["@graph"].as_array().unwrap();
        let package = graph
            .iter()
            .find(|n| n["type"] == "software_Package")
            .unwrap();
        let properties = package["extension"][0]["extension_cdxProperty"]
            .as_array()
            .unwrap();
        let exact = properties
            .iter()
            .find(|e| e["extension_cdxPropName"] == "qnsqy-cbom:cryptoProperties")
            .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(exact["extension_cdxPropValue"].as_str().unwrap())
                .unwrap(),
            crypto
        );
        assert_eq!(package["verifiedUsing"][0]["hashValue"], "01".repeat(32));
        assert_eq!(
            package["externalRef"][0]["locator"][0],
            "https://example.org/filler.git"
        );
        let links: Vec<_> = graph
            .iter()
            .filter(|n| n["relationshipType"] == "hasDeclaredLicense")
            .collect();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0]["from"], package["spdxId"]);
        let license = graph
            .iter()
            .find(|n| n["spdxId"] == links[0]["to"][0])
            .unwrap();
        assert_eq!(license["simplelicensing_licenseExpression"], "MIT");
    }
}
