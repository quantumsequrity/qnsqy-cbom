//! The assessment: what each asset means for a migration.
//!
//! Three separate questions are asked of every asset, and the findings keep
//! them apart:
//!
//! 1. Is it broken or weak today, whatever quantum computers do?
//! 2. Does it protect confidentiality with an algorithm a quantum computer
//!    breaks? Then a copy made today can be decrypted later, and no future
//!    migration repairs that.
//! 3. Is it a signature or authentication key under such an algorithm? Then
//!    a transition date governs it.
//!
//! Findings are attached to the things one can act on (keys, certificates,
//! encrypted data, keystores, protocol settings), not to the algorithm
//! entries those things point at.

mod alone;
pub mod classify;
pub mod fips;
pub mod policy;
pub mod rules;
pub mod transitions;

use crate::knowledge::candidates::{self, Does, Standing};
use crate::knowledge::tls_names::{self, SuiteName};
use crate::model::inventory::STATE_REASON;
use crate::model::LOCKS_A_COPY;
use crate::model::{
    AlgorithmSpec, Asset, AssetKind, Basis, Beside, Category, CertState, Class, Deadline, Family,
    Finding, Function, HashAlg, Inventory, KeyState, LibraryAsset, MaterialAsset, MaterialType,
    Occurrence, ProtocolType, RsaScheme, Severity,
};
use crate::readers::keys::{NOT_ENCRYPTED, ROUNDS_BY_FUNCTION};
use crate::readers::network::{INTEGRITY_ONLY, SUITES_OF_RFC_9150};
use crate::readers::ssh::SSH_CERTIFICATE;
use crate::readers::x509::{BY_THE_SIGNATURE, NEWER_LIST_DUE, SELF_SIGNED_BY};
use crate::readers::{code, containers, program, stored_password, tlsconf, tools};
use alone::JudgedWith;
use classify::{
    deadline, hashes_that_end, hmac_key_ends, quantum, replacement, standing, stated_use,
    weaknesses, Quantum, Use,
};
use std::collections::{BTreeMap, BTreeSet};
use transitions::{deprecated_today, NIST_TRANSITIONS, YEAR_OF_THE_TABLE};

/// The lowest iteration count NIST SP 800-132 recommends for PBKDF2.
const MIN_ITERATIONS: u64 = 1000;

/// What NIST SP 800-63B of 2017 calls typical for passwords.
const TYPICAL_ITERATIONS: u64 = 10_000;

/// The rounds of the schemes on SHA-2 and SM3 of crypt(5) where the hash
/// states none. The manual calls them too low.
const CRYPT_DEFAULT_ROUNDS: u64 = 5000;

fn spec_of<'a>(inv: &'a Inventory, reference: Option<&str>) -> Option<&'a AlgorithmSpec> {
    inv.get(reference?).and_then(Asset::spec)
}

#[allow(clippy::too_many_arguments)]
fn finding(
    asset: &Asset,
    rule: &'static str,
    severity: Severity,
    category: Category,
    message: String,
    advice: &str,
    source: &'static str,
    cwe: Option<u32>,
) -> Finding {
    Finding {
        rule,
        severity,
        category,
        asset: asset.bom_ref.clone(),
        asset_name: asset.name.clone(),
        message,
        advice: advice.to_string(),
        source,
        cwe,
        deadline: None,
        reckoned_end: None,
        location: asset.occurrences.first().cloned(),
        only_at: None,
    }
}

/// What NIST has made of a post-quantum algorithm that is none of its
/// standards: the page of its project, read on 22 December 2026, and NIST IR
/// 8413 and 8545. The versions before a standard have a finding of their own
/// (`pq/pre-standard`).
fn not_a_standard(spec: &AlgorithmSpec) -> Option<String> {
    let name = spec.name();
    match spec.family {
        Family::Falcon => Some(format!(
            "NIST has chosen {name} and is still writing the standard, FIPS 206."
        )),
        Family::Hqc => Some(format!(
            "NIST has chosen {name} and is still writing the standard."
        )),
        Family::NtruPrime
        | Family::Ntru
        | Family::FrodoKem
        | Family::ClassicMcEliece
        | Family::Bike => Some(format!("{name} is no standard of NIST.")),
        _ => None,
    }
}

/// Whether an algorithm is the ECDHE or DHE of a cipher suite and is agreed on
/// a group that stands beside it: the dates of the group are its dates.
fn is_by_a_group(spec: &AlgorithmSpec, beside: &[&(&AlgorithmSpec, Use)]) -> bool {
    transitions::is_open_exchange(spec)
        && beside.iter().any(|(other, how)| {
            *how == Use::Confidentiality && transitions::is_group_for(other, spec)
        })
}

/// The quantum finding of an asset from the algorithms it relies on.
fn quantum_finding(
    asset: &Asset,
    uses: &[(&AlgorithmSpec, Use)],
    signature_severity: Severity,
) -> Option<Finding> {
    // A name that is not read as a whole is judged by its standing parts:
    // the finding names them, with their years and their replacement.
    let uses: Vec<(&AlgorithmSpec, Use)> = uses
        .iter()
        .flat_map(|&(spec, how)| {
            let parts = standing(spec);
            if parts.is_empty() {
                vec![(spec, how)]
            } else {
                parts.into_iter().map(|part| (part, how)).collect()
            }
        })
        .collect();
    let vulnerable: Vec<&(&AlgorithmSpec, Use)> = uses
        .iter()
        .filter(|(spec, _)| quantum(spec) == Quantum::Vulnerable)
        .collect();
    if vulnerable.is_empty() {
        let safe: Vec<String> = uses
            .iter()
            .filter(|(spec, _)| {
                matches!(
                    quantum(spec),
                    Quantum::PostQuantum
                        | Quantum::PostQuantumOther
                        | Quantum::Hybrid
                        | Quantum::StatefulHashBased
                )
            })
            .map(|(spec, _)| spec.name())
            .collect();
        let mut safe = safe;
        safe.sort();
        safe.dedup();
        if safe.is_empty() {
            return None;
        }
        let no_standard: BTreeSet<String> = uses
            .iter()
            .filter_map(|(spec, _)| Some(format!(" {}", not_a_standard(spec)?)))
            .collect();
        let no_standard: String = no_standard.into_iter().collect();
        return Some(finding(
            asset,
            "quantum/post-quantum",
            Severity::Info,
            Category::PostQuantum,
            if only_at_hand(asset) {
                format!(
                    "Names {}, made to withstand a quantum computer.{USE_NOT_KNOWN}{no_standard}",
                    join_names(&safe)
                )
            } else {
                format!(
                    "Uses {}, made to withstand a quantum computer.{no_standard}",
                    join_names(&safe)
                )
            },
            if no_standard.is_empty() {
                "No migration needed for the quantum threat."
            } else {
                "No migration needed for the quantum threat. Where a rule asks for the standards \
                 of NIST, use ML-KEM (FIPS 203) for keys, and ML-DSA (FIPS 204) or SLH-DSA \
                 (FIPS 205) for signatures."
            },
            "",
            None,
        ));
    }
    let mut names: Vec<String> = vulnerable.iter().map(|(spec, _)| spec.name()).collect();
    names.sort();
    names.dedup();
    let listed = join_names(&names);
    // Of a name that is not read as a whole (`BLS signature on BLS12-381`) only
    // the part EC stands: the curve is the one that the name has.
    let own_name = asset.spec().map_or("", |_| asset.name.as_str());
    let pairing = transitions::pairing_curve_in_a_name(own_name);
    let x931 = transitions::names_ans_x931(own_name);
    let specs: Vec<AlgorithmSpec> = vulnerable
        .iter()
        .filter(|(spec, _)| !is_by_a_group(spec, &vulnerable))
        .map(|&&(spec, _)| match &pairing {
            Some(curve)
                if spec.family == Family::Ec
                    && spec.curve.is_none()
                    && spec.parameter_set.is_none()
                    && spec.key_bits.is_none() =>
            {
                spec.clone().set(curve.as_str())
            }
            _ if x931 && spec.family == Family::Rsa => spec.clone().set(transitions::ANS_X931),
            _ if is_no_safe_prime_group(asset, spec) => {
                spec.clone().set(transitions::NO_SAFE_PRIME)
            }
            _ => spec.clone(),
        })
        .collect();
    let said = transitions::said_of(&specs);
    let advice = |spec: &AlgorithmSpec, how: Use| {
        let step = if said.leave_early { IN_BETWEEN } else { "" };
        format!("{}{step}", replacement(spec, how))
    };
    // What NIST deprecates today goes before what it deprecates later: a
    // signature, and a key that may sign or encrypt, one step up.
    let first_to_go = vulnerable.iter().any(|(spec, how)| {
        matches!(how, Use::Signature | Use::Unstated) && transitions::goes_first(spec)
    });
    let raised = |severity: Severity| match severity {
        Severity::Low if first_to_go => Severity::Medium,
        Severity::Medium if first_to_go => Severity::High,
        other => other,
    };
    let confidentiality = vulnerable
        .iter()
        .find(|(_, how)| *how == Use::Confidentiality);
    let either = vulnerable
        .iter()
        .find(|(_, how)| *how == Use::SignsOrEncrypts);
    let unstated = vulnerable.iter().find(|(_, how)| *how == Use::Unstated);
    let mut out = if let Some((spec, how)) = confidentiality {
        // Each algorithm with its use: the confidentiality of a recording
        // rests on the key exchange or on the key, not on a signature.
        let (mut resting, mut others): (Vec<String>, Vec<String>) = (Vec::new(), Vec::new());
        for (spec, how) in &vulnerable {
            if *how == Use::Confidentiality {
                resting.push(spec.name());
            } else {
                others.push(spec.name());
            }
        }
        resting.sort();
        resting.dedup();
        others.sort();
        others.dedup();
        others.retain(|name| !resting.contains(name));
        let also = if others.is_empty() {
            String::new()
        } else {
            format!(" It breaks {} as well.", join_names(&others))
        };
        finding(
            asset,
            "quantum/harvest-now-decrypt-later",
            Severity::High,
            Category::HarvestNow,
            format!(
                "Confidentiality rests on {}, which a large quantum computer breaks. A copy \
                 taken today can be decrypted once such a computer exists.{also}{}",
                join_names(&resting),
                said.with(ORDER_KEYS)
            ),
            &advice(spec, *how),
            said.source,
            Some(327),
        )
    } else if let Some((spec, how)) = either {
        // The stricter case sets the rule and the severity; the words hold
        // for both.
        let which = match names.as_slice() {
            [_] => "it".to_string(),
            _ => spec.name(),
        };
        finding(
            asset,
            "quantum/harvest-now-decrypt-later",
            Severity::High,
            Category::HarvestNow,
            format!(
                "Uses {listed}, which a large quantum computer breaks. What was read does \
                 not say whether {which} signs or encrypts. Judged as the stricter case: if it \
                 encrypts or transports keys, a copy taken today can be decrypted once such a \
                 computer exists.{}",
                said.with(ORDER_BOTH)
            ),
            &advice(spec, *how),
            said.source,
            Some(327),
        )
    } else if let Some((spec, how)) = unstated {
        finding(
            asset,
            "quantum/public-key",
            raised(Severity::Medium),
            Category::QuantumDeadline,
            format!(
                "Uses {listed}, which a large quantum computer breaks. What the key is used for \
                 is not stated: if it protects confidentiality, data copied today can be \
                 decrypted later.{}",
                said.with(ORDER_BOTH)
            ),
            &advice(spec, *how),
            said.source,
            Some(327),
        )
    } else {
        let (spec, how) = vulnerable.first()?;
        finding(
            asset,
            "quantum/signature",
            raised(signature_severity),
            Category::QuantumDeadline,
            format!(
                "Signatures rest on {listed}, which a large quantum computer breaks. A \
                 signature made today cannot be forged in the past, so the transition date \
                 governs.{}",
                said.with(ORDER_SIGNATURES)
            ),
            &advice(spec, *how),
            said.source,
            Some(327),
        )
    };
    out.deadline = said.first;
    out.reckoned_end = said.reckoned_end;
    Some(out)
}

/// Whether an asset only shows that something is there: a function or a table
/// in a program or a library, a call in source code, an offer of a program.
fn only_at_hand(asset: &Asset) -> bool {
    matches!(
        crate::plan::evidence(asset),
        "referenced" | "declared" | "linked" | "offered" | "mentioned"
    )
}

/// What the file said about each algorithm that this tool does not know.
fn unknown_labels(parts: &[&AlgorithmSpec]) -> Vec<String> {
    let mut labels: Vec<String> = parts
        .iter()
        .filter(|spec| spec.family == Family::Unknown)
        .map(|spec| {
            spec.label
                .clone()
                .unwrap_or_else(|| "an algorithm the file does not name".to_string())
        })
        .collect();
    labels.sort();
    labels.dedup();
    labels
}

/// What a file names and this tool does not know, where the reader kept it
/// as a fact of the asset (a property whose name ends in `.notRecognised`):
/// names in settings, the function of a key derivation, the digest of a
/// signature. With it stand the links of an asset in a document that
/// disagree with one another.
fn names_not_recognised(asset: &Asset) -> Vec<String> {
    asset
        .properties
        .iter()
        .filter(|(name, _)| name.ends_with(".notRecognised"))
        .map(|(_, value)| format!("{value}, which this tool does not know"))
        .chain(asset.properties.get(crate::ingest::LINKS_DISAGREE).cloned())
        .chain(
            asset
                .properties
                .get(crate::readers::jose::ALG_CONTRADICTS_KEY)
                .cloned(),
        )
        .chain(
            asset
                .properties
                .get(crate::readers::cose::ALG_CONTRADICTS_KEY)
                .cloned(),
        )
        .collect()
}

/// The algorithm of a signature together with the hash that the signature
/// itself states (`openpgp.hash`), where the entry of the algorithm carries
/// none. OpenPGP signs a hash of the data with EdDSA and with the
/// post-quantum algorithms too, and the entry `Ed25519`, which stands for the
/// keys of that algorithm as well, cannot hold it. `None` where the entry
/// says all there is to say.
pub(super) fn signature_over(asset: &Asset, spec: &AlgorithmSpec) -> Option<AlgorithmSpec> {
    let AssetKind::Material(material) = &asset.kind else {
        return None;
    };
    if material.kind != MaterialType::Signature || spec.digest.is_some() {
        return None;
    }
    let stated = asset
        .properties
        .get(crate::readers::openpgp::SIGNATURE_HASH)?;
    let mut over = spec.clone();
    over.digest = Some(crate::knowledge::names::digest(stated)?);
    Some(over)
}

/// The algorithms that the links of an asset name for one role beside the
/// one it is judged by, where its links disagree: none of them is passed
/// over.
fn other_links<'a>(
    inv: &'a Inventory,
    asset: &Asset,
    related: &[crate::model::Related],
    role: &str,
    judged: Option<&str>,
) -> Vec<&'a AlgorithmSpec> {
    let of_a_key = matches!(asset.kind, AssetKind::Material(_)) || role == "publicKey";
    let spec = |reference: &str| match &inv.get(reference)?.kind {
        AssetKind::Algorithm(a) => Some(&a.spec),
        AssetKind::Material(m) => spec_of(inv, m.algorithm.as_deref()),
        _ => None,
    };
    let held = judged.and_then(spec);
    related
        .iter()
        .filter(|link| crate::ingest::is_role(&link.role, role))
        .filter(|link| judged != Some(link.reference.as_str()))
        .filter_map(|link| spec(&link.reference))
        .filter(|other| held.is_none_or(|held| held.beside(other, of_a_key) != Beside::Same))
        .collect()
}

/// The dates of Executive Order 14412, section 4(b), beside those of NIST:
/// agencies "transition all HVAs and high impact systems to use PQC for key
/// establishment by December 31, 2030" and "for digital signatures by December
/// 31, 2031" (repeated in OMB M-26-15). No file
/// says whether a system is one of these: the sentence names whom it is for.
const ORDER_KEYS: &str = " For high value assets and high impact systems of US federal agencies, \
                          Executive Order 14412 sets 31 December 2030 (key establishment).";
const ORDER_SIGNATURES: &str = " For high value assets and high impact systems of US federal \
                                agencies, Executive Order 14412 sets 31 December 2031 \
                                (signatures).";
const ORDER_BOTH: &str = " For high value assets and high impact systems of US federal agencies, \
                          Executive Order 14412 sets 31 December 2030 (key establishment) and 31 \
                          December 2031 (signatures).";
/// What to do in the meantime about a curve that is to be left first. The
/// joint statement: "Where needed as an interim step, industry should migrate
/// to algorithms that remain approved in NIST's revised cryptographic
/// algorithm guidelines."
const IN_BETWEEN: &str = " Where post-quantum algorithms are not possible yet, P-384 is the step \
                          in between.";

/// What is known of the algorithm that an asset itself names, where that is a
/// post-quantum scheme that is no standard and the file gives no other reason
/// to look at it.
fn scheme_of(asset: &Asset, spec: &AlgorithmSpec, key_like: bool) -> Option<Finding> {
    let read = asset.properties.get("read").is_none_or(|v| v != "false")
        && !asset.properties.contains_key("read.reason")
        && !asset
            .properties
            .contains_key(crate::ingest::LINK_TO_NOTHING)
        && names_not_recognised(asset).is_empty();
    read.then(|| no_standard(asset, &unknown_labels(&[spec]), key_like))
        .flatten()
}

/// The finding that says what was not identified.
fn review_of(asset: &Asset, said: &[String], key_like: bool) -> Finding {
    finding(
        asset,
        "review/not-identified",
        if key_like {
            Severity::High
        } else {
            Severity::Medium
        },
        Category::NeedsReview,
        format!("Not identified: {}.", join_names(said)),
        "Have someone look at this file. Until it is identified, treat it as if a quantum \
         computer breaks it.",
        // "Agencies are encouraged to treat as quantum-vulnerable any
        // asymmetric algorithm that is not definitively known to be
        // quantum-resistant."
        if key_like { "OMB M-26-15, note 13" } else { "" },
        None,
    )
}

/// The one finding for what was not identified about an asset: the asset
/// itself when it was not read (or when `missing` says that it names no
/// algorithm where it has to), and each of its algorithms that this tool
/// does not know, by what the file said about it. `None` when everything is
/// known. Every kind of asset goes through here, so nothing that was not
/// identified passes without a word.
fn review(
    asset: &Asset,
    parts: &[&AlgorithmSpec],
    missing: bool,
    key_like: bool,
) -> Option<Finding> {
    let unread = asset.properties.get("read").is_some_and(|v| v == "false");
    let mut said: Vec<String> = Vec::new();
    if unread || missing {
        said.push(not_read_reason(asset));
    }
    let labels = unknown_labels(parts);
    let beside = names_not_recognised(asset);
    if said.is_empty() && beside.is_empty() {
        if let Some(finding) = no_standard(asset, &labels, key_like) {
            return Some(finding);
        }
    }
    said.extend(labels);
    said.extend(beside);
    (!said.is_empty()).then(|| review_of(asset, &said, key_like))
}

/// The finding for an asset whose algorithms are all known, but for
/// post-quantum schemes that are no standard: what is known of each. `None`
/// when a name is of another kind.
fn no_standard(asset: &Asset, labels: &[String], key_like: bool) -> Option<Finding> {
    let schemes: Vec<_> = labels
        .iter()
        .map(|label| candidates::scheme(label))
        .collect::<Option<_>>()?;
    // The worst one gives the rule.
    let worst = schemes
        .iter()
        .max_by_key(|scheme| scheme.standing == Standing::Broken)?;
    let said: Vec<String> = labels
        .iter()
        .zip(&schemes)
        .map(|(label, scheme)| format!("{label} {}", scheme.what()))
        .collect();
    let broken = worst.standing == Standing::Broken;
    let (rule, severity, category, before) = if broken {
        let severity = match worst.does {
            Does::Keys => Severity::Critical,
            Does::Signs => Severity::High,
        };
        ("weak/broken-scheme", severity, Category::WeakToday, "")
    } else {
        let severity = if key_like {
            Severity::High
        } else {
            Severity::Medium
        };
        (
            "review/no-standard",
            severity,
            Category::NeedsReview,
            "Not rated: ",
        )
    };
    Some(finding(
        asset,
        rule,
        severity,
        category,
        format!("{before}{}.", said.join(". ")),
        match worst.does {
            Does::Keys => {
                "Replace it: use ML-KEM (FIPS 203), alone or in a hybrid with a classical \
                 algorithm."
            }
            Does::Signs if broken => {
                "Replace it: use ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) for signatures."
            }
            Does::Signs => {
                "Use it for tests only. For signatures use ML-DSA (FIPS 204) or SLH-DSA (FIPS 205)."
            }
        },
        worst.source(),
        broken.then_some(327),
    ))
}

/// The quantum finding of an asset that may have a part which was not
/// identified. An asset is not called post-quantum while one of the
/// algorithms it relies on is not known: every other finding stands.
fn quantum_finding_of_known(
    asset: &Asset,
    uses: &[(&AlgorithmSpec, Use)],
    signature_severity: Severity,
    unidentified: bool,
) -> Option<Finding> {
    quantum_finding(asset, uses, signature_severity)
        .filter(|found| !(unidentified && found.rule == "quantum/post-quantum"))
}

/// The quantum findings of a name that is not read as a whole: one for
/// each use that its standing parts state (`classify::standing`), so that
/// what each part gives stays (`P-192-DH`: the harvest of DH beside the
/// key of P-192). Never `quantum/post-quantum`: the name is not identified.
fn quantum_findings_of_parts(
    asset: &Asset,
    parts: &[(&AlgorithmSpec, Use)],
    signature_severity: Severity,
) -> Vec<Finding> {
    [Use::Confidentiality, Use::Unstated, Use::Signature]
        .into_iter()
        .filter_map(|wanted| {
            let same: Vec<(&AlgorithmSpec, Use)> = parts
                .iter()
                .copied()
                .filter(|(_, how)| {
                    *how == wanted || (wanted == Use::Confidentiality && how.as_confidentiality())
                })
                .collect();
            quantum_finding_of_known(asset, &same, signature_severity, true)
        })
        .collect()
}

/// The quantum findings of an asset that relies on several algorithms, each
/// with its use: one for each use that a quantum computer breaks, so that
/// the key exchange and the signature of a cipher suite are each said for
/// what they are. Where it breaks none, the one finding for all of them.
fn quantum_findings_by_use(
    asset: &Asset,
    uses: &[(&AlgorithmSpec, Use)],
    signature_severity: Severity,
    unidentified: bool,
) -> Vec<Finding> {
    // The RSA key that authenticates the server of a suite with RSA key
    // exchange is the key that the exchange encrypts to: an algorithm of
    // unstated use of which the key exchange says more is said once.
    let uses: Vec<(&AlgorithmSpec, Use)> = uses
        .iter()
        .copied()
        .filter(|(spec, how)| {
            *how != Use::Unstated
                || !uses.iter().any(|(other, how)| {
                    how.as_confidentiality() && classify::says_more(other, spec)
                })
        })
        .collect();
    let uses = uses.as_slice();
    let broken = uses
        .iter()
        .any(|(spec, _)| quantum(spec) == Quantum::Vulnerable || !standing(spec).is_empty());
    if broken {
        quantum_findings_of_parts(asset, uses, signature_severity)
    } else {
        quantum_finding_of_known(asset, uses, signature_severity, unidentified)
            .into_iter()
            .collect()
    }
}

fn join_names(names: &[String]) -> String {
    match names {
        [] => String::new(),
        [one] => one.clone(),
        [first, second] => format!("{first} and {second}"),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

/// Findings for the weaknesses an algorithm has today, worded for the asset
/// that relies on it.
fn weakness_findings(asset: &Asset, spec: &AlgorithmSpec, role: &str, out: &mut Vec<Finding>) {
    for w in weaknesses(spec) {
        if w.rule == classify::RSA_ENCRYPTION_PADDING && exchanges_a_session_key(asset) {
            continue;
        }
        let category = if w.rule == "pq/pre-standard" {
            Category::PostQuantum
        } else {
            Category::WeakToday
        };
        let message = if role.is_empty() {
            w.why.clone()
        } else {
            format!("{role}: {}", w.why)
        };
        // A limit is raised, and no key is replaced.
        let limit = w.rule == "weak/key-size" && asset.properties.contains_key("schannel.section");
        let (message, advice) = if limit && spec.class() != Class::Symmetric {
            let why = "The settings let key exchanges of this size in";
            (
                format!("{why}: {message}"),
                "Set the smallest size (ClientMinKeyBitLength, and for Diffie-Hellman \
                 ServerMinKeyBitLength too) to 2048 or more.",
            )
        } else {
            (message, w.advice)
        };
        let mut f = finding(
            asset, w.rule, w.severity, category, message, advice, w.source, w.cwe,
        );
        // One rule fires once per asset, however many of its algorithms
        // match.
        if out
            .iter()
            .any(|have| have.asset == f.asset && have.rule == f.rule && have.message == f.message)
        {
            continue;
        }
        f.location = asset.occurrences.first().cloned();
        out.push(f);
    }
    for hash in hashes_that_end(spec) {
        hash_end_finding(asset, &spec.name(), hash, role, out);
    }
    if let Some(bits) = spec
        .key_bits
        .map(u64::from)
        .filter(|bits| hmac_key_ends(spec, *bits))
    {
        out.push(hmac_key_end_finding(asset, &spec.name(), bits, role));
    }
}

/// Whether RSA in this entry is the key exchange of a TLS cipher suite. The
/// rule for the padding of RSA encryption is about data and keys that are
/// encrypted, and its advice (another padding) cannot be followed in TLS.
fn exchanges_a_session_key(asset: &Asset) -> bool {
    match &asset.kind {
        AssetKind::Protocol(protocol) => {
            protocol.kind != ProtocolType::Other
                || !protocol.cipher_suites.is_empty()
                || protocol
                    .related
                    .iter()
                    .any(|link| crate::ingest::is_role(&link.role, "keyExchange"))
        }
        AssetKind::Algorithm(_) => {
            let name = asset.name.trim();
            name.starts_with("TLS_")
                || name.starts_with("SSL_")
                || tls_names::suite_name(name).is_some()
        }
        _ => false,
    }
}

/// The finding for the padding that a file states beside a key (`alg` of a
/// JSON Web Key). The key itself stays a plain RSA key, the same as in any
/// other file, so the finding is only for the places that state the padding.
fn padding_beside_a_key(
    inv: &Inventory,
    asset: &Asset,
    material: &MaterialAsset,
    out: &mut Vec<Finding>,
) {
    for link in &material.related {
        if !crate::ingest::is_role(&link.role, "keyEncryptionAlgorithm")
            || out
                .iter()
                .any(|f| f.rule == classify::RSA_ENCRYPTION_PADDING)
        {
            continue;
        }
        let Some((stated, spec)) = inv
            .get(&link.reference)
            .and_then(|stated| Some((stated, stated.spec()?)))
        else {
            continue;
        };
        // The size of the key is judged with the key.
        let mut found = Vec::new();
        weakness_findings(asset, spec, "", &mut found);
        found.retain(|f| f.rule == classify::RSA_ENCRYPTION_PADDING);
        for f in &mut found {
            f.only_where(asset, |place| {
                stated.occurrences.iter().any(|at| {
                    (&at.location, at.line, &at.symbol)
                        == (&place.location, place.line, &place.symbol)
                })
            });
        }
        out.append(&mut found);
    }
}

/// The rule for a hash function whose end NIST has set. It is a stage of its
/// own in a plan.
pub const HASH_FUNCTION_ENDS: &str = "lifecycle/hash-function-ends";

/// The most algorithms named in the finding about the end of a hash function.
const MAX_NAMED: usize = 8;

/// The end that NIST has set for a hash function. An asset has one finding for
/// SHA-1 and one for the others, which names the algorithms that use it.
fn hash_end_finding(asset: &Asset, name: &str, hash: HashAlg, role: &str, out: &mut Vec<Finding>) {
    let (why, source, cwe) = if hash == HashAlg::Sha1 {
        (
            "NIST deprecates SHA-1 outside signatures for new protection, and disallows it there \
             after 2030.",
            NIST_TRANSITIONS,
            Some(328),
        )
    } else {
        (
            "NIST deprecates hash functions with 112 bits of security for new protection, and \
             disallows them there after 2030.",
            NIST_TRANSITIONS,
            None,
        )
    };
    let start = if role.is_empty() {
        why.to_string()
    } else {
        format!("{role}: {why}")
    };
    let have = out.iter_mut().find(|have| {
        have.asset == asset.bom_ref
            && have.rule == HASH_FUNCTION_ENDS
            && have.message.starts_with(&start)
    });
    if let Some(have) = have {
        let names = have
            .message
            .get(start.len()..)
            .and_then(|rest| rest.strip_prefix(" Here: ")?.strip_suffix('.'))
            .unwrap_or_default();
        let count = names.split(", ").count();
        if names.split(", ").any(|known| known == name) || count > MAX_NAMED {
            return;
        }
        let next = if count == MAX_NAMED {
            "and others"
        } else {
            name
        };
        have.message = format!("{start} Here: {names}, {next}.");
        return;
    }
    let mut found = finding(
        asset,
        HASH_FUNCTION_ENDS,
        Severity::Low,
        Category::Lifecycle,
        format!("{start} Here: {name}."),
        "Move to SHA-256 or stronger before then.",
        source,
        cwe,
    );
    found.deadline = Some(Deadline {
        deprecated_after: Some(YEAR_OF_THE_TABLE),
        disallowed_after: Some(2030),
    });
    out.push(found);
}

/// The end that NIST has set for a key of an HMAC below 128 bits.
fn hmac_key_end_finding(asset: &Asset, name: &str, bits: u64, role: &str) -> Finding {
    let before = if role.is_empty() {
        String::new()
    } else {
        format!("{role}: ")
    };
    let mut found = finding(
        asset,
        HASH_FUNCTION_ENDS,
        Severity::Low,
        Category::Lifecycle,
        format!(
            "{before}{name} runs with a key of {bits} bits. NIST accepts an HMAC key below 128 \
             bits until the end of 2030, and disallows it for new protection after that."
        ),
        "Use a random key of at least 128 bits before then.",
        NIST_TRANSITIONS,
        Some(326),
    );
    found.deadline = Some(Deadline {
        deprecated_after: None,
        disallowed_after: Some(2030),
    });
    found
}

/// Why an asset was not identified or not read.
fn not_read_reason(asset: &Asset) -> String {
    asset
        .properties
        .get("read.reason")
        .or_else(|| asset.properties.get(crate::ingest::LINK_TO_NOTHING))
        .cloned()
        .unwrap_or_else(|| match asset.basis {
            Basis::Assumed => "what it holds was not read from its structure".to_string(),
            _ => "its algorithm was not identified".to_string(),
        })
}

/// A finding for an asset that was not identified or not read.
fn needs_review(asset: &Asset, key_like: bool) -> Finding {
    review_of(asset, &[not_read_reason(asset)], key_like)
}

fn iterations(asset: &Asset) -> Option<u64> {
    asset
        .properties
        .get("protection.kdf.iterations")
        .and_then(|v| v.parse().ok())
}

fn used_for_confidentiality(asset: &Asset) -> Option<bool> {
    match asset
        .properties
        .get("key.usedForConfidentiality")
        .map(String::as_str)
    {
        Some("true") => Some(true),
        Some("false") => Some(false),
        _ => None,
    }
}

/// How a key is used: what its certificate or key flags say, else what its
/// algorithm says.
fn key_use(asset: &Asset, spec: &AlgorithmSpec) -> Use {
    match used_for_confidentiality(asset) {
        Some(true) => Use::Confidentiality,
        Some(false) => match stated_use(spec) {
            Use::Unstated | Use::SignsOrEncrypts => Use::Signature,
            stated => stated,
        },
        None => stated_use(spec),
    }
}

/// How an algorithm is used: what it says itself, or for RSA without a padding,
/// which signs and encrypts alike, what the calls say.
fn algorithm_use(asset: &Asset, spec: &AlgorithmSpec) -> Use {
    let AssetKind::Algorithm(own) = &asset.kind else {
        return stated_use(spec);
    };
    let does = |all: &[Function]| all.iter().any(|one| own.functions.contains(one));
    if spec.rsa_scheme != Some(RsaScheme::NoPadding) {
        stated_use(spec)
    } else if does(&[Function::Encrypt, Function::Decrypt]) {
        Use::Confidentiality
    } else if does(&[Function::Sign, Function::Verify]) {
        Use::Signature
    } else {
        stated_use(spec)
    }
}

/// The names of what locks a private key: of the ciphers and of the functions
/// that make their keys. The copies of a key can differ in it.
fn locks_of_copies(inv: &Inventory, asset: &Asset) -> Vec<String> {
    let AssetKind::Material(key) = &asset.kind else {
        return Vec::new();
    };
    if key.kind != MaterialType::PrivateKey {
        return Vec::new();
    }
    let by_role = key
        .related
        .iter()
        .filter(|related| related.role == LOCKS_A_COPY || related.role == "keyDerivation")
        .map(|related| &related.reference);
    let cipher = key.secured_by.iter().filter_map(|by| by.algorithm.as_ref());
    cipher
        .chain(by_role)
        .filter_map(|reference| Some(inv.get(reference)?.spec()?.name()))
        .collect()
}

/// The rounds that a note states: `1000 iterations: call in source code`,
/// `encrypted (AES-256-CBC, PBKDF2-SHA-1, 1000 iterations)`.
fn rounds_of(place: &Occurrence) -> Option<u64> {
    let (before, _) = place.context.as_deref()?.split_once(" iteration")?;
    let rounds = before.rsplit(|sign: char| !sign.is_ascii_digit()).next()?;
    rounds.parse().ok()
}

/// Whether the note of a place holds a name or words, and not only as a part
/// of longer ones: `SHA-1` does not stand in `SHA-1-96`.
fn notes(place: &Occurrence, words: &str) -> bool {
    let Some(note) = place.context.as_deref() else {
        return false;
    };
    let of_a_name = |sign: char| sign.is_alphanumeric() || sign == '-' || sign == '_';
    note.match_indices(words).any(|(at, _)| {
        let before = note.get(..at).and_then(|text| text.chars().next_back());
        let behind = note
            .get(at + words.len()..)
            .and_then(|text| text.chars().next());
        !before.is_some_and(of_a_name) && !behind.is_some_and(of_a_name)
    })
}

/// The rounds of one key derivation, out of the property that says them for
/// each: `PBKDF2-SHA-256: 200000; PBKDF2-SHA-1: 100`.
fn rounds_by_function(all: &str, function: &AlgorithmSpec) -> Option<u64> {
    let name = function.name();
    all.split("; ")
        .filter_map(|one| one.rsplit_once(": "))
        .find(|(of, _)| *of == name)
        .and_then(|(_, rounds)| rounds.parse().ok())
}

/// Too few rounds in what makes a key of a password: in `kdfs`, and in what
/// makes the key of the integrity check of a keystore. A guesser tries the
/// password where it is cheapest. Each count is said with its own function.
fn low_iteration_finding(
    asset: &Asset,
    kdfs: &[&AlgorithmSpec],
    integrity: &[&AlgorithmSpec],
    out: &mut Vec<Finding>,
) {
    let first = kdfs.first().copied();
    if let Some(kdf) = first.filter(|kdf| {
        asset.basis == Basis::Mentioned && matches!(kdf.family, Family::Pbkdf2 | Family::Pbkdf1)
    }) {
        if iterations(asset).is_some() {
            few_rounds_finding(asset, kdf, out);
        }
        return;
    }
    // The rounds of a specification for PKCS #5 or PKCS #12 whose algorithm
    // stands elsewhere: every one of these counts them alike.
    let unnamed = |kdf: &AlgorithmSpec| *kdf == AlgorithmSpec::unknown(code::UNNAMED_DERIVATION);
    // Office, PDF and 7z repeat a plain hash function.
    let counted = |kdf: &AlgorithmSpec| {
        matches!(
            kdf.family,
            Family::Pbkdf2 | Family::Pbkdf1 | Family::Pkcs12Kdf
        ) || kdf.class() == Class::Hash
            || unnamed(kdf)
    };
    let times = |count: u64| match count {
        1 => "1 iteration".to_string(),
        _ => format!("{count} iterations"),
    };
    let too_few = |place: &Occurrence| rounds_of(place).filter(|n| *n < MIN_ITERATIONS);
    let mut few: Vec<String> = Vec::new();
    if let Some(all) = asset.properties.get(ROUNDS_BY_FUNCTION) {
        for kdf in kdfs.iter().filter(|kdf| counted(kdf)) {
            let rounds = rounds_by_function(all, kdf).filter(|n| *n < MIN_ITERATIONS);
            few.extend(rounds.map(|n| format!("{} with {}", kdf.name(), times(n))));
        }
    } else if let (Some(name), Some(count)) = (
        match first {
            Some(kdf) if unnamed(kdf) => {
                Some("a key derivation that is not named here,".to_string())
            }
            Some(kdf) => counted(kdf).then(|| kdf.name()),
            // A round of AES costs less than one of PBKDF2.
            None => (asset.properties.get("protection.kdf").map(String::as_str)
                == Some(containers::AES_KDF))
            .then(|| "AES-KDF of KeePass".to_string()),
        },
        iterations(asset).filter(|n| *n < MIN_ITERATIONS),
    ) {
        let most = asset.occurrences.iter().filter_map(too_few).max();
        let count = match most.filter(|most| *most > count) {
            Some(most) => format!("{count} to {most} iterations"),
            None => times(count),
        };
        few.push(format!("{name} with {count}"));
    }
    let of_the_check = asset
        .properties
        .get("keystore.integrity.iterations")
        .and_then(|n| n.parse().ok())
        .filter(|n| *n < MIN_ITERATIONS);
    if let (Some(kdf), Some(count)) = (integrity.iter().find(|kdf| counted(kdf)), of_the_check) {
        few.push(format!(
            "{} with {} for the integrity check",
            kdf.name(),
            times(count)
        ));
    }
    if few.is_empty() {
        return;
    }
    let mut found = finding(
        asset,
        "protection/low-iteration-count",
        Severity::Medium,
        Category::Protection,
        format!(
            "The password-based protection uses {}, below the recommended minimum of \
             {MIN_ITERATIONS}.",
            few.join(" and ")
        ),
        "Re-protect with a much higher iteration count, or with scrypt or Argon2.",
        "NIST SP 800-132, section 5.2: a minimum iteration count of 1,000",
        Some(916),
    );
    found.only_where(asset, |place| too_few(place).is_some());
    out.push(found);
}

/// Data at rest that is not encrypted, though its container or a setting says
/// otherwise. The reader says why.
fn not_encrypted_finding(asset: &Asset, out: &mut Vec<Finding>) {
    if let Some(why) = asset.properties.get("container.noEncryption") {
        out.push(finding(
            asset,
            "weak/no-encryption",
            Severity::Critical,
            Category::WeakToday,
            format!("{why}."),
            "Encrypt the whole volume, with a cipher such as AES-256-XTS. A change that was \
             begun has to run to its end (cryptsetup reencrypt, manage-bde -resume).",
            "",
            Some(311),
        ));
    }
}

/// An encrypted volume whose key stands beside the data in the clear.
/// `encrypted`: whether anything in it is.
fn open_volume_finding(asset: &Asset, encrypted: bool, out: &mut Vec<Finding>) {
    let has = |name: &str| asset.properties.contains_key(name);
    let open = asset
        .properties
        .get("protection")
        .is_some_and(|p| p == "none");
    if !open || (has("container.noEncryption") && !encrypted) {
        return;
    }
    let (advice, source) = if has("bitlocker.keyProtectors") {
        (
            "Resume the protection where it was suspended. On a new computer Windows keeps this \
             key until there is a TPM protector and the recovery key is backed up: sign in with \
             an account that can keep it, or turn BitLocker on by hand.",
            "Microsoft, Suspend-BitLocker; BitLocker device encryption",
        )
    } else if has("luks.keySlots.active") {
        (
            "Lock the key again with a cipher (cryptsetup luksConvertKey --keyslot-cipher).",
            "",
        )
    } else {
        // No volume: a document, for example, whose settings for encryption
        // encrypt nothing.
        return;
    };
    out.push(finding(
        asset,
        "protection/unencrypted-volume-key",
        Severity::High,
        Category::Protection,
        "The key of the volume is stored beside the data in the clear: anyone who has the disk \
         or a copy of it can read the data."
            .to_string(),
        advice,
        source,
        Some(312),
    ));
}

/// The rounds of a call in program code. A key file has the rounds that the
/// program set which wrote it, and is said with the file: this is where a
/// program sets them.
fn few_rounds_finding(asset: &Asset, spec: &AlgorithmSpec, out: &mut Vec<Finding>) {
    let few = |count: &u64| *count < TYPICAL_ITERATIONS;
    let mut counts: BTreeSet<u64> = asset.occurrences.iter().filter_map(rounds_of).collect();
    let by_place = !counts.is_empty();
    counts.extend(iterations(asset).filter(|_| !by_place));
    counts.retain(few);
    let (Some(least), Some(most)) = (counts.first(), counts.last()) else {
        return;
    };
    let count = if least == most {
        least.to_string()
    } else {
        format!("{least} to {most}")
    };
    let (severity, minimum) = if *least < MIN_ITERATIONS {
        (
            Severity::Medium,
            format!("NIST SP 800-132 asks for at least {MIN_ITERATIONS}, and "),
        )
    } else {
        (Severity::Low, String::new())
    };
    let mut found = finding(
        asset,
        "protection/low-iteration-count",
        severity,
        Category::Protection,
        format!(
            "{} is called with {count} iterations: {minimum}for passwords NIST called at least \
             {TYPICAL_ITERATIONS} typical in 2017. Computers have become faster since. What the \
             call protects is not known here.",
            spec.name()
        ),
        "Where it protects a password, use a much higher iteration count, or scrypt or Argon2.",
        "NIST SP 800-132, section 5.2: at least 1,000 iterations; NIST SP 800-63B (2017), \
         section 5.1.1.2: typically at least 10,000",
        Some(916),
    );
    if by_place {
        found.only_where(asset, |place| rounds_of(place).as_ref().is_some_and(few));
    }
    out.push(found);
}

/// The finding for stored passwords with few rounds. A standard or the manual
/// of the scheme names a number for PBKDF2 and for the schemes on SHA-2 and
/// SM3 of crypt(5). None does for bcrypt, scrypt, yescrypt and Argon2. A
/// single round has the finding for one pass.
fn few_rounds_of_passwords(asset: &Asset, spec: &AlgorithmSpec) -> Option<Finding> {
    let of = |name: &str| asset.properties.get(name).map(String::as_str);
    let count: u64 = of("passwordHash.lowestCost")?.parse().ok()?;
    if count <= 1 {
        return None;
    }
    let crypt = matches!(
        of("passwordHash.scheme"),
        Some("sha256crypt" | "sha512crypt" | "sm3crypt")
    );
    let (severity, name, why, source) = if spec.family == Family::Pbkdf2 && count < MIN_ITERATIONS {
        (
            Severity::Medium,
            spec.name(),
            format!(
                "NIST SP 800-132 asks for at least {MIN_ITERATIONS}, and for passwords NIST \
                 called at least {TYPICAL_ITERATIONS} typical in 2017"
            ),
            "NIST SP 800-132, section 5.2: at least 1,000 iterations; NIST SP 800-63B (2017), \
             section 5.1.1.2: typically at least 10,000",
        )
    } else if spec.family == Family::Pbkdf2 && count < TYPICAL_ITERATIONS {
        (
            Severity::Low,
            spec.name(),
            format!("for passwords NIST called at least {TYPICAL_ITERATIONS} typical in 2017"),
            "NIST SP 800-63B (2017), section 5.1.1.2: typically at least 10,000 iterations",
        )
    } else if crypt && count <= CRYPT_DEFAULT_ROUNDS {
        let name = match spec.family {
            Family::Sha256Crypt => "SHA-256 crypt",
            Family::Sha512Crypt => "SHA-512 crypt",
            _ => "SM3 crypt",
        };
        (
            Severity::Low,
            name.to_string(),
            format!(
                "the manual of the scheme calls its default of {CRYPT_DEFAULT_ROUNDS} too low for \
                 modern hardware"
            ),
            "crypt(5) of libxcrypt: \"The default processing cost parameter is 5000, which is too \
             low for modern hardware\"",
        )
    } else {
        return None;
    };
    Some(finding(
        asset,
        "protection/low-iteration-count",
        severity,
        Category::Protection,
        format!(
            "Passwords are stored with {name} and {count} iterations, the lowest count among \
             them: {why}. Computers have become faster since."
        ),
        "Set a much higher count where new hashes are made, or use yescrypt, Argon2id or scrypt \
         there. An old hash is replaced when its password is entered or set again.",
        source,
        Some(916),
    ))
}

/// The findings of settings that change what every program on a computer or
/// every user of a system gets: the switches of OpenSSL for signatures over
/// SHA-1 and for its retired algorithms, and the form in which SAP stores
/// passwords.
fn for_every_program(asset: &Asset, out: &mut Vec<Finding>) {
    let set = |name: &str, to: &str| asset.properties.get(name).is_some_and(|v| v == to);
    if set(tools::SHA1_SIGNATURES, tools::ALLOWED) {
        out.push(finding(
            asset,
            "weak/sha1-signature",
            Severity::Medium,
            Category::WeakToday,
            "The settings let every program that uses this OpenSSL make and accept signatures \
             over SHA-1, for which collisions have been found."
                .to_string(),
            "Take out rh-allow-sha1-signatures, or set it to no, once nothing needs such a \
             signature.",
            "NIST SP 800-131A Rev. 2, Table 8: SHA-1 is disallowed for digital signature \
             generation",
            Some(328),
        ));
    }
    if set(crate::readers::sequoia::SHA1_SIGNATURES, "accepted") {
        out.push(finding(
            asset,
            "weak/sha1-signature",
            Severity::Medium,
            Category::WeakToday,
            "The policy lets programs accept signatures over SHA-1, for which collisions have \
             been found."
                .to_string(),
            "Set sha1.collision_resistance to \"never\" once everything is signed over SHA-256 or \
             stronger.",
            "NIST SP 800-131A Rev. 2, Table 8: SHA-1 is legacy use for digital signature \
             verification",
            Some(328),
        ));
    }
    if set(tools::LEGACY_PROVIDER, tools::SWITCHED_ON) {
        out.push(finding(
            asset,
            "weak/legacy-cipher",
            Severity::Low,
            Category::WeakToday,
            "The settings switch on the legacy provider of OpenSSL, which brings back retired \
             algorithms such as MD4, RC4, DES, CAST and Blowfish. Whether a program uses one of \
             them is not known."
                .to_string(),
            "Take the legacy provider out once nothing needs it.",
            "OpenSSL, OSSL_PROVIDER-legacy(7)",
            Some(327),
        ));
    }
    if let Some(old) = asset
        .properties
        .get(crate::readers::sap::OLD_HASHES)
        .filter(|value| value.contains("are made") && !value.starts_with("no "))
    {
        out.push(finding(
            asset,
            "weak/password-hash",
            if old == crate::readers::sap::ONLY_OLD {
                Severity::High
            } else {
                Severity::Medium
            },
            Category::WeakToday,
            format!(
                "Passwords are stored for old systems too: {old}. A hash of the old form holds \
                 only the first eight characters of a password, in capital letters, and so is \
                 far easier to try out."
            ),
            "Set login/password_downwards_compatibility to 0 once no old system needs these \
             hashes, and remove those that are stored.",
            "SAP Help Portal, Profile Parameters for Logon and Password",
            Some(916),
        ));
    }
}

/// The finding for a file that holds the password of a key store.
fn stored_password(asset: &Asset, opens: &str) -> Finding {
    let store = asset.properties.get(stored_password::OPENS_FILE);
    finding(
        asset,
        "protection/password-beside-keys",
        if store.is_some() {
            Severity::High
        } else {
            Severity::Low
        },
        Category::Protection,
        match store {
            Some(files) => format!(
                "The password of a key store is kept in a file beside it ({files}): whoever can \
                 read both files has the keys."
            ),
            None => format!(
                "By its name this file holds the password of {opens}. The key store was not \
                 found beside it in this scan. Whoever can read both files has the keys."
            ),
        },
        "Let only the account of the server read the two files, leave the password file out of \
         backups and images, or keep the keys in a hardware module or a key management service.",
        "",
        Some(257),
    )
}

/// A key that only version 1 of the SSH protocol uses: a file with one, or a
/// command that makes one (`ssh-keygen -t rsa1`).
fn key_of_ssh_1_finding(asset: &Asset) -> Option<Finding> {
    asset
        .properties
        .get("ssh.protocolVersion")
        .filter(|version| *version == "1")?;
    Some(finding(
        asset,
        "weak/protocol-version",
        Severity::High,
        Category::WeakToday,
        "The key is one for version 1 of the SSH protocol. That version keeps the data from being \
         changed only by a CRC-32 inside the encryption, and OpenSSH took it out in version 7.6."
            .to_string(),
        "Remove the key and version 1 on both sides, and make a key for version 2.",
        "draft-ylonen-ssh-protocol-00 (the packets of version 1); the notes of OpenSSH 7.6",
        Some(327),
    ))
}

/// An RSA key with a public exponent that is not one for a new key. A private
/// key is judged by its public half where that has an entry.
fn exponent_finding(inv: &Inventory, asset: &Asset) -> Option<Finding> {
    use crate::readers::keys;
    let exponent = asset.properties.get(keys::EXPONENT)?.as_str();
    if crate::plan::public_half(asset).is_some_and(|half| inv.get(half).is_some()) {
        return None;
    }
    let (severity, why) = match exponent {
        "1" => (
            Severity::High,
            "With it every message is encrypted to itself, and every text is its own signature: \
             the key protects nothing, whatever its size.",
        ),
        keys::EVEN => (
            Severity::High,
            "No private exponent belongs to such a number: it is no working RSA key, whatever \
             its size.",
        ),
        small if small.bytes().all(|byte| byte.is_ascii_digit()) => (
            Severity::Low,
            "FIPS 186-5 (section 5.4 and appendix A.1.1) and SP 800-56B Rev. 2 (section 6.2.1) \
             ask for more than 2^16. With a small one, a mistake in the padding is easier to \
             use.",
        ),
        _ => (
            Severity::Low,
            "FIPS 186-5 (section 5.4 and appendix A.1.1) and SP 800-56B Rev. 2 (section 6.2.1) \
             ask for less than 2^256. An exponent this large can belong to a small private one, \
             which can be computed from the public key.",
        ),
    };
    let advice = if severity == Severity::High {
        "Replace the key now, and find out what made it."
    } else {
        "Make the next key with the exponent 65,537."
    };
    Some(finding(
        asset,
        "weak/rsa-exponent",
        severity,
        Category::WeakToday,
        format!("The public exponent of this RSA key is {exponent}. {why}"),
        advice,
        "FIPS 186-5, section 5.4 (e) and appendix A.1.1; NIST SP 800-56B Rev. 2, section 6.2.1",
        Some(326),
    ))
}

fn material_findings(
    inv: &Inventory,
    asset: &Asset,
    carried: &JudgedWith<'_>,
    out: &mut Vec<Finding>,
) {
    let AssetKind::Material(material) = &asset.kind else {
        return;
    };
    if let Some(opens) = asset.properties.get(stored_password::OPENS) {
        out.push(stored_password(asset, opens));
        return;
    }
    let own = spec_of(inv, material.algorithm.as_deref());
    let related = |role: &str| -> Vec<&AlgorithmSpec> {
        material
            .related
            .iter()
            .filter(|r| r.role == role)
            .filter_map(|r| spec_of(inv, Some(&r.reference)))
            .collect()
    };
    let unread = asset.properties.get("read").is_some_and(|v| v == "false");
    match material.kind {
        MaterialType::PrivateKey
        | MaterialType::PublicKey
        | MaterialType::Key
        | MaterialType::SecretKey => {
            // A public key that a certificate carries, or that is the public
            // half of a private key in the inventory, is assessed there.
            if material.kind == MaterialType::PublicKey && !carried.is_alone_somewhere(asset) {
                return;
            }
            out.extend(key_of_ssh_1_finding(asset));
            if material.kind == MaterialType::SecretKey {
                // A symmetric key: it may name no algorithm, and a quantum
                // computer does not break it.
                if asset
                    .properties
                    .get("protection")
                    .is_some_and(|p| p == "none")
                {
                    out.push(finding(
                        asset,
                        "protection/unencrypted-secret-key",
                        Severity::High,
                        Category::Protection,
                        "The secret key is stored without encryption: anyone who can read the \
                         file has the key."
                            .to_string(),
                        "Keep the key in a key management service or a hardware module, or wrap \
                         it under another key, and restrict who can read the file.",
                        "",
                        Some(312),
                    ));
                }
                // A key whose algorithm is not known, that was not read, or
                // whose file names something this tool does not know.
                let parts: Vec<&AlgorithmSpec> = own.into_iter().collect();
                out.extend(review(asset, &parts, false, true));
                // A name that is not read as a whole keeps its weak words.
                if let Some(spec) = own.filter(|_| !unread) {
                    weakness_findings(asset, spec, "", out);
                }
                if !unread {
                    out.extend(short_secret_key(asset, material.size_bits, own));
                    // Where the entry of the HMAC has no size, the key has.
                    if let (Some(spec), Some(bits)) = (own, material.size_bits) {
                        if spec.key_bits.is_none() && hmac_key_ends(spec, bits) {
                            out.push(hmac_key_end_finding(asset, &spec.name(), bits, ""));
                        }
                    }
                }
                return;
            }
            let Some(spec) = own else {
                out.push(needs_review(asset, true));
                return;
            };
            // What protects a private key: its cipher and key derivation.
            let protecting: Vec<&AlgorithmSpec> = if material.kind == MaterialType::PrivateKey {
                material
                    .secured_by
                    .as_ref()
                    .and_then(|p| spec_of(inv, p.algorithm.as_deref()))
                    .into_iter()
                    .chain(related(LOCKS_A_COPY))
                    .chain(related("keyDerivation"))
                    .collect()
            } else {
                Vec::new()
            };
            // One finding for everything that was not identified: the key
            // itself, and a cipher or key derivation of its protection.
            let mut said: Vec<String> = Vec::new();
            if spec.family == Family::Unknown || unread {
                said.push(not_read_reason(asset));
            }
            said.extend(unknown_labels(&protecting));
            said.extend(names_not_recognised(asset));
            // The key itself, alone, may be of a scheme of which more is known.
            let scheme = (said.len() == 1)
                .then(|| scheme_of(asset, spec, true))
                .flatten();
            if let Some(scheme) = scheme {
                out.push(scheme);
            } else if !said.is_empty() {
                out.push(review_of(asset, &said, true));
            }
            let labeled = material.kind == MaterialType::PrivateKey
                && asset
                    .properties
                    .get("key.familyFromLabel")
                    .is_some_and(|v| v == "true");
            let others = other_links(
                inv,
                asset,
                &material.related,
                "algorithm",
                material.algorithm.as_deref(),
            );
            if spec.family != Family::Unknown && (!unread || labeled) {
                let how = key_use(asset, spec);
                let mut uses = vec![(spec, how)];
                uses.extend(others.iter().map(|other| (*other, key_use(asset, other))));
                out.extend(quantum_finding_of_known(
                    asset,
                    &uses,
                    Severity::Medium,
                    !others.is_empty() || !said.is_empty(),
                ));
                for (spec, _) in uses {
                    weakness_findings(asset, spec, "", out);
                }
            } else if !unread {
                // A name that is not read as a whole keeps its weak words,
                // and the quantum findings of its standing parts.
                let parts: Vec<(&AlgorithmSpec, Use)> = standing(spec)
                    .into_iter()
                    .map(|part| (part, key_use(asset, part)))
                    .collect();
                out.extend(quantum_findings_of_parts(asset, &parts, Severity::Medium));
                weakness_findings(asset, spec, "", out);
            }
            padding_beside_a_key(inv, asset, material, out);
            if material.kind == MaterialType::PrivateKey {
                if asset
                    .properties
                    .get("protection")
                    .is_some_and(|p| p == "none")
                {
                    let mut found = finding(
                        asset,
                        "protection/unencrypted-private-key",
                        Severity::High,
                        Category::Protection,
                        "The private key is stored without encryption: anyone who can read the \
                         file has the key."
                            .to_string(),
                        "Protect the key with a strong passphrase, or keep it in a hardware \
                         module or a key management service, and restrict who can read the file.",
                        "",
                        Some(312),
                    );
                    found.only_where(asset, |place| notes(place, NOT_ENCRYPTED));
                    out.push(found);
                }
                let cipher = material
                    .secured_by
                    .as_ref()
                    .and_then(|p| spec_of(inv, p.algorithm.as_deref()));
                let kdfs = related("keyDerivation");
                let ciphers = cipher.into_iter().chain(related(LOCKS_A_COPY));
                for spec in ciphers.chain(kdfs.iter().copied()) {
                    let before = out.len();
                    weakness_findings(asset, spec, "The key's protection", out);
                    let name = spec.name();
                    for found in out.iter_mut().skip(before) {
                        found.only_where(asset, |place| notes(place, &name));
                    }
                }
                low_iteration_finding(asset, &kdfs, &[], out);
            }
        }
        MaterialType::Ciphertext => {
            let wraps = related("keyEncryptionAlgorithm");
            let uses: Vec<(&AlgorithmSpec, Use)> =
                wraps.iter().map(|s| (*s, Use::Confidentiality)).collect();
            let content = related("contentEncryptionAlgorithm");
            let key_wraps = related("keyWrapAlgorithm");
            let mut kdfs = related("keyDerivation");
            kdfs.extend(related("keyDerivationHash"));
            let integrity = related("integrityAlgorithm");
            // Every algorithm the data relies on has to be known before the
            // data is called post-quantum. A cipher, a key wrap or a key
            // derivation that was not identified is said, once.
            let parts: Vec<&AlgorithmSpec> = wraps
                .iter()
                .chain(&content)
                .chain(&key_wraps)
                .chain(&kdfs)
                .chain(&integrity)
                .copied()
                .chain(own)
                .collect();
            let unidentified = unread
                || !names_not_recognised(asset).is_empty()
                || parts.iter().any(|s| s.family == Family::Unknown);
            out.extend(review(asset, &parts, false, false));
            out.extend(quantum_finding_of_known(
                asset,
                &uses,
                Severity::Medium,
                unidentified,
            ));
            for spec in &wraps {
                weakness_findings(asset, spec, "", out);
            }
            // The traditional ZIP encryption is reported below with the
            // number of entries that use it, once.
            let counted_below = asset.properties.contains_key("container.weakEncryption");
            for spec in content.iter().chain(key_wraps.iter()) {
                if counted_below && spec.family == Family::ZipCrypto {
                    continue;
                }
                weakness_findings(asset, spec, "", out);
            }
            for spec in kdfs.iter().chain(&integrity) {
                weakness_findings(asset, spec, "", out);
            }
            low_iteration_finding(asset, &kdfs, &[], out);
            not_encrypted_finding(asset, out);
            open_volume_finding(asset, !content.is_empty(), out);
            if asset
                .properties
                .get("sevenz.keyDerivation")
                .is_some_and(|how| how == containers::PASSWORD_IS_THE_KEY)
            {
                out.push(finding(
                    asset,
                    "weak/key-derivation",
                    Severity::High,
                    Category::WeakToday,
                    "The key of the archive is the password itself: nothing slows down guessing."
                        .to_string(),
                    "Create the archive again with the usual settings of 7-Zip, which run \
                     SHA-256 over the password 524,288 times.",
                    "7-Zip source code, CPP/7zip/Crypto/7zAes.cpp",
                    Some(916),
                ));
            }
            // A container whose own format marks part of it as weakly
            // encrypted (the traditional ZIP encryption).
            if let Some(why) = asset.properties.get("container.weakEncryption") {
                out.push(finding(
                    asset,
                    "weak/legacy-cipher",
                    Severity::High,
                    Category::WeakToday,
                    format!("{why}."),
                    "Create the archive again with AES-256, or encrypt it with another tool.",
                    "Biham and Kocher, A Known Plaintext Attack on the PKZIP Stream Cipher (1994)",
                    Some(327),
                ));
            }
            if asset
                .properties
                .get("integrity")
                .is_some_and(|v| v == "none")
            {
                out.push(finding(
                    asset,
                    "weak/no-integrity",
                    Severity::Medium,
                    Category::WeakToday,
                    "The data is encrypted without integrity protection: changes to it are not \
                     detected."
                        .to_string(),
                    "Re-encrypt with authenticated encryption.",
                    "",
                    Some(353),
                ));
            }
            // Symmetric only, with a key below 256 bits: that of the content,
            // or the one that its key is encrypted with.
            if wraps.is_empty() {
                if let Some(spec) = content
                    .iter()
                    .chain(&key_wraps)
                    .find(|s| quantum(s) == Quantum::Reduced && weaknesses(s).is_empty())
                {
                    out.push(finding(
                        asset,
                        "quantum/reduced",
                        Severity::Info,
                        Category::QuantumReduced,
                        format!(
                            "Encrypted with {}. A quantum computer reduces, but does not break, \
                             a symmetric key of this size.",
                            spec.name()
                        ),
                        "No change is required by NIST. Policies such as CNSA 2.0 require \
                         256-bit keys.",
                        "",
                        None,
                    ));
                }
            }
        }
        MaterialType::Signature => {
            if asset
                .properties
                .get("jose.unsecured")
                .is_some_and(|v| v == "true")
            {
                out.push(finding(
                    asset,
                    "weak/unsigned-token",
                    Severity::High,
                    Category::WeakToday,
                    "The token's header says \"alg\": \"none\": it carries no signature, and \
                     anyone can change it."
                        .to_string(),
                    "Sign tokens, and make sure the software that reads them refuses unsigned \
                     ones.",
                    "RFC 7518, section 3.6",
                    Some(347),
                ));
            }
            // One finding for what was not identified: the algorithm of
            // the signature, the signature when it was not read (also when
            // its algorithm is known), or a part of it that the file names
            // and this tool does not know (its digest).
            let mut said: Vec<String> = Vec::new();
            if unread || own.is_some_and(|spec| spec.family == Family::Unknown) {
                said.push(not_read_reason(asset));
            }
            said.extend(names_not_recognised(asset));
            let unidentified = !said.is_empty();
            if unidentified {
                out.push(review_of(asset, &said, false));
            }
            // With the hash that the signature states by itself.
            let over = own.and_then(|spec| signature_over(asset, spec));
            let own = over.as_ref().or(own);
            if let Some(spec) = own.filter(|spec| spec.family != Family::Unknown) {
                out.extend(quantum_finding_of_known(
                    asset,
                    &[(spec, Use::Signature)],
                    Severity::Low,
                    unidentified,
                ));
                weakness_findings(asset, spec, "", out);
            } else if let Some(spec) = own {
                // A name that is not read as a whole keeps its weak words,
                // and the quantum finding of its standing parts.
                let parts: Vec<(&AlgorithmSpec, Use)> = standing(spec)
                    .into_iter()
                    .map(|part| (part, Use::Signature))
                    .collect();
                out.extend(quantum_findings_of_parts(asset, &parts, Severity::Low));
                weakness_findings(asset, spec, "", out);
            }
            for digest in related("messageDigest") {
                message_digest_findings(asset, own, digest, out);
            }
        }
        _ => {
            // Keystores, certificate requests, revocation lists.
            let kind = asset.properties.get("kind").map(String::as_str);
            match kind {
                Some("keystore") => {
                    let ciphers = related("contentEncryptionAlgorithm");
                    let derivations = related("keyDerivation");
                    let mut integrity = related("integrityAlgorithm");
                    let of_the_check = related("integrityKeyDerivation");
                    integrity.extend(&of_the_check);
                    let parts: Vec<&AlgorithmSpec> = ciphers
                        .iter()
                        .chain(derivations.iter())
                        .chain(integrity.iter())
                        .copied()
                        .collect();
                    out.extend(review(asset, &parts, false, false));
                    for spec in ciphers
                        .iter()
                        .chain(derivations.iter())
                        .chain(integrity.iter())
                    {
                        // SHA-1 as a plain integrity hash is noted by the
                        // key-derivation rules, not as a signature.
                        weakness_findings(asset, spec, "The keystore's protection", out);
                    }
                    low_iteration_finding(asset, &derivations, &of_the_check, out);
                    if asset
                        .properties
                        .get("pkcs12.mac")
                        .is_some_and(|v| v == "none")
                    {
                        out.push(finding(
                            asset,
                            "weak/no-integrity",
                            Severity::Low,
                            Category::WeakToday,
                            "The keystore has no integrity check: changes to it are not detected."
                                .to_string(),
                            "Recreate the keystore with a MAC.",
                            "",
                            Some(353),
                        ));
                    }
                }
                Some("revocation-list" | "certificate-request" | SSH_CERTIFICATE) => {
                    // What was not read or not recognised is said, also
                    // beside a known algorithm, and the asset is then not
                    // called post-quantum on the strength of that algorithm.
                    let parts: Vec<&AlgorithmSpec> = own.into_iter().collect();
                    let reviewed = review(asset, &parts, false, false);
                    let unidentified = reviewed.is_some();
                    out.extend(reviewed);
                    if let Some(spec) = own.filter(|spec| spec.family != Family::Unknown) {
                        out.extend(quantum_finding_of_known(
                            asset,
                            &[(spec, Use::Signature)],
                            Severity::Low,
                            unidentified,
                        ));
                        weakness_findings(asset, spec, "", out);
                    } else if let Some(spec) = own {
                        // A name that is not read as a whole keeps its weak
                        // words, and the quantum finding of its standing
                        // parts.
                        let parts: Vec<(&AlgorithmSpec, Use)> = standing(spec)
                            .into_iter()
                            .map(|part| (part, Use::Signature))
                            .collect();
                        out.extend(quantum_findings_of_parts(asset, &parts, Severity::Low));
                        weakness_findings(asset, spec, "", out);
                    }
                    out.extend(out_of_date(asset, material));
                }
                Some("placeholder") => out.push(placeholder_finding(asset)),
                Some("password-hashes") => {
                    let parts: Vec<&AlgorithmSpec> = own.into_iter().collect();
                    out.extend(review(asset, &parts, false, false));
                    if let Some(spec) = own {
                        weakness_findings(asset, spec, "", out);
                    }
                    out.extend(one_pass(asset));
                    out.extend(own.and_then(|spec| few_rounds_of_passwords(asset, spec)));
                }
                _ => {
                    let parts: Vec<&AlgorithmSpec> = own.into_iter().collect();
                    out.extend(review(asset, &parts, false, false));
                }
            }
        }
    }
}

/// The finding for a symmetric key below 112 bits whose algorithm is not
/// known, or is an HMAC whose entry does not have the size of the key. With
/// any other algorithm the size is judged there (`weaknesses`).
fn short_secret_key(
    asset: &Asset,
    size: Option<u64>,
    own: Option<&AlgorithmSpec>,
) -> Option<Finding> {
    let bits = size.filter(|bits| (1..112).contains(bits))?;
    let judged = own.is_some_and(|spec| match spec.family {
        Family::Unknown => false,
        Family::Hmac => spec.key_bits.is_some(),
        _ => true,
    });
    (!judged).then(|| {
        finding(
            asset,
            "weak/key-size",
            Severity::High,
            Category::WeakToday,
            format!("The secret key has {bits} bits, below the minimum of 112 bits."),
            "Use a random key of at least 128 bits, or of the size that its algorithm asks for.",
            "NIST SP 800-131A Rev. 2, section 1.2.1: at least 112 bits of security",
            Some(326),
        )
    })
}

/// The finding for a revocation list after which a newer one was due, and for
/// an SSH certificate outside its time.
fn out_of_date(asset: &Asset, material: &MaterialAsset) -> Option<Finding> {
    if let Some(due) = asset.properties.get(NEWER_LIST_DUE) {
        return Some(finding(
            asset,
            "lifecycle/newer-revocation-list-due",
            Severity::Info,
            Category::Lifecycle,
            format!(
                "A newer list was due on {due}: certificates that were revoked since are not \
                 in this one."
            ),
            "Where this file is in use, fetch the current list from the issuer.",
            "RFC 5280, section 5.1.2.5",
            None,
        ));
    }
    if asset.properties.get("kind")? != SSH_CERTIFICATE {
        return None;
    }
    let time = |date: &Option<String>, name: &str| {
        let seconds = asset.properties.get(name);
        date.clone()
            .or_else(|| seconds.map(|seconds| format!("second {seconds} after 1970")))
            .unwrap_or_else(|| "an unread date".to_string())
    };
    let begin = time(&material.activated, "ssh.certificate.validAfterUnix");
    let end = time(&material.expires, "ssh.certificate.validBeforeUnix");
    let source = "PROTOCOL.certkeys of OpenSSH: valid after <= current time < valid before";
    let never = asset
        .properties
        .get(STATE_REASON)
        .is_some_and(|why| why.starts_with("never valid"));
    match material.state? {
        KeyState::Deactivated if never => Some(finding(
            asset,
            "lifecycle/not-yet-valid",
            Severity::Low,
            Category::Lifecycle,
            format!(
                "The SSH certificate can never be valid: it ends on {end}, and does not begin \
                 before {begin}."
            ),
            "Replace it: whoever made it mixed up the two dates.",
            source,
            None,
        )),
        KeyState::Deactivated => Some(finding(
            asset,
            "lifecycle/expired-certificate",
            Severity::Low,
            Category::Lifecycle,
            format!("The SSH certificate expired on {end}."),
            "Remove it if it is no longer needed, or replace it.",
            source,
            None,
        )),
        KeyState::PreActivation => Some(finding(
            asset,
            "lifecycle/not-yet-valid",
            Severity::Info,
            Category::Lifecycle,
            format!("The SSH certificate is not valid before {begin}."),
            "No action, unless the date is a mistake.",
            source,
            None,
        )),
        _ => None,
    }
}

/// The size of the order q that the parameters of an asset state.
fn subgroup_bits(asset: &Asset) -> Option<u32> {
    let order = asset
        .properties
        .get(crate::knowledge::strength::SUBGROUP_BITS)?;
    order.parse().ok()
}

/// Whether the parameters of an asset are a group of Diffie-Hellman without a
/// name whose order q is not half of p, as it is with a safe prime.
fn is_no_safe_prime_group(asset: &Asset, spec: &AlgorithmSpec) -> bool {
    let sizes = subgroup_bits(asset).zip(spec.key_bits);
    spec.family == Family::Dh
        && spec.parameter_set.is_none()
        && sizes.is_some_and(|(order, modulus)| order < modulus.saturating_sub(1))
}

/// The finding for parameters over a finite field whose subgroup is too small
/// for their modulus. A modulus that is too small itself has its finding.
fn subgroup_finding(asset: &Asset, spec: &AlgorithmSpec) -> Option<Finding> {
    let order = subgroup_bits(asset)?;
    let modulus = spec.key_bits?;
    if modulus < 2048 {
        return None;
    }
    if order >= 224 {
        // One of the groups 22 to 24 is named, and has the finding by its
        // name.
        return is_no_safe_prime_group(asset, spec).then(|| {
            finding(
                asset,
                classify::GROUP_WITH_A_SUBGROUP,
                Severity::High,
                Category::WeakToday,
                format!(
                    "{} works in a subgroup whose order q has {order} bits: the group is no \
                     safe-prime group.",
                    spec.name()
                ),
                "Use a safe-prime group such as modp3072 or ffdhe3072, or the curve P-384; do not \
                 wait for the post-quantum move.",
                "NIST, Cryptographic Algorithm Transitions, 30 December 2026: finite-field DH with \
                 FIPS 186-type parameters is disallowed",
                Some(326),
            )
        });
    }
    let source = if spec.family == Family::Dsa {
        "NIST SP 800-131A Rev. 2, Table 2: at least 2048 bits for p and 224 bits for q"
    } else {
        "NIST SP 800-131A Rev. 2, Table 4: at least 2048 bits for p and 224 bits for q"
    };
    Some(finding(
        asset,
        "weak/key-size",
        Severity::High,
        Category::WeakToday,
        format!(
            "{} works in a subgroup whose order q has {order} bits, below the 224-bit minimum: \
             the size of the modulus does not make up for it.",
            spec.name()
        ),
        "Make new parameters, and new keys with them; do not wait for the post-quantum move.",
        source,
        Some(326),
    ))
}

/// The finding for a block of a file that is meant to hold a key, in which
/// something stands in the place of the key.
fn placeholder_finding(asset: &Asset) -> Finding {
    let reason = asset.properties.get("placeholder.reason");
    let reason = reason.map_or("something stands in its place", String::as_str);
    finding(
        asset,
        "review/placeholder",
        Severity::Low,
        Category::NeedsReview,
        format!("This block holds no key or certificate that can be used: {reason}."),
        "Put the key or the certificate in its place where the file is used, or leave it as it \
         is in an example or a template.",
        "",
        None,
    )
}

/// The finding for passwords that one pass of a general-purpose hash
/// protects, in a file with the hashes or by a setting: such a hash can be
/// tried at very high speed, salted or not. Worse is a setting that keeps
/// passwords in clear, whatever hash it has beside that.
fn one_pass(asset: &Asset) -> Option<Finding> {
    let says = |name: &str, holds: fn(&str) -> bool| {
        let value = asset.properties.get(name);
        value.is_some_and(|value| holds(value))
    };
    let (message, cwe) = if says("passwordHash.scheme", |scheme| {
        scheme.starts_with(crate::readers::network::KEPT_AS_THEY_ARE)
    }) {
        (
            "The setting keeps new passwords as they are, without a hash: whoever can read them \
             knows them.",
            256,
        )
    } else if !says("passwordHash.lowestCost", |cost| cost == "1") {
        return None;
    } else if matches!(asset.kind, AssetKind::Protocol(_)) {
        (
            "The setting allows passwords that are stored as one pass of a fast hash: an \
             attacker who has them can try passwords at very high speed.",
            916,
        )
    } else {
        (
            "The passwords are stored as one pass of a fast hash: an attacker who \
             has the file can try passwords at very high speed.",
            916,
        )
    };
    Some(finding(
        asset,
        "weak/password-hash",
        Severity::High,
        Category::WeakToday,
        message.to_string(),
        "Store passwords with a password hashing function that has a cost: \
         Argon2id, scrypt, bcrypt or PBKDF2 with a high iteration count.",
        "NIST SP 800-63B (stored passwords are salted and hashed with a function that has a cost)",
        Some(cwe),
    ))
}

/// The finding for a password in the settings of a Cisco device that can be
/// read there (types 0 and 7), or that one pass of a hash protects (type 4).
fn password_of_a_device(asset: &Asset) -> Option<Finding> {
    let (message, cwe) = match asset.properties.get("cisco.passwordType")?.as_str() {
        "0" => (
            "A password stands in the file as it is: whoever has the file can read it.",
            256,
        ),
        "4" => (
            "A password is stored as one pass of SHA-256 without a salt: whoever has the file \
             can try passwords at very high speed.",
            916,
        ),
        "7" => (
            "A password is only hidden, with a key that is known to everyone: whoever has the \
             file can read it.",
            261,
        ),
        _ => return None,
    };
    Some(finding(
        asset,
        "weak/password-hash",
        Severity::High,
        Category::WeakToday,
        message.to_string(),
        "Set it again with the command secret and type 8 or 9 (type 10 on IOS XR), and let \
         people sign in on a line as such a user. Where the device needs the password itself, \
         use type 6.",
        "Cisco, Protecting Secrets on Cisco Network Devices",
        Some(cwe),
    ))
}

/// Whether a certificate is signed with its own key, as a root is, and the
/// signature shows it. What the names and the identifiers of keys say is not
/// enough: another key can have signed, and then its weak hash counts.
///
/// Whoever trusts such a certificate trusts it because it stands in a list,
/// and nobody relies on its signature. RFC 5280, section 6.1: "When the trust
/// anchor is provided in the form of a self-signed certificate, this
/// self-signed certificate is not included as part of the prospective
/// certification path." So a weak hash in that signature is no weakness.
fn signs_itself(asset: &Asset) -> bool {
    let said = |name: &str| asset.properties.get(name).map(String::as_str);
    said("x509.selfSigned") == Some("true") && said(SELF_SIGNED_BY) == Some(BY_THE_SIGNATURE)
}

/// What is weak in the signature on a certificate. Of a signature on itself
/// only the hash is said, for the record: the key is judged as the key.
fn signature_findings(asset: &Asset, spec: &AlgorithmSpec, out: &mut Vec<Finding>) {
    if !signs_itself(asset) {
        weakness_findings(asset, spec, "The issuer's signature", out);
        return;
    }
    let mut own = Vec::new();
    weakness_findings(
        asset,
        spec,
        "The certificate's signature on itself",
        &mut own,
    );
    own.retain(|found| matches!(found.rule, "weak/broken-hash" | "weak/sha1-signature"));
    for mut found in own {
        found.severity = Severity::Info;
        found.message.push_str(
            " That is for the record: a certificate that signs itself is trusted because it \
             stands in a list, and nobody relies on this signature.",
        );
        found.advice = "Nothing has to be done about this signature. Sign new certificates with \
                        SHA-256 or stronger."
            .to_string();
        found.source = "RFC 5280, section 6.1: a trust anchor is no part of the certification path";
        out.push(found);
    }
}

fn certificate_findings(inv: &Inventory, asset: &Asset, out: &mut Vec<Finding>) {
    let AssetKind::Certificate(cert) = &asset.kind else {
        return;
    };
    if asset.properties.get("read").is_some_and(|v| v == "false") {
        out.push(needs_review(asset, true));
        return;
    }
    let key = cert
        .subject_public_key
        .as_deref()
        .and_then(|k| inv.get(k))
        .and_then(|k| match &k.kind {
            AssetKind::Material(m) => spec_of(inv, m.algorithm.as_deref()),
            _ => None,
        });
    let signature = spec_of(inv, cert.signature_algorithm.as_deref());
    // A certificate rests on its key and on the signature of its issuer.
    // Each one that is missing or not known is said, in one finding, and
    // the certificate is then not called post-quantum on the strength of
    // the other.
    let known = |spec: Option<&AlgorithmSpec>| spec.is_some_and(|s| s.family != Family::Unknown);
    let parts: Vec<&AlgorithmSpec> = key.into_iter().chain(signature).collect();
    let mut said: Vec<String> = Vec::new();
    if key.is_none() {
        said.push("the algorithm of its key was not read".to_string());
    }
    if signature.is_none() {
        said.push("the algorithm of its issuer's signature was not read".to_string());
    }
    if !said.is_empty() {
        said.extend(
            asset
                .properties
                .get(crate::ingest::LINK_TO_NOTHING)
                .cloned(),
        );
    }
    said.extend(unknown_labels(&parts));
    said.extend(names_not_recognised(asset));
    let unidentified = !said.is_empty();
    if unidentified {
        out.push(review_of(asset, &said, !known(key)));
    }
    let mut uses: Vec<(&AlgorithmSpec, Use)> = Vec::new();
    if let Some(spec) = key.filter(|spec| spec.family != Family::Unknown) {
        uses.push((spec, key_use(asset, spec)));
        weakness_findings(asset, spec, "The certificate's key", out);
    }
    if let Some(spec) = signature.filter(|spec| spec.family != Family::Unknown) {
        uses.push((spec, Use::Signature));
        signature_findings(asset, spec, out);
    }
    // A name that is not read as a whole keeps its weak words, and the
    // quantum class of its standing parts.
    for (spec, is_key) in [(key, true), (signature, false)] {
        if let Some(spec) = spec.filter(|spec| spec.family == Family::Unknown) {
            for part in standing(spec) {
                let how = if is_key {
                    key_use(asset, part)
                } else {
                    Use::Signature
                };
                uses.push((part, how));
            }
            if is_key {
                weakness_findings(asset, spec, "The certificate's key", out);
            } else {
                signature_findings(asset, spec, out);
            }
        }
    }
    // Where the links of a certificate disagree, each of them counts.
    for (role, judged, is_key) in [
        ("publicKey", &cert.subject_public_key, true),
        ("algorithm", &cert.signature_algorithm, false),
    ] {
        for spec in other_links(inv, asset, &cert.related, role, judged.as_deref()) {
            let how = if is_key {
                key_use(asset, spec)
            } else {
                Use::Signature
            };
            uses.push((spec, how));
            if is_key {
                weakness_findings(asset, spec, "The certificate's key", out);
            } else {
                signature_findings(asset, spec, out);
            }
        }
    }
    // Each algorithm of the certificate with the dates that NIST gives it. DSA
    // has none. One whose curve or size was not read has those that hold in
    // every case.
    let dated: Vec<(Deadline, bool, String)> = uses
        .iter()
        .filter_map(|(spec, _)| {
            let known = deadline(spec);
            let dates = known.or_else(|| transitions::at_the_latest(spec))?;
            Some((dates, known.is_none(), spec.name()))
        })
        .collect();
    out.extend(quantum_finding_of_known(
        asset,
        &uses,
        Severity::Medium,
        unidentified,
    ));
    let state = cert.states.first().map(|(s, _)| *s);
    // Before the state: such a certificate did not expire, whatever the day.
    let never = never_valid(asset);
    match state {
        _ if never => out.push(finding(
            asset,
            "lifecycle/not-yet-valid",
            Severity::Low,
            Category::Lifecycle,
            format!(
                "The certificate can never be valid: it ends on {}, before it begins on {}.",
                cert.not_after.as_deref().unwrap_or("an unread date"),
                cert.not_before.as_deref().unwrap_or("an unread date")
            ),
            "Replace it: whoever made it mixed up the two dates.",
            "RFC 5280, section 4.1.2.5: the period of time from notBefore through notAfter",
            None,
        )),
        Some(CertState::Deactivated) => out.push(finding(
            asset,
            "lifecycle/expired-certificate",
            Severity::Low,
            Category::Lifecycle,
            format!(
                "The certificate expired on {}.",
                cert.not_after.as_deref().unwrap_or("an unread date")
            ),
            "Remove it if it is no longer needed, or replace it.",
            "",
            None,
        )),
        Some(CertState::PreActivation) => out.push(finding(
            asset,
            "lifecycle/not-yet-valid",
            Severity::Info,
            Category::Lifecycle,
            format!(
                "The certificate is not valid before {}.",
                cert.not_before.as_deref().unwrap_or("an unread date")
            ),
            "No action, unless the date is a mistake.",
            "",
            None,
        )),
        _ => {}
    }
    let not_after = asset
        .properties
        .get("x509.notAfterUnix")
        .and_then(|v| v.parse::<i64>().ok());
    if let (Some(end), false) = (not_after, never || state == Some(CertState::Deactivated)) {
        let until = cert.not_after.as_deref().unwrap_or("an unread date");
        out.extend(past_a_date(asset, &dated, end, until));
    }
}

/// The last second of a year, in UTC. The years are those of the table.
fn end_of_year(year: u16) -> i64 {
    let before = i64::from(year);
    // The days from 1970 to the end of the year.
    let days =
        (before - 1969) * 365 + (before / 4 - 492) - (before / 100 - 19) + (before / 400 - 4);
    days * 86_400 - 1
}

/// The finding for a certificate that is valid past a year of one of its
/// algorithms: the year after which NIST disallows it, else the one after
/// which NIST deprecates it. The algorithm that ends first is named.
fn past_a_date(
    asset: &Asset,
    dated: &[(Deadline, bool, String)],
    end: i64,
    until: &str,
) -> Option<Finding> {
    let first = |year_of: fn(&Deadline) -> Option<u16>| {
        dated
            .iter()
            .filter_map(|(dates, open, name)| Some((year_of(dates)?, *open, name)))
            .min()
            .filter(|(year, ..)| end > end_of_year(*year))
            .map(|(year, open, name)| {
                (
                    year,
                    format!("{name}{}", if open { " in every case" } else { "" }),
                )
            })
    };
    if let Some((year, name)) = first(|dates| dates.disallowed_after) {
        return Some(finding(
            asset,
            "lifecycle/valid-past-disallow-date",
            Severity::Medium,
            Category::Lifecycle,
            format!(
                "The certificate is valid until {until}, past the year after which NIST disallows \
                 {name} ({year}{}).",
                if year == transitions::YEAR_OF_THE_GENERAL_END {
                    ", planned"
                } else {
                    ""
                }
            ),
            &format!(
                "Plan its replacement with a post-quantum certificate well before the end of \
                 {year}. Trust anchors and long-lived signing keys come first."
            ),
            NIST_TRANSITIONS,
            None,
        ));
    }
    // What is deprecated today is said with the algorithm.
    let (year, name) = first(|dates| dates.deprecated_after.filter(|_| !deprecated_today(dates)))?;
    Some(finding(
        asset,
        "lifecycle/valid-past-deprecation-date",
        Severity::Low,
        Category::Lifecycle,
        format!(
            "The certificate is valid until {until}, past the year after which NIST deprecates \
             {name} ({year})."
        ),
        "Plan its replacement with a post-quantum certificate.",
        NIST_TRANSITIONS,
        None,
    ))
}

/// Whether a certificate ends before it begins.
fn never_valid(asset: &Asset) -> bool {
    let AssetKind::Certificate(certificate) = &asset.kind else {
        return false;
    };
    let read = |time: &Option<String>| time.as_deref().and_then(crate::ingest::seconds_of);
    match (read(&certificate.not_before), read(&certificate.not_after)) {
        (Some(begin), Some(end)) => end < begin,
        _ => false,
    }
}

/// A library of a compiled program that its own project no longer repairs.
fn library_findings(asset: &Asset, library: &LibraryAsset, out: &mut Vec<Finding>) {
    if asset.properties.get(program::SUPPORT).map(String::as_str) != Some(program::ENDED) {
        return;
    }
    let version = library.version.as_deref().unwrap_or_default();
    // The versions before 3.0, and the files without a number of their time,
    // miss years of repairs.
    let old = version.is_empty()
        || crate::knowledge::packages::without_epoch(version).starts_with(['0', '1']);
    let version = if version.is_empty() {
        String::new()
    } else {
        format!(" {version}")
    };
    out.push(finding(
        asset,
        "lifecycle/library-support-ended",
        if old { Severity::Medium } else { Severity::Low },
        Category::Lifecycle,
        format!(
            "The project of {} no longer repairs this version{version}. Whoever distributes it may \
             still do so.",
            library.library
        ),
        "Find out who still repairs this copy, and plan the move to a version that is supported.",
        "OpenSSL Library, release strategy (openssl-library.org/policies/releasestrat), read on \
         22 December 2026",
        Some(1104),
    ));
}

/// What the tables of a program do not say is said with each finding about
/// it: whether it ever uses the algorithm, and for what. The same holds for
/// what the kernel offers. Such a finding is therefore less serious than the
/// same one about a key or a setting that is in force.
fn in_programs(inv: &Inventory, out: &mut [Finding]) {
    for found in out.iter_mut() {
        let Some(asset) = inv.get(&found.asset) else {
            continue;
        };
        let words = if asset.properties.contains_key("running.kernel") {
            " The kernel offers it; whether anything uses it is not known."
        } else if !matches!(asset.kind, AssetKind::Library(_)) && program::is_from_program(asset) {
            " A compiled program can use it; whether it does, and for what, is not known."
        } else {
            continue;
        };
        found.severity = match found.severity {
            Severity::Critical | Severity::High => Severity::Medium,
            Severity::Medium => Severity::Low,
            other => other,
        };
        // Once, where the finding says already that this is open.
        match found.message.find(USE_NOT_KNOWN) {
            Some(at) => found
                .message
                .replace_range(at..at + USE_NOT_KNOWN.len(), words),
            None => found.message.push_str(words),
        }
    }
}

/// What a finding says of an algorithm that is only at hand.
const USE_NOT_KNOWN: &str = " Whether anything uses it is not known.";

/// A key that is out of use stays in the report with its findings, because
/// old data and old signatures rest on it. Each finding says the state:
/// without it the report would read as if the key was in use. A weak public
/// key for signatures that is out of use is not urgent: it is kept to check
/// what was signed with it, as a distributor keeps the keys of its older
/// versions. What was encrypted for a key can still be read by whoever breaks
/// it, so a key that does or may encrypt stays as it is.
fn out_of_use(inv: &Inventory, out: &mut [Finding]) {
    for found in out.iter_mut() {
        let Some(asset) = inv.get(&found.asset) else {
            continue;
        };
        let state = match &asset.kind {
            AssetKind::Material(key) => match (key.kind, key.state) {
                (_, None | Some(KeyState::Active)) => continue,
                (
                    MaterialType::PrivateKey
                    | MaterialType::PublicKey
                    | MaterialType::SecretKey
                    | MaterialType::Key,
                    Some(state),
                ) => state,
                _ => continue,
            },
            _ => continue,
        };
        let state = match state {
            KeyState::PreActivation => "not in use yet",
            KeyState::Active => "in use",
            KeyState::Suspended => "switched off",
            KeyState::Deactivated => "out of use",
            KeyState::Compromised => "compromised",
            KeyState::Destroyed => "destroyed",
        };
        found.message.push_str(" The key is ");
        found.message.push_str(state);
        if let Some(why) = asset.properties.get(STATE_REASON) {
            found.message.push_str(": ");
            found.message.push_str(why);
        }
        found.message.push('.');
        let kept = matches!(&asset.kind, AssetKind::Material(key)
            if key.kind == MaterialType::PublicKey && key.state == Some(KeyState::Deactivated)
                && spec_of(inv, key.algorithm.as_deref())
                    .is_some_and(|spec| key_use(asset, spec) == Use::Signature));
        if kept && found.category == Category::WeakToday {
            found.severity = found.severity.min(Severity::Low);
            found.advice = "Nothing new rests on it. Keep it only as long as old signatures are \
                            checked with it: whoever breaks the key can sign with an old date."
                .to_string();
        }
    }
}

/// What a call in source code does not say is said with each finding about
/// it: whether it ever runs and, for a hash function alone, what the hash is
/// for. Such a hash is judged lower than one that signs or that protects a
/// password, and a call of SHA-1 is said at all, since it may be one of
/// those.
fn in_source_code(inv: &Inventory, out: &mut Vec<Finding>) {
    const PURPOSE: &str = "The call does not show what the hash is for: for a signature or a \
         password it is not fit, as a check against accidents it does no harm.";
    // RFC 4253, sections 7.2 and 8.
    const PURPOSE_IN_SSH: &str = "The call names it for a key exchange of SSH: the keys of the \
         connection and the proof of who the server is rest on it.";
    const PURPOSE_OF_SOME: &str = "Some of the calls name it for a key exchange of SSH: the keys \
         of the connection and the proof of who the server is rest on it there. The others do not \
         show what the hash is for: for a signature or a password it is not fit, as a check \
         against accidents it does no harm.";
    const PURPOSE_OF_A_PASSWORD: &str =
        "The call makes a key from a password with it, and for that it is not fit.";
    const CALLED: &str = "It is called in source code; whether the call ever runs is not known.";
    // A constant that the program only puts into a name.
    const PURPOSE_OF_A_NAME: &str = "Nothing there shows what the hash is for: for a signature or \
         a password it is not fit, as a check against accidents it does no harm.";
    const SET: &str = "It is set in source code; whether a call uses it is not known.";
    let only_set = |asset: &Asset| places_with(asset, code::ONLY_SET) == Some(true);
    let calls: BTreeMap<&str, (&Asset, &AlgorithmSpec)> = inv
        .assets()
        .filter(|asset| code::is_call(asset))
        .filter_map(|asset| Some((asset.bom_ref.as_str(), (asset, asset.spec()?))))
        .collect();
    if calls.is_empty() {
        return;
    }
    // By the hash functions that calls name for a signature: whether every
    // place is one of these.
    let signing: BTreeMap<&str, bool> = calls
        .iter()
        .filter_map(|(name, (asset, spec))| Some((*name, signs(asset, spec)?)))
        .collect();
    let mut of_signatures: Vec<Finding> = Vec::new();
    for (name, everywhere) in &signing {
        let Some((asset, spec)) = calls.get(name) else {
            continue;
        };
        if *everywhere {
            // What is said of a hash with no known purpose is not said of one
            // that signs.
            out.retain(|found| {
                found.asset != *name
                    || !matches!(
                        found.rule,
                        "weak/broken-hash" | "lifecycle/hash-function-ends"
                    )
                    || (found.rule == "lifecycle/hash-function-ends" && spec.family != Family::Sha1)
            });
        }
        of_signatures.extend(of_a_signature(asset, spec));
    }
    for (asset, spec) in calls.values() {
        if asset.properties.contains_key(code::HASH_AT_RUN_TIME) {
            let mut found = finding(
                asset,
                "review/not-identified",
                Severity::Medium,
                Category::NeedsReview,
                format!(
                    "Not identified: the hash function of {}. The hash is chosen at run time: the \
                     call takes it from a variable or puts its name together, and this tool cannot \
                     tell from the file which one it is.",
                    spec.name()
                ),
                "Have someone look which hash function it is. A broken one, such as MD5, has to be \
                 replaced.",
                "",
                None,
            );
            found.only_where(asset, |place| notes(place, code::HASH_IS_OPEN));
            out.push(found);
        }
        if spec.family == Family::Sha1 && signing.get(asset.bom_ref.as_str()) != Some(&true) {
            let (advice, source) = if in_key_exchanges(asset) == Some(true) {
                (
                    "Use a key exchange with SHA-256 or stronger, such as mlkem768x25519-sha256 or \
                     ecdh-sha2-nistp384. Where an old device knows no other, list the one with \
                     SHA-1 last.",
                    "RFC 9142, section 1.1: SHA-1 is no longer strong enough for SSH",
                )
            } else {
                (
                    "Find out what the hash is for. Use SHA-256 or stronger for everything new.",
                    "NIST SP 800-131A Rev. 2, Table 8: SHA-1 is disallowed for digital signature \
                     generation",
                )
            };
            out.push(finding(
                asset,
                "weak/sha1-call",
                Severity::Low,
                Category::WeakToday,
                format!("{} has known collisions.", spec.name()),
                advice,
                source,
                Some(328),
            ));
        }
    }
    for found in out.iter_mut() {
        let Some((asset, spec)) = calls.get(found.asset.as_str()) else {
            continue;
        };
        let hash_alone = matches!(
            spec.family,
            Family::Md2 | Family::Md4 | Family::Md5 | Family::Sha1
        );
        if hash_alone && found.category == Category::WeakToday {
            found.severity = found.severity.min(Severity::Medium);
            found.message.push(' ');
            found.message.push_str(match in_key_exchanges(asset) {
                Some(true) => PURPOSE_IN_SSH,
                Some(false) => PURPOSE_OF_SOME,
                None if only_set(asset) => PURPOSE_OF_A_NAME,
                None if places_with(asset, code::FOR_A_PASSWORD) == Some(true) => {
                    PURPOSE_OF_A_PASSWORD
                }
                None => PURPOSE,
            });
            if signing.contains_key(found.asset.as_str()) {
                found
                    .message
                    .push_str(" The calls in a signature have a finding of their own.");
            }
        }
        let of_the_hash_alone = match found.rule {
            "weak/broken-hash" | "weak/sha1-call" => true,
            HASH_FUNCTION_ENDS => spec.family == Family::Sha1,
            _ => false,
        };
        if of_the_hash_alone && signing.contains_key(found.asset.as_str()) {
            found.only_where(asset, |place| !notes(place, code::IN_A_SIGNATURE));
        }
        found.message.push(' ');
        found
            .message
            .push_str(if only_set(asset) { SET } else { CALLED });
    }
    for found in &mut of_signatures {
        found.message.push(' ');
        found.message.push_str(CALLED);
    }
    out.extend(of_signatures);
}

/// When some of the calls that name a hash function name it for a signature:
/// whether every one does. The kind of the key is not in these calls.
fn signs(asset: &Asset, spec: &AlgorithmSpec) -> Option<bool> {
    if spec.class() != Class::Hash {
        return None;
    }
    places_with(asset, code::IN_A_SIGNATURE)
}

/// When some of the places of an entry have these words: whether every one
/// has.
fn places_with(asset: &Asset, words: &str) -> Option<bool> {
    let marked = |place: &&Occurrence| notes(place, words);
    let some = asset.occurrences.iter().filter(marked).count() as u64;
    let all = asset.occurrence_total.max(asset.occurrences.len() as u64);
    (some > 0).then_some(some >= all)
}

/// When some of the calls that name a hash function name it for a key exchange
/// of SSH: whether all do that are not in a signature. Those have a finding of
/// their own.
fn in_key_exchanges(asset: &Asset) -> Option<bool> {
    let with = |words| {
        let places = asset.occurrences.iter();
        places.filter(|place| notes(place, words)).count() as u64
    };
    let some = with(code::IN_A_KEY_EXCHANGE);
    let all = asset.occurrence_total.max(asset.occurrences.len() as u64);
    (some > 0).then(|| some + with(code::IN_A_SIGNATURE) >= all)
}

/// The findings about a hash function in a signature whose kind of key the
/// call does not show: what the hash alone is worth there, and that someone
/// has to look at the key.
fn of_a_signature(asset: &Asset, spec: &AlgorithmSpec) -> Vec<Finding> {
    let hash = crate::knowledge::names::digest(&spec.name());
    let weak = hash.and_then(classify::of_a_signed_hash).map(|weak| {
        finding(
            asset,
            weak.rule,
            weak.severity,
            Category::WeakToday,
            weak.why,
            weak.advice,
            weak.source,
            weak.cwe,
        )
    });
    let key = finding(
        asset,
        "review/not-identified",
        Severity::Medium,
        Category::NeedsReview,
        format!(
            "Not identified: the kind of the key of a signature over {}. The call names the hash \
             only. A signature by RSA, DSA or an elliptic curve is one that a large quantum \
             computer breaks.",
            spec.name()
        ),
        "Have someone look which kind of key signs here. Move signatures by RSA, DSA or elliptic \
         curves to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) before the transition date.",
        "",
        None,
    );
    weak.into_iter()
        .chain([key])
        .map(|mut found| {
            found.only_where(asset, |place| notes(place, code::IN_A_SIGNATURE));
            found
        })
        .collect()
}

/// The findings about the message digest of a CMS signature with signed
/// attributes, where it is another hash than the one of the signature. The
/// signature is over the attributes, and the content is in them by this digest
/// only (RFC 5652, sections 5.4 and 11.2): two contents with one digest have
/// one signature.
fn message_digest_findings(
    asset: &Asset,
    signature: Option<&AlgorithmSpec>,
    digest: &AlgorithmSpec,
    out: &mut Vec<Finding>,
) {
    const BY_DIGEST: &str = "The signature covers the content by this digest only";
    let name = digest.name();
    let Some(hash) = crate::knowledge::names::digest(&name) else {
        return;
    };
    if let Some(weak) = classify::of_a_signed_hash(hash) {
        out.push(finding(
            asset,
            weak.rule,
            weak.severity,
            Category::WeakToday,
            format!("The message digest: {} {BY_DIGEST}.", weak.why),
            weak.advice,
            weak.source,
            weak.cwe,
        ));
        return;
    }
    for ends in hashes_that_end(digest) {
        hash_end_finding(asset, &name, ends, "", out);
    }
    let short = signature.and_then(|spec| fips::message_digest_shortfall(spec, hash));
    if let Some((needed, given)) = short {
        let source = if signature.is_some_and(|spec| spec.family == Family::SlhDsa) {
            "RFC 9814, section 4"
        } else {
            "RFC 9882, section 3.3"
        };
        out.push(finding(
            asset,
            "weak/pre-hash",
            Severity::Low,
            Category::WeakToday,
            format!(
                "The message digest {name} gives {given} bits of security against collisions, and \
                 the parameter set of the signature gives {needed} bits. {BY_DIGEST}, so the \
                 weaker of the two counts."
            ),
            "Sign with SHA-512 as the message digest.",
            source,
            Some(328),
        ));
    }
}

/// Settings that a text tells of are not known to be in force: each finding
/// about them says so, and is less serious than the same one about a setting
/// that is. The settings that a program makes for itself are judged as a call
/// in its code is.
fn in_texts(inv: &Inventory, out: &mut [Finding]) {
    for found in out.iter_mut() {
        let Some(asset) = inv.get(&found.asset) else {
            continue;
        };
        if !matches!(asset.kind, AssetKind::Protocol(_))
            || crate::plan::evidence(asset) != "mentioned"
        {
            continue;
        }
        if tlsconf::is_of_the_code(asset) {
            found
                .message
                .push_str(" It is set in program code; whether that code ever runs is not known.");
            continue;
        }
        found.severity = match found.severity {
            Severity::Critical | Severity::High => Severity::Medium,
            Severity::Medium => Severity::Low,
            other => other,
        };
        found.message.push_str(
            " It stands in a document or in program code, and nothing says that it is in use anywhere.",
        );
    }
}

/// Which entries are judged with others: the public keys that certificates and
/// private keys carry, and everything that another entry refers to.
fn judged_with_others(inv: &Inventory) -> (JudgedWith<'_>, JudgedWith<'_>) {
    let mut carried = JudgedWith::new();
    let mut referenced = JudgedWith::new();
    for asset in inv.assets() {
        match &asset.kind {
            AssetKind::Certificate(cert) => {
                if let Some(key) = cert.subject_public_key.as_deref() {
                    carried.note(key, asset);
                }
            }
            // The public half found beside a private key is assessed with the
            // private key.
            AssetKind::Material(m) if m.kind == MaterialType::PrivateKey => {
                for public in m.related.iter().filter(|r| r.role == "publicKey") {
                    carried.note(&public.reference, asset);
                }
            }
            _ => {}
        }
        for reference in asset.references() {
            referenced.note(reference, asset);
        }
    }
    (carried, referenced)
}

/// The findings of an algorithm entry that speaks for itself.
fn algorithm_findings(asset: &Asset, spec: &AlgorithmSpec, out: &mut Vec<Finding>) {
    // What a cipher suite that the entry names permits
    // beyond its algorithms.
    permits_findings(asset, &[asset], out);
    out.extend(key_of_ssh_1_finding(asset));
    if let Some(generator) = asset.properties.get(code::NOT_FOR_KEYS) {
        out.push(random_key_finding(asset, generator));
        return;
    }
    low_iteration_finding(asset, &[spec], &[], out);
    if let Some(parts) = cipher_suite_parts(asset) {
        // A cipher suite read in full is judged by its parts,
        // as the same suite is in a protocol entry: no review
        // finding.
        let parts: Vec<(&AlgorithmSpec, bool)> =
            parts.into_iter().map(|part| (part, false)).collect();
        let encrypts = !asset.properties.contains_key("tls.permits.null");
        relied_on_findings(asset, &parts, encrypts, out);
    } else if spec.family == Family::Unknown {
        let key_like = spec
            .label
            .as_deref()
            .is_some_and(|l| l.to_ascii_lowercase().contains("key"));
        // What the entry names and this tool does not know
        // (an identifier no table holds) is said with it.
        out.push(scheme_of(asset, spec, key_like).unwrap_or_else(|| {
            let mut said = vec![not_read_reason(asset)];
            said.extend(names_not_recognised(asset));
            review_of(asset, &said, key_like)
        }));
        // A name that is not read as a whole keeps its weak
        // words, and the quantum findings of its standing
        // parts.
        let parts: Vec<(&AlgorithmSpec, Use)> = standing(spec)
            .into_iter()
            .map(|part| (part, stated_use(part)))
            .collect();
        out.extend(quantum_findings_of_parts(asset, &parts, Severity::Medium));
        weakness_findings(asset, spec, "", out);
    } else {
        // What was not recognised beside a known algorithm
        // (an identifier no table holds) is said, and the
        // entry is then not called post-quantum on the
        // strength of its name.
        let reviewed = review(asset, &[spec], false, false);
        let unidentified = reviewed.is_some();
        out.extend(reviewed);
        out.extend(quantum_finding_of_known(
            asset,
            &[(spec, algorithm_use(asset, spec))],
            Severity::Medium,
            unidentified,
        ));
        weakness_findings(asset, spec, "", out);
        out.extend(subgroup_finding(asset, spec));
    }
}

/// Assess every asset of the inventory and store the findings, in report
/// order.
pub fn assess(inv: &mut Inventory) {
    let mut out: Vec<Finding> = Vec::new();
    {
        let inv: &Inventory = inv;
        let (carried, referenced) = judged_with_others(inv);
        // A part of a hybrid is judged with the hybrid.
        let judged = |asset: &&Asset| !crate::hybrids::is_part(asset);
        for asset in inv.assets().filter(judged) {
            // By itself: a rule looks through these for what it has said of
            // the asset, and a keystore can hold very many keys.
            let mut own: Vec<Finding> = Vec::new();
            match &asset.kind {
                AssetKind::Material(_) => {
                    material_findings(inv, asset, &carried, &mut own);
                    own.extend(exponent_finding(inv, asset));
                }
                AssetKind::Certificate(_) => certificate_findings(inv, asset, &mut own),
                AssetKind::Protocol(_) => protocol_findings(inv, asset, &mut own),
                AssetKind::Library(library) => library_findings(asset, library, &mut own),
                AssetKind::Algorithm(algorithm) => {
                    // An algorithm entry that nothing points at stands for
                    // itself: parameters, a block that was not read, a name
                    // in a text.
                    if referenced.is_alone_somewhere(asset) {
                        algorithm_findings(asset, &algorithm.spec, &mut own);
                    }
                }
            }
            // Where another entry stands beside it, that one says it.
            let beside = match &asset.kind {
                AssetKind::Algorithm(_) => &referenced,
                _ => &carried,
            };
            for found in &mut own {
                found.only_where(asset, |place| beside.is_alone_at(asset, place));
            }
            out.append(&mut own);
        }
    }
    out_of_use(inv, &mut out);
    in_programs(inv, &mut out);
    in_source_code(inv, &mut out);
    in_texts(inv, &mut out);
    out.sort_by(|a, b| {
        a.category
            .cmp(&b.category)
            .then(b.severity.cmp(&a.severity))
            .then(a.asset_name.cmp(&b.asset_name))
            .then(a.rule.cmp(b.rule))
            .then(a.asset.cmp(&b.asset))
    });
    inv.findings = out;
}

/// The parts of a cipher suite that stands as an algorithm entry, where the
/// entry was read as that suite (`tls_names::as_one_entry`: its name alone,
/// read in full). `None` for every other entry.
fn cipher_suite_parts(asset: &Asset) -> Option<Vec<&AlgorithmSpec>> {
    let AssetKind::Algorithm(algorithm) = &asset.kind else {
        return None;
    };
    let Some(SuiteName::Read(standard, parts)) = tls_names::suite_name(&asset.name) else {
        return None;
    };
    // The parts may say more than the name, by the fields beside it
    // (`ingest`): the label tells that the entry was read as the suite.
    let key = standard.unwrap_or(asset.name.trim());
    let read = tls_names::as_one_entry(key, &parts);
    let as_the_suite =
        algorithm.spec.family == Family::Unknown && algorithm.spec.label == read.label;
    as_the_suite.then(|| {
        algorithm
            .spec
            .pieces
            .iter()
            .flat_map(|pieces| pieces.named.iter())
            .collect()
    })
}

/// Findings for a protocol's configured cryptography.
fn protocol_findings(inv: &Inventory, asset: &Asset, out: &mut Vec<Finding>) {
    let AssetKind::Protocol(protocol) = &asset.kind else {
        return;
    };
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut references: Vec<&str> = Vec::new();
    // The entries that stand in the protocol's list of cipher suites as what
    // a suite's own name gives where the suite reader does not read it
    // (`ingest::unread_suite`): there the name's place states its use. An
    // algorithm entry that a suite points at states its own use.
    let mut listed: BTreeSet<&str> = BTreeSet::new();
    for suite in &protocol.cipher_suites {
        references.extend(suite.algorithms.iter().map(String::as_str));
        if let (Some(name), [reference]) = (suite.name.as_deref(), suite.algorithms.as_slice()) {
            let unread = crate::ingest::unread_suite(name.trim());
            if spec_of(inv, Some(reference)).is_some_and(|spec| *spec == unread) {
                listed.insert(reference.as_str());
            }
        }
    }
    if let Some(ike) = &protocol.ikev2 {
        for list in [&ike.encr, &ike.prf, &ike.integ, &ike.ke, &ike.auth] {
            references.extend(list.iter().filter_map(|t| t.algorithm.as_deref()));
        }
    }
    references.extend(protocol.related.iter().map(|r| r.reference.as_str()));
    let mut specs: Vec<(&AlgorithmSpec, bool)> = Vec::new();
    // The protocol itself, and the entries of cipher suites it points at:
    // what one of them permits, the protocol permits.
    let mut permitting: Vec<&Asset> = vec![asset];
    for reference in references {
        if !seen.insert(reference) {
            continue;
        }
        let Some(found) = inv.get(reference) else {
            continue;
        };
        // An algorithm entry that is a cipher suite is judged by its parts
        // here too, as the same suite is in the protocol's own list.
        if let Some(parts) = cipher_suite_parts(found) {
            specs.extend(parts.into_iter().map(|part| (part, false)));
        } else if let Some(spec) = found.spec() {
            specs.push((spec, listed.contains(reference)));
        }
        if matches!(found.kind, AssetKind::Algorithm(_)) {
            permitting.push(found);
        }
    }
    let encrypts = !nothing_is_confidential(inv, asset, protocol, &specs, &permitting);
    let (resistant, classical) = relied_on_findings(asset, &specs, encrypts, out);
    // What a TLS cipher list permits beyond the suites it names.
    permits_findings(asset, &permitting, out);
    out.extend(password_of_a_device(asset).or_else(|| one_pass(asset)));
    let bcp195 = "RFC 9325 (BCP 195), section 4.1";
    if asset
        .properties
        .get("jose.unsecured")
        .is_some_and(|value| value == "true")
    {
        out.push(finding(
            asset,
            "weak/unsigned-token",
            Severity::High,
            Category::WeakToday,
            "The program makes or accepts tokens with \"alg\": \"none\": such a token carries \
             no signature, and anyone can change it."
                .to_string(),
            "Sign tokens, and leave \"none\" out of the algorithms that the program accepts.",
            "RFC 7518, section 3.6",
            Some(347),
        ));
    }
    if let Some(list) = asset.properties.get("tls.permits.weak") {
        out.push(finding(
            asset,
            "weak/cipher-list-selector",
            Severity::Medium,
            Category::WeakToday,
            format!(
                "The cipher list has the selectors {list}, which stand for weak ciphers where \
                 the TLS library still has them."
            ),
            "Remove the selectors, or name the cipher suites to allow.",
            bcp195,
            Some(327),
        ));
    }
    if asset
        .properties
        .get("tls.cipherList.securityLevel")
        .is_some_and(|level| level == "0")
    {
        out.push(finding(
            asset,
            "weak/cipher-list-selector",
            Severity::Medium,
            Category::WeakToday,
            "The cipher list sets security level 0 of OpenSSL, at which everything is permitted: \
             keys with less than 80 bits of strength, and signatures over MD5 and SHA-1. With \
             OpenSSL 3 only this level still allows the versions before TLS 1.2."
                .to_string(),
            "Take out @SECLEVEL=0, or set level 2.",
            "OpenSSL manual, SSL_CTX_set_security_level(3)",
            Some(327),
        ));
    }
    if asset
        .properties
        .get(crate::readers::dnssec::USE_FOR_DELEGATION)
        .is_some_and(|word| word == "MUST NOT")
    {
        let of_gost = asset
            .properties
            .get("dnssec.digestType")
            .is_some_and(|number| number == "3");
        let (hash, source) = if of_gost {
            ("GOST R 34.11-94", "RFC 9906")
        } else {
            ("SHA-1", "RFC 9905")
        };
        out.push(finding(
            asset,
            "weak/broken-hash",
            Severity::Medium,
            Category::WeakToday,
            format!(
                "The records name the key of a zone by its {hash} digest, a hash function for \
                 which collision attacks are known. The registry of IANA says that it MUST NOT \
                 be used for a delegation."
            ),
            "Publish DS records with SHA-256 (digest type 2), and take these out.",
            source,
            Some(328),
        ));
    }
    if let Some(list) = asset.properties.get("java.tls.notDisabled") {
        out.push(finding(
            asset,
            "weak/java-disabled-algorithms",
            Severity::Medium,
            Category::WeakToday,
            format!(
                "The list of disabled TLS algorithms leaves out {list}. The JDK may negotiate \
                 them where it still implements them."
            ),
            "Add them to jdk.tls.disabledAlgorithms.",
            bcp195,
            Some(327),
        ));
    }
    let exchanges = encrypts.then_some((resistant.as_slice(), classical.as_slice()));
    protocol_defaults(asset, protocol, exchanges, out);
}

/// Whether nothing that a protocol entry stands for is encrypted, so that no
/// key exchange can keep it confidential: every cipher that can be agreed on
/// is one that does not encrypt (RFC 9325, section 4.1; RFC 9150, section 1;
/// RFC 7296, section 3.3.2; RFC 4543), or a tunnel has AH alone (RFC 4302).
/// Where that is not certain the answer is no: a cipher or an algorithm that
/// is not known stands beside it, a keyword stands for more suites, or no
/// version is stated and a key exchange stands beside the suites: TLS 1.3 may
/// use it, whose suites are another list.
fn nothing_is_confidential(
    inv: &Inventory,
    asset: &Asset,
    protocol: &crate::model::ProtocolAsset,
    specs: &[(&AlgorithmSpec, bool)],
    permitting: &[&Asset],
) -> bool {
    use crate::model::{Primitive, ProtocolType};
    use crate::readers::ipsec;
    let property = |name: &str| asset.properties.get(name).map(String::as_str);
    let said = property("protocol.noEncryption").is_some()
        || permitting
            .iter()
            .any(|entry| entry.properties.contains_key("tls.permits.null"));
    if !said {
        return false;
    }
    if property("ssh.ciphers") == Some("none") {
        return true;
    }
    let another = specs.iter().any(|(spec, _)| {
        spec.family == Family::Unknown
            || matches!(
                spec.primitive(),
                Primitive::BlockCipher | Primitive::StreamCipher | Primitive::Ae
            )
    });
    let open = asset.properties.keys().any(|name| {
        name.ends_with(".notRecognised")
            || matches!(
                name.as_str(),
                "tls.cipherSuites.note" | "sap.tls.groups" | "ipsec.defaultProposals"
            )
    });
    if another || open {
        return false;
    }
    match protocol.kind {
        ProtocolType::Tls | ProtocolType::Dtls => {
            let selectors = property("tls.cipherList.selectors").unwrap_or_default();
            let selected: Vec<&str> = selectors.split_whitespace().collect();
            // An entry of a document that is such a suite itself.
            let entry = |reference: &str| {
                let found = inv.get(reference)?;
                let says = found.properties.contains_key("tls.permits.null");
                tls_names::null_suite(&found.name).filter(|_| says)
            };
            let listed = protocol.cipher_suites.iter().map(|suite| {
                let named = suite.name.as_deref().and_then(tls_names::null_suite);
                named.or_else(|| match suite.algorithms.as_slice() {
                    [only] => entry(only),
                    _ => None,
                })
            });
            let pointed = protocol.related.iter().map(|link| entry(&link.reference));
            let suites: Vec<Option<bool>> = listed.chain(pointed.filter(Option::is_some)).collect();
            // Whether every key exchange of the entry is one of its suites.
            let only_of_suites = || {
                protocol.related.iter().all(|link| {
                    let mut suites = protocol.cipher_suites.iter();
                    suites.any(|suite| suite.algorithms.contains(&link.reference))
                        || entry(&link.reference).is_some()
                        || spec_of(inv, Some(&link.reference)).is_none_or(|spec| {
                            spec.family != Family::Hybrid && !stated_use(spec).as_confidentiality()
                        })
                })
            };
            let version = protocol.version.as_deref();
            let observed = property("kind") == Some("observed-connection");
            (!suites.is_empty() || !selected.is_empty())
                && selected
                    .iter()
                    .all(|word| matches!(*word, "eNULL" | "NULL"))
                && suites.iter().all(|suite| {
                    suite.is_some_and(|tls13| match version {
                        _ if observed => true,
                        Some("1.3") => tls13,
                        Some("1.2" | "1.1" | "1.0" | "3.0" | "2.0") => !tls13,
                        Some(_) => false,
                        None => true,
                    })
                })
                && (observed || version.is_some() || only_of_suites())
        }
        // One list for the exchange or the tunnel. A reader that keeps no
        // list has named every cipher of it as an algorithm.
        ProtocolType::Ike | ProtocolType::Ipsec => protocol.ikev2.as_ref().is_none_or(|ike| {
            if ike.encr.is_empty() {
                property("protocol.noEncryption") == Some(ipsec::AH_ONLY)
            } else {
                let mut ciphers = ike.encr.iter();
                ciphers.all(|cipher| ipsec::is_no_encryption(&cipher.name))
            }
        }),
        _ => false,
    }
}

/// The findings of the algorithms an asset relies on: those a protocol entry
/// lists, or the parts of a cipher suite that stands as an algorithm entry.
/// One function for both, so that a suite gets the same findings in either
/// place. Each algorithm gives its weak findings; the use each states
/// decides the quantum finding; what was not identified is said in one
/// review finding. The quantum findings are one for each use
/// (`quantum_findings_by_use`): what the confidentiality of a session rests
/// on, and what its signatures rest on. Each algorithm comes with whether it
/// stands in a list of cipher suites. Returns the names of the key exchanges
/// that a quantum computer does not break, and of those it breaks. Where
/// nothing `encrypts`, no confidentiality rests on a key exchange, and a key
/// that signs or encrypts can only sign.
fn relied_on_findings(
    asset: &Asset,
    specs: &[(&AlgorithmSpec, bool)],
    encrypts: bool,
    out: &mut Vec<Finding>,
) -> (Vec<String>, Vec<String>) {
    let mut uses: Vec<(&AlgorithmSpec, Use)> = Vec::new();
    let mut unknown: Vec<&AlgorithmSpec> = Vec::new();
    for &(spec, listed) in specs {
        if spec.family == Family::Unknown {
            // A name that is not read as a whole keeps its weak words, and
            // the quantum class of its standing parts. Where it stands in a
            // list of cipher suites, each standing part (a key exchange or a
            // public-key family) keeps the finding of key exchange in a
            // protocol: where a name stands states its use.
            for part in standing(spec) {
                let how = if listed {
                    Use::Confidentiality
                } else {
                    stated_use(part)
                };
                uses.push((part, how));
            }
            weakness_findings(asset, spec, "", out);
            unknown.push(spec);
            continue;
        }
        // Key exchange in a protocol protects the session's confidentiality:
        // a recorded session can be decrypted later. A hybrid in a protocol
        // is a key exchange.
        let how = if spec.family == Family::Hybrid {
            Use::Confidentiality
        } else {
            stated_use(spec)
        };
        uses.push((spec, how));
        weakness_findings(asset, spec, "", out);
    }
    if !encrypts {
        // RSA without a stated use beside an RSA key exchange is the key of
        // the certificate that the exchange encrypts to.
        let exchanged: Vec<Family> = uses
            .iter()
            .filter(|(_, how)| *how == Use::Confidentiality)
            .map(|(spec, _)| spec.family)
            .collect();
        uses.retain(|(spec, how)| match how {
            Use::Confidentiality => false,
            Use::Unstated => !exchanged.contains(&spec.family),
            _ => true,
        });
        for (_, how) in &mut uses {
            if *how == Use::SignsOrEncrypts {
                *how = Use::Signature;
            }
        }
    }
    // An algorithm of the protocol that was not identified is said, and so
    // is a name in its settings that this tool does not know. With either
    // the protocol is not called post-quantum.
    let mut said = unknown_labels(&unknown);
    said.extend(names_not_recognised(asset));
    let unidentified = !said.is_empty();
    if unidentified {
        out.push(review_of(asset, &said, false));
    }
    let exchange = |wanted: &dyn Fn(Quantum) -> bool| -> Vec<String> {
        let mut names: Vec<String> = uses
            .iter()
            .filter(|(spec, how)| how.as_confidentiality() && wanted(quantum(spec)))
            .map(|(spec, how)| match how {
                Use::SignsOrEncrypts => {
                    format!(
                        "{}, if it encrypts: what was read does not say",
                        spec.name()
                    )
                }
                _ => spec.name(),
            })
            .collect();
        names.sort();
        names.dedup();
        names
    };
    let resistant = exchange(&|q| {
        matches!(
            q,
            Quantum::PostQuantum | Quantum::PostQuantumOther | Quantum::Hybrid
        )
    });
    let classical = exchange(&|q| q == Quantum::Vulnerable);
    // What NIST says of the classical ones, for the two findings that speak of
    // something else beside them.
    let with_dates = |mut found: Finding| {
        let offered: Vec<&(&AlgorithmSpec, Use)> = uses
            .iter()
            .filter(|(spec, how)| how.as_confidentiality() && quantum(spec) == Quantum::Vulnerable)
            .collect();
        let specs: Vec<AlgorithmSpec> = offered
            .iter()
            .filter(|(spec, _)| !is_by_a_group(spec, &offered))
            .map(|(spec, _)| (*spec).clone())
            .collect();
        let dates = transitions::said_by_name(&specs);
        found.message.push_str(&dates.with(ORDER_KEYS));
        found.source = dates.source;
        found.deadline = dates.first;
        found.reckoned_end = dates.reckoned_end;
        found
    };
    let key_mixed_in = asset
        .properties
        .get("protocol.presharedKeyMix")
        .is_some_and(|v| v == "true");
    if key_mixed_in && !classical.is_empty() {
        // A secret key that both sides hold is mixed into the exchange:
        // breaking the public-key part alone does not give the session keys.
        out.push(with_dates(finding(
            asset,
            "quantum/pre-shared-key",
            Severity::Low,
            Category::HarvestNow,
            format!(
                "The key exchange is classical ({}), and a pre-shared key is mixed into every \
                 session. A recording stays confidential against a quantum computer only as \
                 long as the pre-shared keys stay secret.",
                join_names(&classical)
            ),
            "Keep the pre-shared keys secret and change them from time to time. Move to a \
             post-quantum key exchange when the software offers one.",
            "",
            Some(327),
        )));
    } else if !resistant.is_empty() && !classical.is_empty() {
        // Both are offered: which one a session gets depends on the peer.
        out.push(with_dates(finding(
            asset,
            "quantum/classical-fallback",
            Severity::Medium,
            Category::HarvestNow,
            format!(
                "A post-quantum key exchange is configured ({}), and classical key exchange is \
                 still offered ({}). A session with a peer that lacks the post-quantum one is \
                 agreed classically, and a recording of it can be decrypted once a large \
                 quantum computer exists.",
                join_names(&resistant),
                join_names(&classical)
            ),
            "Keep the post-quantum key exchange first. Remove the classical-only ones once every \
             peer supports it.",
            "",
            Some(327),
        )));
        let rest: Vec<(&AlgorithmSpec, Use)> = uses
            .iter()
            .filter(|(_, how)| !how.as_confidentiality())
            .copied()
            .collect();
        out.extend(quantum_findings_by_use(
            asset,
            &rest,
            Severity::Medium,
            unidentified,
        ));
    } else {
        // One quantum finding for each use, as for a name standing alone
        // that is not read as a whole.
        out.extend(quantum_findings_by_use(
            asset,
            &uses,
            Severity::Medium,
            unidentified,
        ));
    }
    (resistant, classical)
}

/// What a TLS cipher list permits beyond the suites it names, and what a
/// cipher suite that stands as an entry permits beyond its algorithms:
/// suites that do not encrypt, export suites, suites with no authentication
/// of the server (`tls.permits.*`). `from` are the entries that say so: the
/// asset itself, and the suites a protocol points at. The first that permits
/// one gives it.
fn permits_findings(asset: &Asset, from: &[&Asset], out: &mut Vec<Finding>) {
    let said = |property: &str| from.iter().find_map(|entry| entry.properties.get(property));
    let bcp195 = "RFC 9325 (BCP 195), section 4.1";
    // A suite that is made for integrity alone counts where no other one is
    // named.
    let mut null = from
        .iter()
        .filter_map(|entry| entry.properties.get("tls.permits.null"));
    let meant_to_encrypt = null.find(|why| !tls_names::names_an_integrity_suite(why));
    if let Some(why) = meant_to_encrypt {
        out.push(finding(
            asset,
            "weak/no-encryption",
            Severity::Critical,
            Category::WeakToday,
            format!(
                "The settings permit cipher suites that do not encrypt: {why}. A TLS library \
                 that still has such suites may negotiate them."
            ),
            "Take them out of the cipher list (for OpenSSL: add !eNULL).",
            bcp195,
            Some(319),
        ));
    } else if let Some(why) = said("tls.permits.null") {
        out.push(finding(
            asset,
            "weak/no-encryption",
            Severity::High,
            Category::WeakToday,
            format!(
                "The settings permit cipher suites that do not encrypt: {why}, which is defined \
                 for integrity alone."
            ),
            "Take them out of the list of suites for TLS 1.3, unless secrecy is not wanted here.",
            SUITES_OF_RFC_9150,
            Some(319),
        ));
    }
    if let Some(why) = said("tls.permits.export") {
        out.push(finding(
            asset,
            "weak/export-cipher",
            // As `weak/key-size` for a cipher with a key of up to 56 bits.
            Severity::Critical,
            Category::WeakToday,
            format!(
                "The settings permit export cipher suites, which have 40 or 56 bits of \
                 security: {why}. A TLS library that still has such suites may negotiate them."
            ),
            "Take them out of the cipher list (for OpenSSL: add !EXPORT).",
            bcp195,
            Some(326),
        ));
    }
    if let Some(why) = said("tls.permits.anonymous") {
        out.push(finding(
            asset,
            "weak/no-authentication",
            Severity::High,
            Category::WeakToday,
            format!(
                "The settings permit cipher suites without server authentication: {why}. \
                 Anyone in the path can intercept such a session."
            ),
            "Add !aNULL to the cipher list.",
            "OpenSSL manual, openssl-ciphers (aNULL)",
            Some(306),
        ));
    }
    // What only old software makes of the list. The file does not say which
    // software reads it, so this is for the record.
    for (property, rule, what, add) in [
        (
            "tls.permits.null.oldSoftware",
            "weak/no-encryption",
            "cipher suites that do not encrypt",
            "!eNULL",
        ),
        (
            "tls.permits.export.oldSoftware",
            "weak/export-cipher",
            "export cipher suites",
            "!EXP",
        ),
        (
            "tls.permits.anonymous.oldSoftware",
            "weak/no-authentication",
            "cipher suites without server authentication",
            "!aNULL",
        ),
    ] {
        if let Some(why) = said(property) {
            out.push(finding(
                asset,
                rule,
                Severity::Info,
                Category::NeedsReview,
                format!("With old software the settings also permit {what}: {why}."),
                &format!("Add {add} to the cipher list, so that it holds for every version."),
                "",
                None,
            ));
        }
    }
}

/// The highest version that the settings of a file allow, where that is less
/// than TLS 1.3. It is said once, at the entry of that version. Only a full
/// list of the versions counts: not one that a file adds to the default, and
/// not what a scanner saw, which may not know TLS 1.3 itself.
fn highest_below_tls13(
    asset: &Asset,
    protocol: &crate::model::ProtocolAsset,
) -> Option<tlsconf::Version> {
    let added = asset
        .properties
        .get("tls.versions.basis")
        .is_some_and(|basis| basis == tlsconf::TURNED_ON);
    if protocol.kind != crate::model::ProtocolType::Tls
        || added
        || crate::plan::evidence(asset) != "configured"
    {
        return None;
    }
    let versions: Vec<tlsconf::Version> = asset
        .properties
        .get("tls.versions")
        .or_else(|| asset.properties.get(crate::readers::sap::HIGHEST_VERSION))?
        .split(", ")
        .map(|label| tlsconf::Version::parse(&label.replace(' ', "")))
        .collect::<Option<_>>()?;
    let highest = versions.into_iter().max()?;
    let here = protocol
        .version
        .as_deref()
        .is_none_or(|version| version == highest.number());
    (here && highest < tlsconf::Version::Tls13).then_some(highest)
}

/// File sharing of Windows that does not require signed messages. It is the
/// default of many versions of Windows, and the other side may require it.
fn smb_signing_finding(asset: &Asset, out: &mut Vec<Finding>) {
    let is = |name: &str, value: &str| asset.properties.get(name).is_some_and(|v| v == value);
    let required =
        !is("smb.serverSigning", "not required") && !is("smb.clientSigning", "not required");
    if required || (is("smb.version1", "off") && is("smb.version2", "off")) {
        return;
    }
    out.push(finding(
        asset,
        "weak/no-integrity",
        Severity::Medium,
        Category::WeakToday,
        "Signing of SMB messages is not required: when the other side does not require it \
         either, they are not signed. Unless the connection is encrypted, they can then be \
         changed on their way, and a sign-in can be relayed to another computer."
            .to_string(),
        "Set RequireSecuritySignature to 1, after a check that every other side can sign.",
        "Microsoft, Overview of Server Message Block signing",
        Some(353),
    ));
}

/// Whether an entry is about file sharing of Windows or Samba.
fn is_smb(asset: &Asset) -> bool {
    asset.properties.keys().any(|name| name.starts_with("smb."))
}

/// A program that switches off the check of who is at the other end. It may
/// make that check itself, as some libraries do.
fn peer_not_checked_finding(asset: &Asset, kind: crate::model::ProtocolType, why: &str) -> Finding {
    let ssh = kind == crate::model::ProtocolType::Ssh;
    let (who, called) = if asset.basis == Basis::Mentioned {
        let called = " It is called in source code; whether the call ever runs is not known.";
        ("The program switches", called)
    } else {
        ("The settings switch", "")
    };
    finding(
        asset,
        "weak/peer-not-checked",
        Severity::High,
        Category::WeakToday,
        format!(
            "{who} off the check of who is at the other end: {why}. Unless this check is made in \
             another way, anyone in the path can intercept such a session.{called}"
        ),
        if ssh {
            "Load the keys of the known hosts and refuse a host that is not among them."
        } else {
            "Check the certificate and the name of the server. The libraries for TLS do so by \
             themselves where a program does not switch it off."
        },
        if ssh {
            "RFC 4251, section 4.1 (host keys)"
        } else {
            "RFC 9325 (BCP 195), section 7.1 (host name validation)"
        },
        Some(if ssh { 322 } else { 295 }),
    )
}

/// A key that a program makes with a generator for games and simulations.
fn random_key_finding(asset: &Asset, generator: &str) -> Finding {
    finding(
        asset,
        "weak/random-key",
        Severity::High,
        Category::WeakToday,
        format!(
            "A key is made with a random generator that is not for keys ({generator}): its \
             numbers can be predicted. It is called in source code; whether the call ever runs \
             is not known."
        ),
        "Make keys with the generator of the operating system, for example with the module \
         secrets or os.urandom, and replace the keys that were made this way.",
        "Python documentation, module random: completely unsuitable for cryptographic purposes",
        Some(338),
    )
}

/// The findings of a protocol entry that hang on its settings as a whole:
/// a key exchange left to the default, traffic without encryption, weak
/// Kerberos types, a weak version. `exchanges` are the key exchanges it
/// relies on (`relied_on_findings`): those that a quantum computer does not
/// break, and the others. `None` where nothing is encrypted.
fn protocol_defaults(
    asset: &Asset,
    protocol: &crate::model::ProtocolAsset,
    exchanges: Option<(&[String], &[String])>,
    out: &mut Vec<Finding>,
) {
    // The file does not fix the key exchange.
    let by_default = asset
        .properties
        .get("tls.keyExchange.default")
        .or_else(|| asset.properties.get("ssh.keyExchange.default"));
    if let Some(note) = by_default {
        let before_tls13 = protocol.kind == crate::model::ProtocolType::Tls
            && matches!(
                protocol.version.as_deref(),
                Some("1.2" | "1.1" | "1.0" | "3.0" | "2.0")
            );
        if before_tls13 {
            if exchanges
                .is_some_and(|(resistant, classical)| resistant.is_empty() && classical.is_empty())
            {
                let mut found = finding(
                    asset,
                    "quantum/no-post-quantum-in-protocol-version",
                    Severity::Medium,
                    Category::HarvestNow,
                    "This TLS version has no post-quantum key exchange: a session agreed with \
                     RSA, DHE or ECDHE can be recorded and decrypted once a large quantum \
                     computer exists. Which of them is used is left to the TLS library here."
                        .to_string(),
                    "Plan the move of this service to TLS 1.3 with a post-quantum hybrid group.",
                    "RFC 9851, section 2",
                    Some(327),
                );
                // The library can pick one of the curves that end first.
                found.reckoned_end = Some(transitions::YEAR_OF_THE_SHORT_CURVES);
                out.push(found);
            }
        } else {
            out.push(finding(
                asset,
                "review/key-exchange-by-default",
                Severity::Info,
                Category::NeedsReview,
                format!(
                    "The key exchange is left to the default of the installed software ({note}). \
                     Whether a post-quantum key exchange is offered depends on its version."
                ),
                "Check the default of the installed version, or set the list in the file with a \
                 post-quantum hybrid first.",
                "",
                None,
            ));
        }
    }

    if let Some(highest) = highest_below_tls13(asset, protocol) {
        out.push(finding(
            asset,
            "quantum/tls13-left-out",
            Severity::Low,
            Category::HarvestNow,
            format!(
                "These settings allow {} at most. Only TLS 1.3 has a post-quantum key exchange.",
                highest.label()
            ),
            "Allow TLS 1.3 as well. US agencies have to support it by 2 January 2030.",
            // "agencies must support Transport Layer Security (TLS) protocol
            // version 1.3 or a successor version as soon as practicable, but
            // not later than January 2, 2030"
            "OMB M-26-15, appendix A, section 4; RFC 9851, section 2",
            Some(327),
        ));
    }

    not_encrypted_finding(asset, out);
    if let Some(why) = asset.properties.get("protocol.noEncryption") {
        // Its reader says where a standard defines the setting for integrity
        // alone. No other setting without encryption is any better than one
        // with a key of 40 bits, which everybody can search.
        let (severity, more) = match asset.properties.get(INTEGRITY_ONLY) {
            Some(standard) => (
                Severity::High,
                format!(" It is defined for integrity alone ({standard})."),
            ),
            None => (Severity::Critical, String::new()),
        };
        out.push(finding(
            asset,
            "weak/no-encryption",
            severity,
            Category::WeakToday,
            format!("The settings allow traffic without encryption: {why}.{more}"),
            if asset.properties.contains_key("snmp.versions") {
                "Use SNMPv3 with authentication and privacy for access and notifications."
            } else if asset.properties.contains_key(crate::readers::sap::SNC) {
                "Set snc/data_protection/max and snc/data_protection/use to 3, which encrypts."
            } else if asset.properties.contains_key("database.tls") {
                "Let the connection use TLS, and check the certificate of the database server."
            } else if asset.properties.contains_key("rdp.securityLayer") {
                "Let Remote Desktop use TLS (SecurityLayer 2, or security_layer=tls of xrdp) and the \
                 high level of encryption."
            } else if asset.properties.contains_key("smb.clientPlaintextAuth") {
                "Set client plaintext auth to no, which is what Samba does without the setting."
            } else if is_smb(asset) {
                "Set it to required, which lets nobody connect without encryption, or take the \
                 line out: then both sides can agree on encryption."
            } else if asset
                .properties
                .contains_key(crate::readers::tlsoff::SWITCHED_OFF)
            {
                "Switch TLS on, unless only this computer uses the service or a program in front \
                 of it encrypts the traffic."
            } else if protocol.kind == crate::model::ProtocolType::Tls {
                "Disable NULL ciphers in the TLS policy and require encrypted suites."
            } else if protocol.kind == crate::model::ProtocolType::Wpa {
                "Use WPA3 (SAE), or WPA2 with CCMP. Where everybody may join the network, use \
                 OWE, which encrypts without a password."
            } else {
                "Take the setting out. It is acceptable only where secrecy is not wanted."
            },
            "",
            Some(319),
        ));
    }
    if let Some(why) = asset.properties.get("protocol.noIntegrity") {
        let of_openvpn = asset.properties.keys().any(|k| k.starts_with("openvpn."));
        let by_smb_server = asset.properties.contains_key("smb.serverSigning");
        let (advice, source) = if of_openvpn {
            (
                "Set a hash for the packets on both sides (auth SHA256), or use only AES-GCM or \
                 ChaCha20-Poly1305, which protect the data themselves.",
                "openvpn(8), --auth: none disables authentication",
            )
        } else if protocol.kind == crate::model::ProtocolType::Ipsec {
            (
                "Set an algorithm for integrity beside the cipher, such as HMAC-SHA-256, or use \
                 AES-GCM or ChaCha20-Poly1305, which protect the data themselves.",
                "RFC 8221, section 4: encryption without authentication MUST NOT be used",
            )
        } else if by_smb_server {
            (
                "Set server signing to mandatory, after a check that every client can sign.",
                "smb.conf(5), server signing",
            )
        } else if is_smb(asset) {
            (
                "Set client signing to required, after a check that every server can sign.",
                "smb.conf(5), client signing",
            )
        } else {
            (
                "Take none out of the list of MACs.",
                "RFC 4253, section 6.4: no MAC is not recommended",
            )
        };
        // It still signs for a client that requires it, as a server of Windows
        // does (`smb_signing_finding`). Only old releases of OpenVPN take a
        // cipher without protection where none is set.
        let by_old_releases = asset
            .properties
            .get("openvpn.dataCiphers")
            .is_some_and(|said| said == tlsconf::CIPHERS_OF_OPENVPN_NOT_SET);
        let severity = if by_smb_server || by_old_releases {
            Severity::Medium
        } else {
            Severity::High
        };
        out.push(finding(
            asset,
            "weak/no-integrity",
            severity,
            Category::WeakToday,
            format!("Traffic can be changed on its way without being noticed: {why}."),
            advice,
            source,
            Some(353),
        ));
    }
    smb_signing_finding(asset, out);
    for_every_program(asset, out);
    if asset
        .properties
        .get("kerberos.weakCryptoAllowed")
        .is_some_and(|v| v == "true")
    {
        out.push(finding(
            asset,
            "weak/legacy-cipher",
            Severity::High,
            Category::WeakToday,
            "allow_weak_crypto is on: encryption types that are weak today, single DES among \
             them, are permitted."
                .to_string(),
            "Turn allow_weak_crypto off and re-key the principals that still have such keys.",
            "RFC 6649 (deprecation of DES in Kerberos); RFC 8429 (Triple DES and RC4)",
            Some(327),
        ));
    }
    if let Some(why) = asset.properties.get(code::PEER_NOT_CHECKED) {
        out.push(peer_not_checked_finding(asset, protocol.kind, why));
    } else if asset
        .properties
        .get("certificateCheck")
        .is_some_and(|v| v == "off")
    {
        let why = "the certificate of the server is not checked";
        out.push(peer_not_checked_finding(asset, protocol.kind, why));
    }
    if let Some(reason) = asset.properties.get("protocol.weakVersion") {
        // Windows gives it only to a program that asks for it by name.
        let on_request = asset.properties.contains_key("schannel.state");
        let (advice, source) = match protocol.kind {
            crate::model::ProtocolType::Ssh => ("Remove protocol 1 from the Protocol setting.", ""),
            crate::model::ProtocolType::Other if asset.properties.contains_key("snmp.versions") => {
                ("Require SNMPv3 with authentication and privacy.", "")
            }
            crate::model::ProtocolType::Other if is_smb(asset) => (
                "Allow SMB 2.02 and later only, and use SMB 3 with encryption where every \
                 client has it.",
                "",
            ),
            crate::model::ProtocolType::Wpa => (
                "Remove WEP and original WPA from the enabled wireless security choices.",
                "",
            ),
            crate::model::ProtocolType::Ike | crate::model::ProtocolType::Ipsec => (
                "Move the connection to IKEv2.",
                "RFC 9395 (deprecation of IKEv1)",
            ),
            _ if on_request => (
                "Set the value Enabled in this key to 0: then no program gets this version.",
                "RFC 9325 (BCP 195), section 3.1.1; RFC 8996; Microsoft, TLS/SSL Settings",
            ),
            _ => (
                "Disable this protocol version. Post-quantum key exchange is specified for TLS \
                 1.3 only.",
                "RFC 9325 (BCP 195), section 3.1.1; RFC 8996; RFC 9851, section 2",
            ),
        };
        out.push(finding(
            asset,
            "weak/protocol-version",
            if on_request {
                Severity::Medium
            } else {
                Severity::High
            },
            Category::WeakToday,
            format!("{reason}."),
            advice,
            source,
            Some(327),
        ));
    }
}

#[cfg(test)]
mod nist_table_tests;
#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        AssetKind, CertificateAsset, Curve, Found, HashAlg, MaterialAsset, Mode, Occurrence,
        Related, RsaScheme,
    };
    use crate::readers::keys::{self, Encryption, KeyProtection};

    fn inventory(found: Found) -> Inventory {
        let mut inv = Inventory::new(100);
        inv.absorb(found);
        inv.finish();
        assess(&mut inv);
        inv
    }

    fn rules(inv: &Inventory) -> Vec<&'static str> {
        inv.findings.iter().map(|f| f.rule).collect()
    }

    fn occ() -> Occurrence {
        Occurrence::at("f")
    }

    /// A post-quantum scheme that is no standard is never called safe, and
    /// what is known of it is said, whatever relies on it.
    #[test]
    fn schemes_that_are_no_standard_are_said_to_be_that() {
        let judged = |kind: &str, name: &str| -> Vec<(&'static str, Severity, String)> {
            let mut found = Found::new();
            let spec = AlgorithmSpec::unknown(name);
            let algorithm = Asset::algorithm(spec.clone(), Basis::Read, occ());
            let reference = algorithm.bom_ref.clone();
            found.add(algorithm);
            if kind == "key" {
                let mut key = MaterialAsset::new(MaterialType::PublicKey);
                key.algorithm = Some(reference.clone());
                found.add(Asset::new(
                    "key".to_string(),
                    "a key".to_string(),
                    AssetKind::Material(Box::new(key)),
                    Basis::Read,
                    occ(),
                ));
            }
            let wanted = if kind == "key" {
                "key"
            } else {
                reference.as_str()
            };
            inventory(found)
                .findings
                .iter()
                .filter(|f| f.asset == wanted)
                .map(|f| (f.rule, f.severity, f.message.clone()))
                .collect()
        };
        for kind in ["algorithm", "key"] {
            for (name, rule, severity, words) in [
                (
                    "SIKEp434",
                    "weak/broken-scheme",
                    Severity::Critical,
                    "should not be used",
                ),
                (
                    "Rainbow-I-Classic",
                    "weak/broken-scheme",
                    Severity::High,
                    "one laptop",
                ),
                (
                    "SQIsign-L1",
                    "review/no-standard",
                    Severity::Medium,
                    "third round",
                ),
                (
                    "MAYO-1",
                    "review/no-standard",
                    Severity::Medium,
                    "attacks on some",
                ),
                (
                    "PERK-I-fast-3",
                    "review/no-standard",
                    Severity::Medium,
                    "no longer considers",
                ),
                (
                    "mayonnaise",
                    "review/not-identified",
                    Severity::Medium,
                    "Not identified",
                ),
            ] {
                let found = judged(kind, name);
                assert_eq!(found.len(), 1, "{kind} {name}: {found:?}");
                let (given, how, message) = &found[0];
                assert_eq!(*given, rule, "{kind} {name}");
                assert!(message.contains(words), "{kind} {name}: {message}");
                // An unknown key is judged as a key that is broken.
                let raised = kind == "key" && rule.starts_with("review/");
                let severity = if raised { Severity::High } else { severity };
                assert_eq!(*how, severity, "{kind} {name}");
            }
        }
        // Behind a classical algorithm it is seen as well.
        let found = judged("algorithm", "p256_mayo1");
        assert!(
            found.iter().any(|(rule, ..)| *rule == "review/no-standard"),
            "{found:?}"
        );
    }

    /// The date of the order goes by the use: 2030 for the exchange of keys,
    /// 2031 for signatures. A key below the minimum has no date.
    #[test]
    fn the_dates_of_the_order_stand_beside_those_of_nist() {
        let message = |spec: AlgorithmSpec| {
            let mut found = Found::new();
            keys::emit_algorithm(&mut found, &spec, Basis::Read, &occ(), &[], None);
            inventory(found)
                .findings
                .iter()
                .find(|finding| finding.rule.starts_with("quantum/"))
                .map(|finding| (finding.message.clone(), finding.source))
                .unwrap()
        };
        const SHORT_CURVE: &str = "NIST: deprecated since 30 December 2026, disallowed after 2027.";
        const RSA: &str = "NIST: deprecated after 2028, disallowed after 2032 (planned).";
        const KEYS: &str = "31 December 2030 (key establishment)";
        const SIGNATURES: &str = "31 December 2031 (signatures)";
        for (spec, nist, keys, signatures) in [
            (
                AlgorithmSpec::new(Family::Ecdh).on(Curve::P256).ephemeral(),
                SHORT_CURVE,
                true,
                false,
            ),
            (
                AlgorithmSpec::new(Family::Ecdsa)
                    .on(Curve::P256)
                    .with_digest(HashAlg::Sha256),
                SHORT_CURVE,
                false,
                true,
            ),
            (AlgorithmSpec::new(Family::Rsa).bits(2048), RSA, true, true),
        ] {
            let (text, source) = message(spec);
            assert!(text.contains(nist), "{text}");
            assert_eq!(text.contains(KEYS), keys, "{text}");
            assert_eq!(text.contains(SIGNATURES), signatures, "{text}");
            assert!(text.contains("US federal agencies"), "{text}");
            assert!(source.contains("Executive Order 14412"), "{source}");
        }
        let (text, source) = message(AlgorithmSpec::new(Family::Rsa).bits(1024));
        assert!(!text.contains("20"), "{text}");
        assert_eq!(source, "");
    }

    /// A function in a program or a library shows that an algorithm is there,
    /// a key or a setting that it is used.
    #[test]
    fn post_quantum_is_in_use_only_where_something_uses_it() {
        let spec = || AlgorithmSpec::new(Family::MlDsa).set("ML-DSA-65");
        let message = |asset: Asset| {
            let mut found = Found::new();
            found.add(asset);
            let inv = inventory(found);
            let finding = inv
                .findings
                .iter()
                .find(|finding| finding.rule == "quantum/post-quantum")
                .unwrap();
            assert_eq!(finding.category.heading(), "Post-quantum algorithms found");
            finding.message.clone()
        };
        assert_eq!(
            message(Asset::algorithm(spec(), Basis::Read, occ())),
            "Uses ML-DSA-65, made to withstand a quantum computer."
        );
        for (family, name, said) in [
            (
                Family::Falcon,
                "Falcon-512",
                "still writing the standard, FIPS 206",
            ),
            (Family::Hqc, "HQC-128", "still writing the standard."),
            (Family::Bike, "BIKE-L1", "BIKE-L1 is no standard of NIST."),
        ] {
            let spec = AlgorithmSpec::new(family).set(name);
            let message = message(Asset::algorithm(spec, Basis::Read, occ()));
            assert!(message.contains(said), "{message}");
        }
        assert_eq!(
            message(Asset::algorithm(spec(), Basis::Mentioned, occ())),
            "Names ML-DSA-65, made to withstand a quantum computer. Whether anything uses it is \
             not known."
        );
    }

    #[test]
    fn the_end_of_sha1_and_of_the_hashes_of_112_bits_is_said() {
        let ends = |spec: AlgorithmSpec| -> Vec<Finding> {
            let mut found = Found::new();
            found.add(Asset::algorithm(spec, Basis::Read, occ()));
            let mut findings = inventory(found).findings;
            findings.retain(|f| f.rule == HASH_FUNCTION_ENDS);
            findings
        };
        let with = |family, hash| AlgorithmSpec::new(family).with_digest(hash);
        let signature = |hash| with(Family::Rsa, hash).scheme(RsaScheme::Pkcs1v15Signature);
        for (spec, name, why) in [
            (
                with(Family::Hmac, HashAlg::Sha1),
                "HMAC-SHA-1",
                "SHA-1 outside signatures",
            ),
            (
                with(Family::Hkdf, HashAlg::Sha1),
                "HKDF-SHA-1",
                "SHA-1 outside signatures",
            ),
            (
                with(Family::Pbkdf2, HashAlg::Sha1),
                "PBKDF2-SHA-1",
                "SHA-1 outside signatures",
            ),
            (HashAlg::Sha1.spec(), "SHA-1", "SHA-1 outside signatures"),
            (HashAlg::Sha224.spec(), "SHA-224", "112 bits of security"),
            (
                HashAlg::Sha512_224.spec(),
                "SHA-512/224",
                "112 bits of security",
            ),
            (HashAlg::Sha3_224.spec(), "SHA3-224", "112 bits of security"),
            (
                with(Family::Hmac, HashAlg::Sha224),
                "HMAC-SHA-224",
                "112 bits of security",
            ),
            (
                signature(HashAlg::Sha224),
                "RSA-PKCS1-1.5-SHA-224",
                "112 bits of security",
            ),
        ] {
            let found = ends(spec);
            assert_eq!(found.len(), 1, "{name}");
            let one = &found[0];
            assert!(
                one.message.ends_with(&format!(" Here: {name}.")),
                "{}",
                one.message
            );
            assert!(one.message.contains("2030"), "{}", one.message);
            assert_eq!(one.source, NIST_TRANSITIONS);
            assert!(one.message.contains(why), "{name}: {}", one.message);
            assert_eq!(
                (one.severity, one.category),
                (Severity::Low, Category::Lifecycle)
            );
            let years = one.deadline.unwrap();
            assert_eq!(
                (years.deprecated_after, years.disallowed_after),
                (Some(2026), Some(2030))
            );
        }
        for spec in [
            // A signature over SHA-1 is weak today, and said to be so.
            signature(HashAlg::Sha1),
            with(Family::Hmac, HashAlg::Sha256),
            with(Family::Pbkdf2, HashAlg::Sha512),
            HashAlg::Sha512_256.spec(),
            HashAlg::Shake128.spec(),
            HashAlg::Md5.spec(),
            AlgorithmSpec::new(Family::Aes).bits(128),
            AlgorithmSpec::new(Family::Hmac),
        ] {
            assert!(ends(spec.clone()).is_empty(), "{}", spec.name());
        }
    }

    #[test]
    fn a_setting_has_one_finding_about_the_end_of_sha1_that_names_what_uses_it() {
        let text = "KexAlgorithms diffie-hellman-group14-sha1\n\
                    MACs hmac-sha1,hmac-sha1-96,hmac-sha1-etm@openssh.com,hmac-sha2-256\n";
        let limits = crate::limits::Limits::default();
        let cx = crate::readers::Ctx {
            limits: &limits,
            now_unix: 1_800_000_000,
        };
        let bytes = text.as_bytes().to_vec();
        let mut view = crate::fsio::FileView::from_bytes("sshd_config", bytes, &limits);
        let inv = inventory(crate::readers::read_file(&mut view, &cx).0);
        let ends: Vec<&Finding> = inv
            .findings
            .iter()
            .filter(|f| f.rule == HASH_FUNCTION_ENDS)
            .collect();
        assert_eq!(ends.len(), 1, "{ends:?}");
        assert!(ends[0].asset_name.starts_with("SSH settings"));
        assert!(
            ends[0].message.contains("HMAC-SHA-1, HMAC-SHA-1-96"),
            "{}",
            ends[0].message
        );
        assert!(!ends[0].message.contains("SHA-256"));

        // However many there are, the finding stays short.
        let mut many = Vec::new();
        let asset = Asset::algorithm(HashAlg::Sha1.spec(), Basis::Read, occ());
        for number in 0..50 {
            hash_end_finding(&asset, &format!("A{number}"), HashAlg::Sha1, "", &mut many);
        }
        assert_eq!(many.len(), 1);
        assert!(
            many[0].message.ends_with("A6, A7, and others."),
            "{}",
            many[0].message
        );
    }

    /// The places that each finding is about, as `rule: a, b`.
    fn places_of_findings(inv: &Inventory) -> Vec<String> {
        inv.findings
            .iter()
            .map(|found| {
                let asset = inv.get(&found.asset).unwrap();
                let about: Vec<String> = asset
                    .occurrences
                    .iter()
                    .filter(|place| found.is_about(place))
                    .map(Occurrence::place)
                    .collect();
                assert_eq!(found.location.as_ref().unwrap().place(), about[0]);
                format!("{}: {}", found.rule, about.join(", "))
            })
            .collect()
    }

    #[test]
    fn one_key_kept_in_three_ways_has_each_finding_where_it_is_kept_so() {
        let mut found = Found::new();
        let mut facts = keys::bare_facts(AlgorithmSpec::new(Family::Rsa).bits(2048), Basis::Read);
        facts.public_bytes = Some(b"the public half".to_vec());
        let locked = |cipher: AlgorithmSpec| Encryption {
            kdf: None,
            cipher: Some(cipher),
            iterations: None,
            unknown_oid: None,
            notes: Vec::new(),
        };
        let des = Encryption {
            kdf: Some(AlgorithmSpec::new(Family::Pbkdf2)),
            iterations: Some(100),
            ..locked(AlgorithmSpec::new(Family::Des))
        };
        let aes = locked(AlgorithmSpec::new(Family::Aes).bits(256));
        for (place, how) in [
            ("a.key", KeyProtection::Password(&aes)),
            ("b.key", KeyProtection::Clear),
            ("c.key", KeyProtection::Password(&des)),
            ("d.key", KeyProtection::Clear),
        ] {
            let at = Occurrence::at(place).context("PEM block 1");
            keys::emit_private_key(&mut found, &facts, "PKCS#8", how, b"x", &at);
        }
        let inv = inventory(found);
        assert_eq!(
            places_of_findings(&inv),
            [
                "weak/des: c.key",
                "protection/unencrypted-private-key: b.key, d.key",
                "protection/low-iteration-count: c.key",
                "quantum/public-key: a.key, b.key, c.key, d.key",
            ]
        );
        // Each place says how the key is kept there.
        let key = inv
            .assets()
            .find(|asset| asset.name == "RSA-2048 private key")
            .unwrap();
        let notes: Vec<&str> = key
            .occurrences
            .iter()
            .filter_map(|place| place.context.as_deref())
            .collect();
        assert_eq!(
            notes,
            [
                "PEM block 1, encrypted (AES-256)",
                "PEM block 1, not encrypted",
                "PEM block 1, encrypted (DES, PBKDF2, 100 iterations)",
                "PEM block 1, not encrypted",
            ]
        );
    }

    #[test]
    fn a_file_keeps_its_findings_beside_other_files() {
        let mut facts = keys::bare_facts(AlgorithmSpec::new(Family::Rsa).bits(1024), Basis::Read);
        facts.public_bytes = Some(b"the public half".to_vec());
        let public = |found: &mut Found| {
            keys::emit_public_key(found, &facts, "OpenSSH", &Occurrence::at("authorized_keys"));
        };
        let old = AlgorithmSpec::new(Family::Des);
        let named = |found: &mut Found| {
            let place = Occurrence::at("notes.asc");
            found.add(Asset::algorithm(old.clone(), Basis::Read, place));
        };
        // Alone.
        let mut found = Found::new();
        public(&mut found);
        named(&mut found);
        let alone = places_of_findings(&inventory(found));
        assert_eq!(
            alone,
            [
                "weak/des: notes.asc",
                "weak/key-size: authorized_keys",
                "quantum/public-key: authorized_keys",
            ]
        );
        // Beside the private half of the key, which is locked with the same
        // cipher: what is said of the two files stays.
        let mut found = Found::new();
        public(&mut found);
        named(&mut found);
        let locked = Encryption {
            kdf: None,
            cipher: Some(old.clone()),
            iterations: None,
            unknown_oid: None,
            notes: Vec::new(),
        };
        keys::emit_private_key(
            &mut found,
            &facts,
            "PKCS#8",
            KeyProtection::Password(&locked),
            b"x",
            &Occurrence::at("id_rsa"),
        );
        let mut together = places_of_findings(&inventory(found));
        for line in &alone {
            let at = together.iter().position(|have| have == line);
            assert!(at.is_some(), "{line} is not in {together:?}");
            together.remove(at.unwrap());
        }
        together.sort();
        assert_eq!(
            together,
            [
                "quantum/public-key: id_rsa",
                "weak/des: id_rsa",
                "weak/key-size: id_rsa",
            ]
        );
    }

    #[test]
    fn words_in_the_note_of_a_place_are_whole_ones() {
        let place = Occurrence::at("a").context("encrypted (AES-256-CBC, PBKDF2-SHA-1), kept");
        for (words, there) in [
            ("AES-256-CBC", true),
            ("PBKDF2-SHA-1", true),
            ("kept", true),
            ("AES-256", false),
            ("SHA-1", false),
            ("not encrypted", false),
        ] {
            assert_eq!(notes(&place, words), there, "{words}");
        }
        for (note, rounds) in [
            ("1000 iterations: call in source code", Some(1000)),
            ("1 iteration, the hash is chosen at run time: call", Some(1)),
            ("cost 12: call in source code", None),
            ("iterations", None),
        ] {
            assert_eq!(
                rounds_of(&Occurrence::at("a").context(note)),
                rounds,
                "{note}"
            );
        }
    }

    #[test]
    fn an_unprotected_rsa_private_key_gets_two_findings() {
        let mut found = Found::new();
        let facts = keys::bare_facts(AlgorithmSpec::new(Family::Rsa).bits(2048), Basis::Read);
        keys::emit_private_key(
            &mut found,
            &facts,
            "PKCS#8",
            KeyProtection::Clear,
            b"x",
            &occ(),
        );
        let inv = inventory(found);
        assert_eq!(
            rules(&inv),
            vec!["protection/unencrypted-private-key", "quantum/public-key"]
        );
        let q = inv
            .findings
            .iter()
            .find(|f| f.rule == "quantum/public-key")
            .unwrap();
        assert_eq!(q.deadline.unwrap().disallowed_after, Some(2032));
        assert!(q.message.contains("RSA-2048"));
        assert!(q.message.contains("2032"));
        assert_eq!(q.source, transitions::NIST_AND_ORDER);
    }

    #[test]
    fn a_weak_key_with_weak_protection_is_reported_as_weak_today_first() {
        let mut found = Found::new();
        let facts = keys::bare_facts(AlgorithmSpec::new(Family::Rsa).bits(1024), Basis::Read);
        let enc = keys::read_dek_info("DES-EDE3-CBC,00");
        keys::emit_private_key(
            &mut found,
            &facts,
            "PKCS#1",
            KeyProtection::Password(&enc),
            b"x",
            &occ(),
        );
        let inv = inventory(found);
        let r = rules(&inv);
        assert_eq!(inv.findings[0].category, Category::WeakToday);
        assert!(r.contains(&"weak/key-size"));
        assert!(r.contains(&"weak/triple-des"));
        assert!(r.contains(&"weak/key-derivation"));
        assert!(r.contains(&"quantum/public-key"));
        assert!(!r.contains(&"protection/unencrypted-private-key"));
        // Categories come in report order.
        let categories: Vec<Category> = inv.findings.iter().map(|f| f.category).collect();
        let mut sorted = categories.clone();
        sorted.sort();
        assert_eq!(categories, sorted);
    }

    fn ciphertext(found: &mut Found, wrap: AlgorithmSpec, content: AlgorithmSpec) {
        let wrap_ref = keys::emit_algorithm(found, &wrap, Basis::Read, &occ(), &[], None);
        let content_ref = keys::emit_algorithm(found, &content, Basis::Read, &occ(), &[], None);
        let mut m = MaterialAsset::new(MaterialType::Ciphertext);
        m.related
            .push(Related::new("keyEncryptionAlgorithm", &wrap_ref));
        m.related
            .push(Related::new("contentEncryptionAlgorithm", &content_ref));
        found.add(Asset::new(
            "crypto/ciphertext/x".to_string(),
            "data".to_string(),
            AssetKind::Material(Box::new(m)),
            Basis::Read,
            occ(),
        ));
    }

    #[test]
    fn data_encrypted_to_a_classical_key_is_harvest_now_decrypt_later() {
        let mut found = Found::new();
        ciphertext(
            &mut found,
            AlgorithmSpec::new(Family::Rsa).scheme(RsaScheme::Pkcs1v15Encryption),
            AlgorithmSpec::new(Family::Aes).bits(256).mode(Mode::Gcm),
        );
        let inv = inventory(found);
        assert_eq!(
            rules(&inv),
            vec![
                "weak/rsa-encryption-padding",
                "quantum/harvest-now-decrypt-later"
            ]
        );
        assert_eq!(inv.findings[1].category, Category::HarvestNow);
        assert_eq!(inv.findings[1].severity, Severity::High);
        assert!(inv
            .findings
            .iter()
            .all(|f| f.asset == "crypto/ciphertext/x"));
    }

    #[test]
    fn the_key_exchange_of_a_cipher_suite_is_not_told_to_use_another_padding() {
        let rsa = AlgorithmSpec::new(Family::Rsa).scheme(RsaScheme::Pkcs1v15Encryption);
        for (kind, role, wanted) in [
            (ProtocolType::Tls, "algorithm", false),
            (ProtocolType::Other, "keyExchange", false),
            // Settings for tokens or for encrypted XML.
            (ProtocolType::Other, "keyEncryptionAlgorithm", true),
        ] {
            let mut found = Found::new();
            let reference = keys::emit_algorithm(&mut found, &rsa, Basis::Read, &occ(), &[], None);
            let mut protocol = crate::model::ProtocolAsset::new(kind, None);
            protocol.related.push(Related::new(role, &reference));
            found.add(Asset::new(
                "crypto/protocol/x".to_string(),
                "settings".to_string(),
                AssetKind::Protocol(Box::new(protocol)),
                Basis::Read,
                occ(),
            ));
            let said = rules(&inventory(found)).contains(&classify::RSA_ENCRYPTION_PADDING);
            assert_eq!(said, wanted, "{kind:?} {role}");
        }
    }

    #[test]
    fn a_cipher_suite_beside_named_groups_has_their_dates_and_no_sentence_of_its_own() {
        let dates_of = |names: &[&str]| -> String {
            let mut found = Found::new();
            let mut protocol = crate::model::ProtocolAsset::new(ProtocolType::Tls, None);
            for name in names {
                let spec = crate::knowledge::names::parse(name).unwrap();
                let reference =
                    keys::emit_algorithm(&mut found, &spec, Basis::Read, &occ(), &[], None);
                protocol.related.push(Related::new("algorithm", &reference));
            }
            found.add(Asset::new(
                "crypto/protocol/x".to_string(),
                "settings".to_string(),
                AssetKind::Protocol(Box::new(protocol)),
                Basis::Read,
                occ(),
            ));
            let inv = inventory(found);
            let mut messages = inv
                .findings
                .iter()
                .filter(|f| f.rule == "quantum/harvest-now-decrypt-later")
                .map(|f| f.message.clone());
            let message = messages.next().unwrap();
            let (rest, said) = message.split_once("computer exists.").unwrap();
            for name in names {
                assert!(rest.contains(name), "{name}: {rest}");
            }
            said.split(" For high value").next().unwrap().to_string()
        };
        let x25519 = " NSA, CISA, NIST and others ask to leave x25519 on an accelerated \
                      timeline, as every curve over a prime field other than P-384 and P-521. \
                      NIST does not approve x25519 on its own, because SP 800-56A Rev. 3 does \
                      not have it; hybrids with ML-KEM are not affected.";
        assert_eq!(dates_of(&["ECDHE", "x25519"]), x25519);
        let short = " NIST: deprecated since 30 December 2026, disallowed after 2027.";
        assert_eq!(dates_of(&["ECDHE", "ECDH-P-256"]), short);
        let later = " NIST: deprecated after 2028, disallowed after 2032 (planned).";
        assert_eq!(dates_of(&["ECDH-P-384", "ECDHE"]), later);
        assert_eq!(dates_of(&["FFDHE", "FFDHE-ffdhe3072"]), later);
        // Where no group for it was read, both cases are said.
        for (names, what) in [
            (&["ECDHE"] as &[&str], "the size of the curve was not read"),
            (&["ECDH"], "the size of the curve was not read"),
            (
                &["ECDHE", "FFDHE-ffdhe3072"],
                "ECDHE by the curve, which was not read",
            ),
            (&["FFDHE"], "the group was not read"),
            (&["FFDHE", "x25519"], "the group was not read"),
            // A suite with a key of its own is not agreed on these groups.
            (
                &["ECDH", "ECDH-P-384"],
                "ECDH by the curve, which was not read",
            ),
        ] {
            let said = dates_of(names);
            assert!(said.contains(what), "{names:?}: {said}");
        }
    }

    /// The finding of a protocol with these algorithms about its key exchange.
    fn of_an_exchange(names: &[&str], key_mixed_in: bool) -> Finding {
        let mut found = Found::new();
        let mut protocol = crate::model::ProtocolAsset::new(ProtocolType::Tls, None);
        for name in names {
            let spec = crate::knowledge::names::parse(name).unwrap();
            let reference = keys::emit_algorithm(&mut found, &spec, Basis::Read, &occ(), &[], None);
            protocol.related.push(Related::new("algorithm", &reference));
        }
        let mut asset = Asset::new(
            "crypto/protocol/x".to_string(),
            "settings".to_string(),
            AssetKind::Protocol(Box::new(protocol)),
            Basis::Read,
            occ(),
        );
        if key_mixed_in {
            asset = asset.with("protocol.presharedKeyMix", "true");
        }
        found.add(asset);
        let mut all = inventory(found).findings;
        all.retain(|f| f.asset_name == "settings" && f.category == Category::HarvestNow);
        assert_eq!(all.len(), 1, "{all:?}");
        all.remove(0)
    }

    /// What is offered beside a hybrid ends when NIST ends it: the finding has
    /// the dates of the one that ends first, and says whose they are.
    #[test]
    fn what_is_offered_beside_a_hybrid_has_its_dates() {
        let hybrid = "X25519MLKEM768";
        let of = |names: &[&str]| {
            let found = of_an_exchange(&[&[hybrid], names].concat(), false);
            assert_eq!(found.rule, "quantum/classical-fallback");
            assert_eq!(found.severity, Severity::Medium);
            let (_, said) = found.message.split_once("computer exists.").unwrap();
            (
                said.to_string(),
                found.deadline.and_then(|dates| dates.disallowed_after),
                found.source,
            )
        };
        let (said, year, source) = of(&["ECDHE-P-256", "x25519"]);
        assert!(
            said.starts_with(
                " NIST: ECDHE-P-256 deprecated since 30 December 2026, disallowed after 2027. \
                 NSA, CISA, NIST and others ask to leave x25519 on an accelerated timeline"
            ),
            "{said}"
        );
        assert!(
            said.ends_with(
                "Executive Order 14412 sets 31 December 2030 (key \
             establishment)."
            ),
            "{said}"
        );
        assert_eq!(
            (year, source),
            (Some(2027), transitions::NIST_JOINT_AND_ORDER)
        );
        let (said, year, _) = of(&["ECDHE", "ECDHE-P-384", "FFDHE-ffdhe3072"]);
        assert!(!said.contains("not read"), "{said}");
        assert!(
            said.starts_with(" NIST: ECDHE-P-384 and FFDHE-ffdhe3072 deprecated after 2028"),
            "{said}"
        );
        assert_eq!(year, Some(2032));
        // X25519 has no year of NIST.
        let (said, year, source) = of(&["x25519"]);
        assert!(said.contains("ask to leave x25519"), "{said}");
        assert_eq!((year, source), (None, transitions::NIST_JOINT_AND_ORDER));
        // A secret key that is mixed in does not move the date of the curve.
        let mixed = of_an_exchange(&["ECDHE-P-256"], true);
        assert_eq!(
            (mixed.rule, mixed.severity),
            ("quantum/pre-shared-key", Severity::Low)
        );
        assert!(
            mixed.message.contains(
                " NIST: ECDHE-P-256 deprecated since 30 December 2026, disallowed after 2027."
            ),
            "{}",
            mixed.message
        );
        assert_eq!(mixed.deadline.unwrap().disallowed_after, Some(2027));
        assert_eq!(mixed.source, transitions::NIST_AND_ORDER);
    }

    /// The group exchange of SSH, and a group whose size is not known here,
    /// keep a word of their own beside other groups, and alone.
    #[test]
    fn an_exchange_with_a_name_of_its_own_is_not_passed_over() {
        let said = |names: &[&str]| {
            let found = of_an_exchange(names, false);
            assert_eq!(found.rule, "quantum/harvest-now-decrypt-later");
            assert!(!found.source.is_empty(), "{names:?}");
            (found.message, found.deadline)
        };
        let (alone, dates) = said(&["FFDHE-group-exchange"]);
        assert!(
            alone.contains(
                " NIST: the group was not read; safe-prime groups of 2048 bits or more are \
                 deprecated after 2028 and disallowed after 2032 (planned), all others are \
                 disallowed."
            ),
            "{alone}"
        );
        assert!(alone.contains("Executive Order 14412"), "{alone}");
        assert_eq!(dates, None);
        let (beside, dates) = said(&["FFDHE-group-exchange", "FFDHE-modp4096"]);
        assert!(
            beside.contains(
                " NIST: FFDHE-modp4096 deprecated after 2028, disallowed after 2032 (planned); \
                 FFDHE-group-exchange by the group, which was not read."
            ),
            "{beside}"
        );
        assert_eq!(dates.unwrap().disallowed_after, Some(2032));
        let (gost, _) = said(&["ECDHE-GC256A"]);
        assert!(gost.contains("ask to leave ECDHE-GC256A on"), "{gost}");
    }

    #[test]
    fn data_encrypted_to_a_post_quantum_or_hybrid_key_is_listed_as_progress() {
        for wrap in [AlgorithmSpec::new(Family::MlKem).set("ML-KEM-768"), {
            let mut h = AlgorithmSpec::new(Family::Hybrid);
            h.label = Some("mlkem768x25519".to_string());
            h
        }] {
            let mut found = Found::new();
            ciphertext(
                &mut found,
                wrap,
                AlgorithmSpec::new(Family::ChaCha20).set("ChaCha20-Poly1305"),
            );
            let inv = inventory(found);
            assert_eq!(rules(&inv), vec!["quantum/post-quantum"]);
            assert_eq!(inv.findings[0].severity, Severity::Info);
        }
    }

    #[test]
    fn a_weak_content_cipher_is_reported_on_the_data() {
        let mut found = Found::new();
        ciphertext(
            &mut found,
            AlgorithmSpec::new(Family::Ecdh).on(Curve::P256),
            AlgorithmSpec::new(Family::TripleDes)
                .bits(168)
                .mode(Mode::Cbc),
        );
        let inv = inventory(found);
        assert_eq!(
            rules(&inv),
            vec!["weak/triple-des", "quantum/harvest-now-decrypt-later"]
        );
    }

    fn certificate(
        found: &mut Found,
        key: AlgorithmSpec,
        sig: AlgorithmSpec,
        confidentiality: bool,
        not_after: i64,
        state: CertState,
    ) {
        let facts = keys::bare_facts(key, Basis::Read);
        let key_ref = keys::emit_public_key(found, &facts, "SPKI", &occ());
        let sig_ref = keys::emit_algorithm(found, &sig, Basis::Read, &occ(), &[], None);
        let cert = CertificateAsset {
            subject_public_key: Some(key_ref),
            signature_algorithm: Some(sig_ref),
            not_after: Some("the end date".to_string()),
            states: vec![(state, None)],
            ..CertificateAsset::default()
        };
        found.add(
            Asset::new(
                "crypto/certificate/x".to_string(),
                "CN=test".to_string(),
                AssetKind::Certificate(Box::new(cert)),
                Basis::Read,
                occ(),
            )
            .with("key.usedForConfidentiality", confidentiality.to_string())
            .with("x509.notAfterUnix", not_after.to_string()),
        );
    }

    fn sha256_rsa() -> AlgorithmSpec {
        AlgorithmSpec::new(Family::Rsa)
            .scheme(RsaScheme::Pkcs1v15Signature)
            .with_digest(HashAlg::Sha256)
    }

    #[test]
    fn a_certificate_is_assessed_once_and_its_key_is_not_reported_twice() {
        let mut found = Found::new();
        certificate(
            &mut found,
            AlgorithmSpec::new(Family::Rsa).bits(2048),
            sha256_rsa(),
            false,
            1_800_000_000,
            CertState::Active,
        );
        let inv = inventory(found);
        assert_eq!(rules(&inv), vec!["quantum/signature"]);
        assert_eq!(inv.findings[0].asset, "crypto/certificate/x");
    }

    #[test]
    fn a_certificate_for_key_encipherment_is_harvest_now() {
        let mut found = Found::new();
        certificate(
            &mut found,
            AlgorithmSpec::new(Family::Rsa).bits(2048),
            sha256_rsa(),
            true,
            1_800_000_000,
            CertState::Active,
        );
        let inv = inventory(found);
        assert_eq!(rules(&inv), vec!["quantum/harvest-now-decrypt-later"]);
    }

    /// The time of a certificate can be written the wrong way round.
    #[test]
    fn a_certificate_that_ends_before_it_begins_can_never_be_valid() {
        let judged = |before: &str, after: &str, state: CertState| {
            let mut found = Found::new();
            // The end lies past the year 2030.
            certificate(
                &mut found,
                AlgorithmSpec::new(Family::Rsa).bits(3072),
                sha256_rsa(),
                false,
                1_930_000_000,
                state,
            );
            for asset in &mut found.assets {
                if let AssetKind::Certificate(certificate) = &mut asset.kind {
                    certificate.not_before = Some(before.to_string());
                    certificate.not_after = Some(after.to_string());
                }
            }
            let inv = inventory(found);
            let has = |rule: &str| inv.findings.iter().any(|f| f.rule == rule);
            let says = inv
                .findings
                .iter()
                .find(|f| f.rule == "lifecycle/not-yet-valid");
            let never = says.map(|f| f.message.contains("can never be valid"));
            // Neither "expired" nor "valid until" is said of one that never is.
            let expired = state == CertState::Deactivated && never.is_none();
            assert_eq!(has("lifecycle/expired-certificate"), expired);
            let until = state != CertState::Deactivated && never != Some(true);
            assert_eq!(has("lifecycle/valid-past-deprecation-date"), until);
            never
        };
        let (early, late) = ("2027-01-01T00:00:00Z", "2030-01-01T00:00:00Z");
        assert_eq!(judged(late, early, CertState::Active), Some(true));
        assert_eq!(judged(late, early, CertState::PreActivation), Some(true));
        assert_eq!(judged(late, early, CertState::Deactivated), Some(true));
        assert_eq!(judged(early, late, CertState::Deactivated), None);
        assert_eq!(judged(early, early, CertState::Deactivated), None);
        assert_eq!(judged("late", "early", CertState::Deactivated), None);
        // The same second in two time zones is no wrong order.
        let zone = "2027-01-01T02:00:00+02:00";
        assert_eq!(judged(early, zone, CertState::Deactivated), None);
        assert_eq!(judged(early, late, CertState::PreActivation), Some(false));
        assert_eq!(judged(early, late, CertState::Active), None);
        // One second is a time, and a date that was not read says nothing.
        assert_eq!(judged(early, early, CertState::Active), None);
        assert_eq!(judged("late", "early", CertState::Active), None);
    }

    /// NIST took Dual_EC_DRBG out of its standard. The three others stand.
    #[test]
    fn a_generator_that_was_withdrawn_is_weak_and_the_others_are_not() {
        for (set, weak) in [
            ("Dual_EC_DRBG", true),
            ("CTR_DRBG", false),
            ("HMAC_DRBG", false),
            ("Hash_DRBG", false),
        ] {
            let mut found = Found::new();
            let spec = AlgorithmSpec::new(Family::Drbg).set(set);
            keys::emit_algorithm(&mut found, &spec, Basis::Read, &occ(), &[], None);
            let inv = inventory(found);
            assert_eq!(
                rules(&inv).contains(&"weak/random-generator"),
                weak,
                "{set}"
            );
            let standing = fips::status(&spec, Basis::Read).approval;
            assert_eq!(standing == fips::Approval::NotApproved, weak, "{set}");
        }
    }

    /// `1:` in front of a version is a number of the package manager.
    #[test]
    fn a_library_is_judged_by_its_version_and_not_by_the_number_of_the_package() {
        for (version, severity) in [
            (Some("1.0.2k"), Severity::Medium),
            (Some("1:1.0.2k"), Severity::Medium),
            (Some("0.9.8"), Severity::Medium),
            (None, Severity::Medium),
            (Some("3.1.4"), Severity::Low),
            (Some("1:3.1.4"), Severity::Low),
        ] {
            let library = LibraryAsset {
                library: "OpenSSL".to_string(),
                version: version.map(str::to_string),
            };
            let asset = Asset::new(
                "library/openssl".to_string(),
                "OpenSSL".to_string(),
                AssetKind::Library(library.clone()),
                Basis::Read,
                occ(),
            )
            .with(program::SUPPORT, program::ENDED.to_string());
            let mut out = Vec::new();
            library_findings(&asset, &library, &mut out);
            assert_eq!(out.len(), 1, "{version:?}");
            assert_eq!(out[0].severity, severity, "{version:?}");
            assert!(!out[0].message.contains("  "), "{version:?}");
        }
    }

    #[test]
    fn a_sha1_signed_expired_certificate() {
        let mut found = Found::new();
        certificate(
            &mut found,
            AlgorithmSpec::new(Family::Rsa).bits(2048),
            AlgorithmSpec::new(Family::Rsa)
                .scheme(RsaScheme::Pkcs1v15Signature)
                .with_digest(HashAlg::Sha1),
            false,
            1_000_000_000,
            CertState::Deactivated,
        );
        let inv = inventory(found);
        assert_eq!(
            rules(&inv),
            vec![
                "weak/sha1-signature",
                "lifecycle/expired-certificate",
                "quantum/signature"
            ]
        );
    }

    /// A root is trusted because it stands in a list, not for its signature on
    /// itself. So a weak hash in that signature is said for the record, and the
    /// size of its key counts in full.
    #[test]
    fn the_signature_of_a_root_on_itself_is_for_the_record() {
        let judged = |bits: u32, digest: HashAlg, said: &[(&str, &str)]| {
            let mut found = Found::new();
            certificate(
                &mut found,
                AlgorithmSpec::new(Family::Rsa).bits(bits),
                AlgorithmSpec::new(Family::Rsa)
                    .scheme(RsaScheme::Pkcs1v15Signature)
                    .with_digest(digest),
                false,
                1_800_000_000,
                CertState::Active,
            );
            let root = found.assets.last_mut().unwrap();
            for (name, value) in said {
                root.properties
                    .insert((*name).to_string(), (*value).to_string());
            }
            let inv = inventory(found);
            let words: Vec<(&'static str, Severity)> =
                inv.findings.iter().map(|f| (f.rule, f.severity)).collect();
            (words, inv)
        };
        let deadline = ("quantum/signature", Severity::Medium);
        let own: &[(&str, &str)] = &[
            ("x509.selfIssued", "true"),
            ("x509.selfSigned", "true"),
            ("x509.selfSignedBy", "signature"),
        ];
        for (hash, rule) in [
            (HashAlg::Sha1, "weak/sha1-signature"),
            (HashAlg::Md5, "weak/broken-hash"),
            (HashAlg::Md2, "weak/broken-hash"),
        ] {
            let (words, inv) = judged(2048, hash, own);
            assert_eq!(words, [(rule, Severity::Info), deadline], "{hash:?}");
            let record = inv.findings.iter().find(|f| f.rule == rule).unwrap();
            assert!(
                record.message.contains("nobody relies on"),
                "{}",
                record.message
            );
            assert!(record.source.contains("RFC 5280"), "{}", record.source);
        }
        assert_eq!(judged(2048, HashAlg::Sha256, own).0, [deadline]);
        assert_eq!(
            judged(1024, HashAlg::Sha1, own).0,
            [
                ("weak/key-size", Severity::High),
                ("weak/sha1-signature", Severity::Info),
                deadline
            ]
        );
        // Another key has signed, or nothing shows which one: it counts.
        let other: &[(&str, &str)] = &[("x509.selfIssued", "true"), ("x509.selfSigned", "false")];
        let names: &[(&str, &str)] = &[("x509.selfIssued", "true")];
        let says_so: &[(&str, &str)] = &[
            ("x509.selfIssued", "true"),
            ("x509.selfSigned", "true"),
            ("x509.selfSignedBy", "identifiers"),
        ];
        for said in [other, names, says_so, &[("x509.selfIssued", "false")], &[]] {
            let (words, _) = judged(2048, HashAlg::Sha1, said);
            assert!(
                words.contains(&("weak/sha1-signature", Severity::High)),
                "{words:?}"
            );
        }
    }

    /// The keys that a distributor once signed with are kept so that its old
    /// signatures can be checked. Nothing new rests on them.
    #[test]
    fn a_public_key_that_is_out_of_use_is_not_urgent() {
        let judged_with = |family, encrypts: Option<&str>, kind, state: Option<KeyState>| {
            let mut found = Found::new();
            let spec = AlgorithmSpec::new(family).bits(1024);
            let algorithm = keys::emit_algorithm(&mut found, &spec, Basis::Read, &occ(), &[], None);
            let mut key = MaterialAsset::new(kind);
            key.algorithm = Some(algorithm);
            key.state = state;
            let name = "crypto/key/x".to_string();
            let kind = AssetKind::Material(Box::new(key));
            let mut asset = Asset::new(name, "key".to_string(), kind, Basis::Read, occ());
            if let Some(value) = encrypts {
                asset = asset.with("key.usedForConfidentiality", value);
            }
            found.add(asset);
            let inv = inventory(found);
            let size = inv.findings.iter().find(|f| f.rule == "weak/key-size");
            let size = size.unwrap();
            (size.severity, size.advice.to_string())
        };
        let judged = |kind, state| judged_with(Family::Dsa, None, kind, state);
        let (severity, advice) = judged(MaterialType::PublicKey, Some(KeyState::Deactivated));
        assert_eq!(severity, Severity::Low);
        assert!(advice.contains("old signatures"), "{advice}");
        // The date of a signature is what its signer writes.
        assert!(advice.contains("an old date"), "{advice}");
        for (kind, state) in [
            (MaterialType::PublicKey, None),
            (MaterialType::PublicKey, Some(KeyState::Active)),
            (MaterialType::PublicKey, Some(KeyState::Compromised)),
            (MaterialType::PrivateKey, Some(KeyState::Deactivated)),
        ] {
            let (severity, advice) = judged(kind, state);
            assert_eq!(severity, Severity::High, "{kind:?} {state:?}");
            assert!(advice.contains("Replace the key"), "{advice}");
        }
        // What was encrypted for a key stays readable for whoever breaks it,
        // and an RSA key of which nothing is said may have encrypted.
        let (key, out_of_use) = (MaterialType::PublicKey, Some(KeyState::Deactivated));
        for (family, encrypts, expected) in [
            (Family::Rsa, Some("false"), Severity::Low),
            (Family::Rsa, Some("true"), Severity::High),
            (Family::Rsa, None, Severity::High),
            (Family::ElGamal, None, Severity::High),
        ] {
            let (severity, advice) = judged_with(family, encrypts, key, out_of_use);
            assert_eq!(severity, expected, "{family:?} {encrypts:?}");
            let said = advice.contains("old signatures");
            assert_eq!(said, expected == Severity::Low, "{advice}");
        }
    }

    #[test]
    fn a_certificate_valid_past_the_year_of_its_algorithm_is_flagged_and_a_post_quantum_one_is_not()
    {
        let mut found = Found::new();
        certificate(
            &mut found,
            AlgorithmSpec::new(Family::Ecdsa).on(Curve::P384),
            AlgorithmSpec::new(Family::Ecdsa).with_digest(HashAlg::Sha384),
            false,
            end_of_year(2035) + 86_400,
            CertState::Active,
        );
        let inv = inventory(found);
        assert_eq!(
            rules(&inv),
            vec!["lifecycle/valid-past-disallow-date", "quantum/signature"]
        );

        let mut found = Found::new();
        certificate(
            &mut found,
            AlgorithmSpec::new(Family::Ecdsa).on(Curve::P384),
            AlgorithmSpec::new(Family::Ecdsa).with_digest(HashAlg::Sha384),
            false,
            end_of_year(2030) + 86_400,
            CertState::Active,
        );
        assert_eq!(
            rules(&inventory(found)),
            vec!["lifecycle/valid-past-deprecation-date", "quantum/signature"]
        );

        let mut found = Found::new();
        certificate(
            &mut found,
            AlgorithmSpec::new(Family::MlDsa).set("ML-DSA-65"),
            AlgorithmSpec::new(Family::MlDsa).set("ML-DSA-65"),
            false,
            end_of_year(2035) + 86_400,
            CertState::Active,
        );
        assert_eq!(rules(&inventory(found)), vec!["quantum/post-quantum"]);
    }

    #[test]
    fn a_certificate_is_compared_with_the_year_of_its_own_algorithm() {
        // The ends of years, as `date -u -d 2027-12-31T23:59:59Z +%s` has them.
        for (year, second) in [
            (2027, 1_830_297_599),
            (2028, 1_861_919_999),
            (2030, 1_924_991_999),
            (2032, 1_988_150_399),
            (2035, 2_082_758_399),
        ] {
            assert_eq!(end_of_year(year), second);
        }
        let ecdsa = |curve| AlgorithmSpec::new(Family::Ecdsa).on(curve);
        let rsa = || AlgorithmSpec::new(Family::Rsa).bits(2048);
        let binary = || AlgorithmSpec::new(Family::Ecdsa).set("sect409k1");
        let of = |key: AlgorithmSpec, signature: AlgorithmSpec, end: i64, state| {
            let mut found = Found::new();
            let signature = signature.with_digest(HashAlg::Sha384);
            certificate(&mut found, key, signature, false, end, state);
            let said = inventory(found).findings;
            let mut past = said
                .into_iter()
                .filter(|one| one.rule.starts_with("lifecycle/valid-past-"));
            let one = past.next().map(|one| (one.rule, one.severity, one.message));
            assert!(past.next().is_none());
            one
        };
        let (disallowed, deprecated) = (
            "lifecycle/valid-past-disallow-date",
            "lifecycle/valid-past-deprecation-date",
        );
        for (key, signature, end, rule, words) in [
            // P-256 to 2029 is past 2027, and to the end of 2027 it is not.
            (
                ecdsa(Curve::P256),
                ecdsa(Curve::P256),
                end_of_year(2029),
                Some(disallowed),
                "NIST disallows ECDSA-P-256",
            ),
            (
                ecdsa(Curve::P256),
                ecdsa(Curve::P256),
                end_of_year(2027),
                None,
                "",
            ),
            (
                ecdsa(Curve::P256),
                ecdsa(Curve::P256),
                end_of_year(2027) + 1,
                Some(disallowed),
                "(2027)",
            ),
            (rsa(), rsa(), end_of_year(2028), None, ""),
            (
                rsa(),
                rsa(),
                end_of_year(2028) + 1,
                Some(deprecated),
                "NIST deprecates RSA-2048 (2028)",
            ),
            (
                rsa(),
                rsa(),
                end_of_year(2032) + 1,
                Some(disallowed),
                "(2032, planned)",
            ),
            // The size of the issuer's key was not read: past 2032 in every
            // case.
            (
                AlgorithmSpec::new(Family::MlDsa).set("ML-DSA-65"),
                AlgorithmSpec::new(Family::Rsa),
                end_of_year(2100),
                Some(disallowed),
                "in every case (2032, planned)",
            ),
            (
                AlgorithmSpec::new(Family::MlDsa).set("ML-DSA-65"),
                AlgorithmSpec::new(Family::Ecdsa),
                end_of_year(2028),
                None,
                "",
            ),
            // The issuer signs with the curve.
            (
                rsa(),
                ecdsa(Curve::P256),
                end_of_year(2029),
                Some(disallowed),
                "NIST disallows ECDSA-P-256",
            ),
            // Deprecated today: only the first of the two rules.
            (binary(), binary(), end_of_year(2030), None, ""),
            (
                binary(),
                binary(),
                end_of_year(2033),
                Some(disallowed),
                "sect409k1",
            ),
        ] {
            let name = key.name();
            let found = of(key.clone(), signature.clone(), end, CertState::Active);
            assert_eq!(found.as_ref().map(|one| one.0), rule, "{name} {end}");
            if let Some((rule, severity, message)) = found {
                let expected = if rule == disallowed {
                    Severity::Medium
                } else {
                    Severity::Low
                };
                assert_eq!(severity, expected);
                assert!(message.contains(words), "{message}");
            }
            // One that has expired is said to be expired.
            assert_eq!(of(key, signature, end, CertState::Deactivated), None);
        }
    }

    /// What NIST deprecates today does not look like RSA, in the severity and
    /// in the advice.
    #[test]
    fn a_curve_that_is_deprecated_today_is_one_step_more_severe() {
        let of = |spec: &AlgorithmSpec| {
            let mut found = Found::new();
            found.add(Asset::algorithm(spec.clone(), Basis::Read, occ()));
            let said = inventory(found).findings;
            let one = said
                .iter()
                .find(|f| f.rule.starts_with("quantum/"))
                .unwrap();
            (
                one.rule,
                one.severity,
                one.advice.contains("P-384 is the step in between"),
            )
        };
        let read = |name: &str| crate::knowledge::names::parse(name).unwrap();
        for (name, rule, severity, step) in [
            ("ECDSA-P-256", "quantum/signature", Severity::High, true),
            ("Ed25519", "quantum/signature", Severity::High, true),
            ("ECDSA-sect409k1", "quantum/signature", Severity::High, true),
            ("EC-P-256", "quantum/public-key", Severity::High, true),
            ("ECDSA-P-384", "quantum/signature", Severity::Medium, false),
            ("ECDSA", "quantum/signature", Severity::Medium, false),
            ("Ed448", "quantum/signature", Severity::Medium, true),
            ("RSA-3072", "quantum/public-key", Severity::Medium, false),
        ] {
            assert_eq!(of(&read(name)), (rule, severity, step), "{name}");
        }
        for (name, step) in [
            ("ECDH-P-256", true),
            ("X25519", true),
            ("ECDH-P-384", false),
        ] {
            let expected = ("quantum/harvest-now-decrypt-later", Severity::High, step);
            assert_eq!(of(&read(name)), expected, "{name}");
        }
        let hybrid = of(&read("X25519MLKEM768"));
        assert_eq!(hybrid, ("quantum/post-quantum", Severity::Info, false));
    }

    /// DSA, the groups 22 to 24 and curves for pairings: one finding each of
    /// severity high, with the joint statement.
    #[test]
    fn what_should_be_mitigated_immediately_is_high() {
        let weak = |spec: AlgorithmSpec| -> Vec<(&'static str, Severity, bool)> {
            let mut found = Found::new();
            found.add(Asset::algorithm(spec, Basis::Read, occ()));
            inventory(found)
                .findings
                .iter()
                .filter(|f| f.category == Category::WeakToday)
                .map(|f| {
                    (
                        f.rule,
                        f.severity,
                        f.source.contains("mitigate immediately"),
                    )
                })
                .collect()
        };
        let read = |name: &str| crate::knowledge::names::parse(name).unwrap();
        for (spec, rule) in [
            (read("DSA-2048"), "weak/dsa"),
            (read("FFDHE-modp1024s160"), "weak/key-size"),
            (read("FFDHE-modp2048s224"), "weak/dh-group"),
            (read("FFDH-modp2048s256"), "weak/dh-group"),
            (read("EC-BLS12-381"), "weak/curve"),
            (AlgorithmSpec::unknown("BLS12-377"), "weak/curve"),
            (AlgorithmSpec::unknown("bn256"), "weak/curve"),
        ] {
            let name = spec.name();
            assert_eq!(weak(spec), [(rule, Severity::High, true)], "{name}");
        }
        for name in ["FFDHE-modp2048", "FFDHE-ffdhe2048", "FFDH-2048", "EC-P-256"] {
            assert_eq!(weak(read(name)), [], "{name}");
        }
        assert_eq!(
            weak(read("FFDHE-modp1024")),
            [("weak/key-size", Severity::High, false)]
        );
        // Parameters whose order q was read, and is not half of p.
        for (order, rules) in [
            ("2047", vec![]),
            ("256", vec![("weak/dh-group", Severity::High, false)]),
            ("160", vec![("weak/key-size", Severity::High, false)]),
        ] {
            let mut found = Found::new();
            let asset = Asset::algorithm(read("FFDH-2048"), Basis::Read, occ())
                .with(crate::knowledge::strength::SUBGROUP_BITS, order);
            let verdict = fips::status_of_entry(&asset, &read("FFDH-2048")).approval;
            let not = order != "2047";
            assert_eq!(verdict == fips::Approval::NotApproved, not, "{order}");
            found.add(asset);
            let all = inventory(found).findings;
            // Both findings give one answer.
            let of_quantum = all.iter().find(|f| f.rule.starts_with("quantum/"));
            let of_quantum = of_quantum.unwrap();
            let today = of_quantum.message.contains(" NIST: disallowed.");
            assert_eq!(today, not, "{order}: {}", of_quantum.message);
            assert_eq!(of_quantum.message.contains("not read"), !not, "{order}");
            assert_eq!(of_quantum.deadline, None, "{order}");
            let said: Vec<_> = all
                .iter()
                .filter(|f| f.category == Category::WeakToday)
                .map(|f| {
                    (
                        f.rule,
                        f.severity,
                        f.source.contains("mitigate immediately"),
                    )
                })
                .collect();
            assert_eq!(said, rules, "{order}");
        }
    }

    /// One DER element.
    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = content.len();
        if len < 0x80 {
            out.push(u8::try_from(len).unwrap());
        } else {
            let bytes = u16::try_from(len).unwrap().to_be_bytes();
            out.extend([0x82, bytes[0], bytes[1]]);
        }
        out.extend_from_slice(content);
        out
    }

    /// An X.509 certificate with an RSA-2048 key of filler bytes, signed
    /// with SHA-256 and RSA (a signature of filler bytes: nothing is
    /// verified), by an issuer that is not its subject. `key_usage` is the
    /// content of the key usage extension (a BIT STRING), when there is one.
    fn x509_der(key_usage: Option<&[u8]>) -> Vec<u8> {
        const SHA256_RSA: &[u8] = &[0x06, 9, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 1, 1, 0x0B];
        const RSA: &[u8] = &[0x06, 9, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 1, 1, 1];
        let seq = |parts: &[Vec<u8>]| tlv(0x30, &parts.concat());
        let algorithm = |oid: &[u8]| seq(&[oid.to_vec(), vec![0x05, 0x00]]);
        let name = |cn: &str| {
            let attribute = seq(&[vec![0x06, 3, 0x55, 4, 3], tlv(0x0C, cn.as_bytes())]);
            seq(&[tlv(0x31, &attribute)])
        };
        let mut modulus = vec![0x00, 0xC3];
        modulus.extend([0xA5; 255]);
        let rsa_key = seq(&[tlv(0x02, &modulus), tlv(0x02, &[1, 0, 1])]);
        let spki = seq(&[algorithm(RSA), tlv(0x03, &[&[0u8][..], &rsa_key].concat())]);
        let validity = seq(&[tlv(0x17, b"260101000000Z"), tlv(0x17, b"270101000000Z")]);
        let mut tbs = vec![
            tlv(0xA0, &tlv(0x02, &[2])),
            tlv(0x02, &[1]),
            algorithm(SHA256_RSA),
            name("issuer.test"),
            validity,
            name("subject.test"),
            spki,
        ];
        if let Some(bits) = key_usage {
            let extension = seq(&[vec![0x06, 3, 0x55, 0x1D, 0x0F], tlv(0x04, &tlv(0x03, bits))]);
            tbs.push(tlv(0xA3, &seq(&[extension])));
        }
        seq(&[
            seq(&tbs),
            algorithm(SHA256_RSA),
            tlv(0x03, &[&[0u8][..], &[0x5A; 256]].concat()),
        ])
    }

    #[test]
    fn a_certificate_without_key_usage_is_a_public_key_of_unstated_use() {
        // RFC 5280, 4.2.1.3: the extension is employed "when a key that
        // could be used for more than one operation is to be restricted".
        // The reader states the use only from the extension, so an RSA key
        // of a certificate without it is neither taken to sign only nor to
        // encrypt.
        let of = |key_usage: Option<&[u8]>| -> Vec<&'static str> {
            let mut found = Found::new();
            let read = crate::readers::x509::certificate(
                &x509_der(key_usage),
                "DER",
                "der",
                1_800_000_000,
                32,
                &occ(),
                &mut found,
            );
            assert!(read.is_some(), "the certificate is read");
            let inv = inventory(found);
            inv.findings
                .iter()
                .filter(|f| f.asset.starts_with("crypto/certificate/"))
                .map(|f| f.rule)
                .collect()
        };
        let without = of(None);
        assert!(without.contains(&"quantum/public-key"), "{without:?}");
        assert!(!without.contains(&"quantum/signature"), "{without:?}");
        assert!(
            !without.contains(&"quantum/harvest-now-decrypt-later"),
            "{without:?}"
        );
        // With the extension the use it states decides: digitalSignature
        // (bit 0), keyEncipherment (bit 2).
        assert!(of(Some(&[0x07, 0x80])).contains(&"quantum/signature"));
        assert!(of(Some(&[0x05, 0x20])).contains(&"quantum/harvest-now-decrypt-later"));
    }

    #[test]
    fn a_dsa_or_elgamal_certificate_gets_no_date_nist_did_not_set() {
        // DSA is disallowed today, and the table of NIST has no ElGamal.
        let dsa_signature = AlgorithmSpec::new(Family::Dsa).with_digest(HashAlg::Sha256);
        for (key, confidentiality) in [
            (AlgorithmSpec::new(Family::Dsa).bits(2048), false),
            (AlgorithmSpec::new(Family::ElGamal).bits(2048), true),
        ] {
            let mut found = Found::new();
            certificate(
                &mut found,
                key.clone(),
                dsa_signature.clone(),
                confidentiality,
                end_of_year(2035) + 86_400,
                CertState::Active,
            );
            let found = rules(&inventory(found));
            assert!(
                !found.iter().any(|rule| rule.starts_with("lifecycle/")),
                "{}: {found:?}",
                key.name()
            );
            // The quantum finding stays.
            assert!(
                found.iter().any(|rule| rule.starts_with("quantum/")),
                "{}: {found:?}",
                key.name()
            );
        }
    }

    #[test]
    fn what_was_not_identified_needs_review_and_is_never_called_safe() {
        let mut found = Found::new();
        let facts = keys::bare_facts(
            AlgorithmSpec::unknown("key type not recognised"),
            Basis::Assumed,
        );
        keys::emit_private_key(
            &mut found,
            &facts,
            "PEM",
            KeyProtection::NotRead,
            b"x",
            &occ(),
        );
        found.add(Asset::algorithm(
            AlgorithmSpec::unknown("PEM block X not read"),
            Basis::Assumed,
            occ(),
        ));
        let inv = inventory(found);
        assert_eq!(
            rules(&inv),
            vec!["review/not-identified", "review/not-identified"]
        );
        assert!(inv.findings.iter().any(|f| f.severity == Severity::High));
        assert!(inv
            .findings
            .iter()
            .all(|f| f.category == Category::NeedsReview));
    }

    #[test]
    fn what_was_not_read_or_not_recognised_is_said_for_every_kind_of_material() {
        // A material of a type and a kind, with an algorithm that is known
        // (and allowed by most lists), and properties beside it.
        let material = |of: MaterialType,
                        kind: Option<&str>,
                        spec: &AlgorithmSpec,
                        beside: &[(&str, &str)]|
         -> Inventory {
            let mut found = Found::new();
            let algorithm = keys::emit_algorithm(&mut found, spec, Basis::Read, &occ(), &[], None);
            let mut held = MaterialAsset::new(of);
            held.algorithm = Some(algorithm.clone());
            held.related.push(Related::new("algorithm", &algorithm));
            held.related
                .push(Related::new("contentEncryptionAlgorithm", &algorithm));
            let mut asset = Asset::new(
                "crypto/thing".to_string(),
                "thing".to_string(),
                AssetKind::Material(Box::new(held)),
                Basis::Read,
                occ(),
            );
            if let Some(kind) = kind {
                asset = asset.with("kind", kind);
            }
            for (name, value) in beside {
                asset = asset.with(name, *value);
            }
            found.add(asset);
            inventory(found)
        };
        let of_thing = |inv: &Inventory| -> Vec<&'static str> {
            inv.findings
                .iter()
                .filter(|f| f.asset == "crypto/thing")
                .map(|f| f.rule)
                .collect()
        };
        let ml_dsa = AlgorithmSpec::new(Family::MlDsa).set("ML-DSA-87");
        let aes = AlgorithmSpec::new(Family::Aes).bits(256).mode(Mode::Gcm);
        let crypt = AlgorithmSpec::new(Family::Sha512Crypt);
        // Every case that fails, so that a run shows them all.
        let mut failing: Vec<String> = Vec::new();
        for (of, kind, spec) in [
            (MaterialType::Other, Some("certificate-request"), &ml_dsa),
            (MaterialType::Other, Some("revocation-list"), &ml_dsa),
            (MaterialType::Other, Some(SSH_CERTIFICATE), &ml_dsa),
            (MaterialType::Other, Some("keystore"), &aes),
            (MaterialType::Other, Some("password-hashes"), &crypt),
            (MaterialType::Other, None, &aes),
            (MaterialType::SecretKey, None, &aes),
            (MaterialType::Signature, None, &ml_dsa),
        ] {
            for beside in [
                [
                    ("read", "false"),
                    ("read.reason", "the structure could not be read"),
                ],
                [("x.notRecognised", "Frobnicate-9"), ("format", "DER")],
            ] {
                let found = of_thing(&material(of, kind, spec, &beside));
                if !found.contains(&"review/not-identified")
                    || found.contains(&"quantum/post-quantum")
                {
                    failing.push(format!("{of:?} {kind:?} {:?}: {found:?}", beside[0]));
                }
            }
            // Read in full, with nothing that was not recognised: no review.
            let found = of_thing(&material(of, kind, spec, &[]));
            if found.contains(&"review/not-identified") {
                failing.push(format!("{of:?} {kind:?} read in full: {found:?}"));
            }
        }
        assert!(failing.is_empty(), "{failing:#?}");
    }

    #[test]
    fn a_low_iteration_count_is_reported_with_its_source() {
        let mut found = Found::new();
        let facts = keys::bare_facts(AlgorithmSpec::new(Family::Ec).on(Curve::P256), Basis::Read);
        let enc = keys::Encryption {
            kdf: Some(AlgorithmSpec::new(Family::Pbkdf2).with_digest(HashAlg::Sha256)),
            cipher: Some(AlgorithmSpec::new(Family::Aes).bits(256).mode(Mode::Cbc)),
            iterations: Some(100),
            ..keys::Encryption::default()
        };
        keys::emit_private_key(
            &mut found,
            &facts,
            "PKCS#8",
            KeyProtection::Password(&enc),
            b"x",
            &occ(),
        );
        let inv = inventory(found);
        let f = inv
            .findings
            .iter()
            .find(|f| f.rule == "protection/low-iteration-count")
            .unwrap();
        assert!(f.message.contains("100 iterations"));
        assert!(f.source.contains("SP 800-132"));
    }

    #[test]
    fn standalone_parameters_are_assessed() {
        let mut found = Found::new();
        found.add(Asset::algorithm(
            AlgorithmSpec::new(Family::Dh).bits(1024),
            Basis::Read,
            occ(),
        ));
        let inv = inventory(found);
        assert_eq!(
            rules(&inv),
            vec!["weak/key-size", "quantum/harvest-now-decrypt-later"]
        );
    }

    #[test]
    fn every_finding_points_at_an_asset_of_the_inventory() {
        let mut found = Found::new();
        ciphertext(
            &mut found,
            AlgorithmSpec::new(Family::Rsa).scheme(RsaScheme::Oaep),
            AlgorithmSpec::new(Family::Aes).bits(128).mode(Mode::Cbc),
        );
        let inv = inventory(found);
        for f in &inv.findings {
            assert!(inv.get(&f.asset).is_some());
            assert!(!f.message.is_empty() && !f.advice.is_empty());
        }
    }
}
