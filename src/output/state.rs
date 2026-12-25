//! The state of a key or a certificate, for the reports.
//!
//! A key that is switched off is listed with its findings, because data can
//! still depend on it. So that nobody takes it for one in use, each report
//! says its state in the words of CycloneDX.

use crate::model::{Asset, AssetKind, CertState, Inventory, KeyState};

/// The state that a file states of an asset, for the formats that programs
/// read.
pub(super) fn word(asset: &Asset) -> Option<&'static str> {
    match &asset.kind {
        AssetKind::Material(key) => key.state.map(KeyState::as_str),
        AssetKind::Certificate(cert) => cert.states.first().map(|(state, _)| state.as_str()),
        _ => None,
    }
}

/// The state of an asset that is not in use as it stands, as a line for
/// people. That a certificate is over or not yet valid is a finding of its
/// own, and is not said twice.
pub(super) fn said(asset: &Asset) -> Option<String> {
    let silent = match &asset.kind {
        AssetKind::Material(key) => key.state == Some(KeyState::Active),
        AssetKind::Certificate(cert) => cert.states.first().is_some_and(|(state, _)| {
            matches!(
                state,
                CertState::Active | CertState::Deactivated | CertState::PreActivation
            )
        }),
        _ => true,
    };
    let state = word(asset).filter(|_| !silent)?;
    Some(match asset.properties.get("key.state.reason") {
        Some(reason) => format!("State: {state} ({reason})"),
        None => format!("State: {state}"),
    })
}

/// The same for the asset with this identifier.
pub(super) fn said_of(inv: &Inventory, id: &str) -> Option<String> {
    inv.get(id).and_then(said)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Basis, CertificateAsset, MaterialAsset, MaterialType, Occurrence};
    use crate::output::{html, lines, sarif, tables, text};
    use serde_json::Value;

    fn key(state: Option<KeyState>) -> Asset {
        let mut key = MaterialAsset::new(MaterialType::Key);
        key.state = state;
        let kind = AssetKind::Material(Box::new(key));
        Asset::new(
            "k".into(),
            "a key".into(),
            kind,
            Basis::Read,
            Occurrence::at("a.json"),
        )
    }

    #[test]
    fn every_state_but_active_is_said_and_no_state_is_made_up() {
        for (state, expected) in [
            (None, None),
            (Some(KeyState::Active), None),
            (Some(KeyState::PreActivation), Some("State: pre-activation")),
            (Some(KeyState::Suspended), Some("State: suspended")),
            (Some(KeyState::Deactivated), Some("State: deactivated")),
            (Some(KeyState::Compromised), Some("State: compromised")),
            (Some(KeyState::Destroyed), Some("State: destroyed")),
        ] {
            assert_eq!(said(&key(state)).as_deref(), expected);
            assert_eq!(word(&key(state)), state.map(KeyState::as_str));
        }
        let over = key(Some(KeyState::Deactivated))
            .with("key.state.reason", "expired at the time of the scan");
        assert_eq!(
            said(&over).as_deref(),
            Some("State: deactivated (expired at the time of the scan)")
        );
        for (state, expected) in [
            (CertState::Active, None),
            // The finding on its dates says these two.
            (CertState::Deactivated, None),
            (CertState::PreActivation, None),
            (CertState::Revoked, Some("State: revoked")),
        ] {
            let cert = CertificateAsset {
                states: vec![(state, None)],
                ..CertificateAsset::default()
            };
            let kind = AssetKind::Certificate(Box::new(cert));
            let cert = Asset::new(
                "c".into(),
                "c".into(),
                kind,
                Basis::Read,
                Occurrence::at("a.pem"),
            );
            assert_eq!(said(&cert).as_deref(), expected);
            assert_eq!(word(&cert), Some(state.as_str()));
        }
    }

    /// The inventory of a file of Terraform with one key.
    fn terraform(setting: &str) -> Inventory {
        let text = format!(
            "resource \"aws_kms_key\" \"a\" {{\n  key_spec = \"ECC_NIST_P256\"\n{setting}}}\n"
        );
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("main.tf"), text).unwrap();
        let options = crate::scan::ScanOptions::at(1_800_000_000);
        let mut inv = crate::scan::scan(&[dir.path().to_path_buf()], &options).unwrap();
        crate::assess::assess(&mut inv);
        inv
    }

    #[test]
    fn a_key_that_is_switched_off_is_listed_with_its_finding_and_its_state() {
        let off = terraform("  is_enabled = false\n");
        let report = text::report(&off);
        assert!(
            report.contains("AWS KMS key (EC-P-256)\n      at main.tf:2\n      State: suspended\n"),
            "{report}"
        );
        assert!(report.contains("  1  private and secret keys\n"));
        let report = tables::markdown(&off);
        assert!(
            report.contains("| AWS KMS key (EC-P-256) (State: suspended) | main.tf:2 |"),
            "{report}"
        );
        assert!(report.contains("| Private and secret keys | 1 |"));
        let report = tables::csv(&off);
        let rows: Vec<&str> = report.lines().collect();
        assert!(rows[0].ends_with(",\"seen_in\",\"state\""));
        let row = rows.iter().find(|row| row.contains("AWS KMS key")).unwrap();
        assert!(row.ends_with(",\"suspended\""), "{row}");
        let page = html::report(&off, "2026-01-01T00:00:00Z");
        assert_eq!(page.matches("State: suspended").count(), 2);
        let records: Vec<Value> = lines::report(&off, "2026-01-01T00:00:00Z")
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        for record in ["asset", "finding"] {
            let one = records
                .iter()
                .find(|r| r["record"] == record && r["name"] == "AWS KMS key (EC-P-256)")
                .unwrap();
            assert_eq!(one["state"], "suspended", "{record}");
        }
        let document = sarif::document(&off).to_string();
        assert!(document.contains("\"state\":\"suspended\""));
    }

    #[test]
    fn a_key_that_is_not_switched_off_has_no_state() {
        for setting in [
            "",
            "  is_enabled = true\n",
            "  # is_enabled = false\n",
            "  /* is_enabled = false */\n",
        ] {
            let inv = terraform(setting);
            for report in [
                text::report(&inv),
                tables::markdown(&inv),
                html::report(&inv, "2026-01-01T00:00:00Z"),
            ] {
                assert!(report.contains("AWS KMS key (EC-P-256)"), "{setting}");
                assert!(!report.contains("State: "), "{setting}");
            }
        }
    }
}
