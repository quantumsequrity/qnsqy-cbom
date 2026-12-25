//! Regression checks for settings in network and system files.
use super::network::scan;
use crate::model::{AssetKind, Found, Inventory};

pub(super) fn has(f: &Found, name: &str, line: u32) -> bool {
    f.assets
        .iter()
        .any(|a| a.name == name && a.occurrences.iter().any(|o| o.line == Some(line)))
}
pub(super) fn note(f: &Found, k: &str, v: &str) -> bool {
    f.assets
        .iter()
        .any(|a| a.properties.get(k).is_some_and(|x| x == v))
}
pub(super) fn version(f: &Found, v: &str) -> bool {
    f.assets
        .iter()
        .any(|a| matches!(&a.kind,AssetKind::Protocol(p) if p.version.as_deref()==Some(v)))
}
pub(super) fn rule(f: Found, r: &str) -> bool {
    let mut inv = Inventory::new(9);
    inv.absorb(f);
    inv.finish();
    crate::assess::assess(&mut inv);
    inv.findings.iter().any(|x| x.rule == r)
}

#[test]
fn audit_device_13_snmp_models_levels_and_defaults() {
    let f=scan("snmpd.conf","# createUser FILLER MD5 FILLER DES FILLER\ncreateUser FILLER SHA-256 FILLER AES-192-C FILLER\nrouser -s usm FILLER auth\n");
    assert!(has(&f, "AES-192-CFB", 2) && has(&f, "HMAC-SHA-256", 2));
    assert!(note(&f, "snmp.securityLevel", "auth"));
    assert!(rule(
        scan("snmpd.conf", "rwuser FILLER noauth\n"),
        "weak/no-encryption"
    ));
    assert!(rule(
        scan("snmpd.conf", "com2secunix FILLER default FILLER\n"),
        "weak/no-encryption"
    ));
    let f=scan("snmp.conf","defVersion 3\ndefSecurityLevel authPriv\ndefAuthType MD5\ndefAuthType SHA-256\ndefPrivType AES\n");
    assert!(has(&f, "HMAC-SHA-256", 4) && has(&f, "AES-CFB", 5));
    assert!(!has(&f, "HMAC-MD5", 3));
    let f = scan("snmp.conf", "defVersion 1\ndefPrivType DES\n");
    assert!(version(&f, "1") && !has(&f, "DES-CBC", 2));
    assert!(scan("snmpd.conf", "rouser -s usm\n").partly_read);
}
