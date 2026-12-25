//! The times that a file states for a key, and what they say of its state.
//!
//! A key service or a name server writes down when a key was made, from when
//! on it is used and when that ends. A key whose time is over is not in use
//! any more, whatever a switch beside it says.

use super::x509::rfc3339;
use crate::model::inventory::STATE_REASON;
use crate::model::{Asset, AssetKind, Found, KeyState};
use serde_json::Value;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

/// The last second of the year 9999: a larger number is no time.
const LAST_SECOND: i64 = 253_402_300_799;

/// The times of one key, in seconds since 1970.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(super) struct Times {
    /// When it was made
    pub(super) created: Option<i64>,
    /// From when on it is used
    pub(super) activated: Option<i64>,
    /// When its entry was changed last
    pub(super) updated: Option<i64>,
    /// From when on it is not used any more
    pub(super) expires: Option<i64>,
    /// When it was, or will be, withdrawn (RFC 5011)
    pub(super) revoked: Option<i64>,
    /// When it is deleted. This is no end of its use: before that day it may
    /// be out of use already, and it may come back.
    pub(super) deleted: Option<i64>,
}

/// A time as a key service writes it: RFC 3339, or the seconds since 1970,
/// with a fraction or without.
pub(super) fn of_value(value: Option<&Value>) -> Option<i64> {
    let seconds = match value? {
        Value::Number(number) => number.to_string().split('.').next()?.parse().ok()?,
        Value::String(text) => OffsetDateTime::parse(text.trim(), &Rfc3339)
            .ok()?
            .unix_timestamp(),
        _ => return None,
    };
    (0..=LAST_SECOND).contains(&seconds).then_some(seconds)
}

/// Write into the entry of a key that it is out of use, and why.
pub(super) fn withdraw(entry: &mut Asset, state: KeyState, reason: &str) {
    if let AssetKind::Material(key) = &mut entry.kind {
        key.state = Some(state);
        entry
            .properties
            .insert(STATE_REASON.to_string(), reason.to_string());
    }
}

/// A time as BIND writes it, `20260102030405`, in UTC.
pub(super) fn of_digits(text: &str) -> Option<i64> {
    let digits = text.get(..14)?;
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let part = |from: usize, to: usize| digits.get(from..to);
    let written = format!(
        "{}-{}-{}T{}:{}:{}Z",
        part(0, 4)?,
        part(4, 6)?,
        part(6, 8)?,
        part(8, 10)?,
        part(10, 12)?,
        part(12, 14)?
    );
    of_value(Some(&Value::String(written)))
}

impl Times {
    /// A line of a key file of BIND: `; Activate: 20260102030405 (Fri Jan
    /// ...)` in the public one, without the `;` in the private one. The words
    /// are those of `lib/dns/dst_api.c` of BIND 9. `Inactive` is "the date on
    /// which the key is to be retired. After that date, the key is still
    /// included in the zone, but it is not used to sign it"
    /// (`dnssec-keygen`, Timing Options).
    pub(super) fn bind_line(&mut self, line: &str) {
        let Some((word, value)) = line.trim_start_matches(';').split_once(':') else {
            return;
        };
        let place = match word.trim() {
            "Created" => &mut self.created,
            "Activate" => &mut self.activated,
            "Inactive" => &mut self.expires,
            "Revoke" => &mut self.revoked,
            "Delete" => &mut self.deleted,
            _ => return,
        };
        *place = of_digits(value.trim());
    }

    /// The state of the key at the time of the scan: what the file states,
    /// as far as no time says otherwise, and the reason where one does. NIST
    /// SP 800-57 Part 1 Rev. 5, section 7.4: "Keys in the deactivated state
    /// shall not be used to apply cryptographic protection but, in some cases,
    /// may be used to process cryptographically protected information", and a
    /// key that was revoked "for reasons other than a compromise" is in it.
    pub(super) fn state(
        &self,
        stated: Option<KeyState>,
        now: i64,
    ) -> (Option<KeyState>, Option<&'static str>) {
        use KeyState::{Active, Compromised, Deactivated, Destroyed, PreActivation, Suspended};
        let over = |time: Option<i64>| time.is_some_and(|time| time <= now);
        match stated {
            Some(Compromised | Deactivated | Destroyed) => (stated, None),
            _ if over(self.revoked) => (Some(Deactivated), Some("revoked at the time of the scan")),
            _ if over(self.expires) => (Some(Deactivated), Some("expired at the time of the scan")),
            Some(Suspended | PreActivation) => (stated, None),
            _ if self.activated.is_some_and(|time| time > now) => (
                Some(PreActivation),
                Some("not yet valid at the time of the scan"),
            ),
            Some(Active) | None => (stated, None),
        }
    }

    /// Writes the times and the state into the entry of a key.
    pub(super) fn put(&self, out: &mut Found, bom_ref: &str, stated: Option<KeyState>, now: i64) {
        let text = |time: Option<i64>| time.and_then(rfc3339);
        let (state, reason) = self.state(stated, now);
        for asset in out.assets.iter_mut().filter(|a| a.bom_ref == bom_ref) {
            let AssetKind::Material(key) = &mut asset.kind else {
                continue;
            };
            key.created = text(self.created).or(key.created.take());
            key.activated = text(self.activated).or(key.activated.take());
            key.updated = text(self.updated).or(key.updated.take());
            key.expires = text(self.expires).or(key.expires.take());
            key.state = state.or(key.state);
            for (name, value) in [
                (STATE_REASON, reason.map(str::to_string)),
                ("key.revocationDate", text(self.revoked)),
                ("key.deletionDate", text(self.deleted)),
            ] {
                if let Some(value) = value {
                    asset.properties.insert(name.to_string(), value);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_time_is_read_in_the_forms_of_the_services() {
        for (value, seconds) in [
            (json!("2026-01-02T03:04:05Z"), Some(1_767_323_045)),
            (json!("2026-01-02T08:34:05+05:30"), Some(1_767_323_045)),
            (json!("2026-01-02T03:04:05.123456789Z"), Some(1_767_323_045)),
            (json!(1_767_323_045), Some(1_767_323_045)),
            (json!(1_767_323_045.518), Some(1_767_323_045)),
            (json!(0), Some(0)),
            // No times: a day alone, a negative number, one that is too
            // large, words.
            (json!("2026-01-02"), None),
            (json!(-1), None),
            (json!(1e300), None),
            (json!(u64::MAX), None),
            (json!("soon"), None),
            (json!(""), None),
            (json!(null), None),
            (json!([1_767_323_045]), None),
        ] {
            assert_eq!(of_value(Some(&value)), seconds, "{value}");
        }
        assert_eq!(of_value(None), None);
        assert_eq!(of_digits("20260102030405"), Some(1_767_323_045));
        assert_eq!(
            of_digits("20260102030405 (Fri Jan  2 03:04:05 2026)"),
            Some(1_767_323_045)
        );
        for odd in ["", "2026", "20261302030405", "2026010203040é", "é"] {
            assert_eq!(of_digits(odd), None, "{odd}");
        }
    }

    #[test]
    fn a_time_that_is_over_decides_about_the_state() {
        use KeyState::{Active, Deactivated, PreActivation, Suspended};
        let times = |activated, expires| Times {
            activated,
            expires,
            ..Times::default()
        };
        for (times, stated, state) in [
            (times(None, None), Some(Active), Some(Active)),
            (times(None, None), None, None),
            (times(Some(50), Some(200)), Some(Active), Some(Active)),
            (times(Some(50), Some(100)), Some(Active), Some(Deactivated)),
            (times(None, Some(50)), None, Some(Deactivated)),
            (times(None, Some(50)), Some(Suspended), Some(Deactivated)),
            (times(Some(150), None), Some(Active), Some(PreActivation)),
            (times(Some(150), None), Some(Suspended), Some(Suspended)),
            (times(Some(150), None), Some(Deactivated), Some(Deactivated)),
        ] {
            assert_eq!(times.state(stated, 100).0, state, "{times:?} {stated:?}");
        }
        let revoked = Times {
            revoked: Some(99),
            ..Times::default()
        };
        assert_eq!(
            revoked.state(Some(Active), 100),
            (Some(Deactivated), Some("revoked at the time of the scan"))
        );
        // The day of its deletion is no end of its use.
        let deleted = Times {
            deleted: Some(50),
            ..Times::default()
        };
        assert_eq!(deleted.state(Some(Active), 100), (Some(Active), None));
    }
}
