//! Findings: what the assessment says about an asset.

use super::asset::{Asset, Occurrence};

/// How serious a finding is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Severity {
    /// For the record: nothing to do
    Info,
    /// Worth knowing
    Low,
    /// Plan the change
    Medium,
    /// Change it soon
    High,
    /// Act now
    Critical,
}

impl Severity {
    /// The word used in every output.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// The severity for a word; None for another word.
    #[must_use]
    pub fn from_word(word: &str) -> Option<Self> {
        match word.to_ascii_lowercase().as_str() {
            "info" | "none" => Some(Self::Info),
            "low" => Some(Self::Low),
            "medium" => Some(Self::Medium),
            "high" => Some(Self::High),
            "critical" => Some(Self::Critical),
            _ => None,
        }
    }
}

/// The question a finding answers. The order is the order of work in a
/// report: what is broken today first, then what can be harvested now and
/// decrypted later, then what has a deadline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Category {
    /// Broken or too weak today, whatever quantum computers do
    WeakToday,
    /// Protects confidentiality with an algorithm a quantum computer breaks:
    /// data copied today can be decrypted later
    HarvestNow,
    /// Stored or handled in a way that weakens the asset (a private key
    /// without a passphrase, a low iteration count)
    Protection,
    /// A lifecycle problem (expired, not yet valid, valid past a disallow
    /// date)
    Lifecycle,
    /// A quantum-vulnerable algorithm used for signatures or authentication:
    /// governed by a transition date
    QuantumDeadline,
    /// An algorithm that a policy given by the user does not allow
    Policy,
    /// Security reduced, not broken, by a quantum computer (symmetric keys
    /// and hashes under Grover's algorithm)
    QuantumReduced,
    /// Could not be identified or read: needs a person to look
    NeedsReview,
    /// Post-quantum cryptography, in use or at hand
    PostQuantum,
}

impl Category {
    /// The word used in every output.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::WeakToday => "weak-today",
            Self::HarvestNow => "harvest-now-decrypt-later",
            Self::Protection => "protection",
            Self::Lifecycle => "lifecycle",
            Self::QuantumDeadline => "quantum-deadline",
            Self::Policy => "policy",
            Self::QuantumReduced => "quantum-reduced",
            Self::NeedsReview => "needs-review",
            Self::PostQuantum => "post-quantum",
        }
    }

    /// A heading for reports.
    #[must_use]
    pub fn heading(self) -> &'static str {
        match self {
            Self::WeakToday => "Broken or weak today",
            Self::HarvestNow => "Exposed to harvest now, decrypt later",
            Self::Protection => "Weakly protected where stored",
            Self::Lifecycle => "Lifecycle",
            Self::QuantumDeadline => "Quantum-vulnerable, with a transition date",
            Self::Policy => "Not allowed by a policy",
            Self::QuantumReduced => "Reduced by a quantum computer, not broken",
            Self::NeedsReview => "Not identified: needs review",
            Self::PostQuantum => "Post-quantum algorithms found",
        }
    }

    /// Every category, in report order.
    pub const ALL: &'static [Category] = &[
        Self::WeakToday,
        Self::HarvestNow,
        Self::Protection,
        Self::Lifecycle,
        Self::QuantumDeadline,
        Self::Policy,
        Self::QuantumReduced,
        Self::NeedsReview,
        Self::PostQuantum,
    ];
}

/// Transition dates from a published rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Deadline {
    /// The algorithm is deprecated after this year. The year of the table of
    /// NIST (2026) says that it is deprecated since the day of that table
    pub deprecated_after: Option<u16>,
    /// The algorithm is disallowed for new protection after this year
    pub disallowed_after: Option<u16>,
}

/// One finding about one asset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// The rule that produced it: a stable identifier such as
    /// `quantum/rsa-key-transport`
    pub rule: &'static str,
    /// How serious it is
    pub severity: Severity,
    /// The question it answers
    pub category: Category,
    /// Identifier of the asset
    pub asset: String,
    /// The asset's name, for reports
    pub asset_name: String,
    /// One plain sentence: what is wrong or notable
    pub message: String,
    /// What to do
    pub advice: String,
    /// Where the rule comes from (a standard and its clause), or empty
    pub source: &'static str,
    /// A CWE number that fits, when one does
    pub cwe: Option<u32>,
    /// Transition dates, when a published rule gives them
    pub deadline: Option<Deadline>,
    /// The year that a plan reckons with for what the finding is about: the one
    /// after which NIST disallows it, 0 where it does so today. Where NIST
    /// gives no year, that of the algorithms which it can be, or which have to
    /// be left as early. `None` where no quantum computer breaks it
    pub reckoned_end: Option<u16>,
    /// The first place the asset was found
    pub location: Option<Occurrence>,
    /// When the finding is about some places of the asset only: these, that
    /// of `location` first
    pub only_at: Option<Vec<Occurrence>>,
}

impl Finding {
    /// Whether the finding is about this place of its asset.
    #[must_use]
    pub fn is_about(&self, place: &Occurrence) -> bool {
        let only = self.only_at.as_ref();
        only.is_none_or(|places| places.contains(place))
    }

    /// Ties the finding to the places of its asset for which this holds. One
    /// that would be left without a place stays as it is: its place is among
    /// those that were counted only.
    pub(crate) fn only_where(&mut self, asset: &Asset, holds: impl Fn(&Occurrence) -> bool) {
        let all = self.only_at.as_deref().unwrap_or(&asset.occurrences);
        let some = all.iter().filter(|place| holds(place)).count();
        if some == 0 || some == all.len() {
            return;
        }
        let places: Vec<Occurrence> = all.iter().filter(|place| holds(place)).cloned().collect();
        self.location = places.first().cloned();
        self.only_at = Some(places);
    }
}
