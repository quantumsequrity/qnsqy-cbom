//! Post-quantum schemes that are no standard, by name, and what NIST or their
//! own makers say of them. None of them is ever called safe here.
//!
//! Read on 22 December 2026:
//!
//! - NIST IR 8610 (May 2026), the report on the second round of the search
//!   for further signatures. The abstract: "NIST has selected nine candidate
//!   algorithms to move forward to the third round of evaluation: FAEST, HAWK,
//!   MAYO, MQOM, QR-UOV, SDitH, SNOVA, SQIsign, and UOV." Section 3: "The
//!   series of attacks on the multivariate candidates had the most significant
//!   effect on certain parameter sets of UOV, MAYO, and SNOVA", and "The
//!   algorithms that were not selected for the third round are no longer under
//!   consideration for standardization by NIST" (CROSS, LESS, Mirath, PERK and
//!   RYDE).
//! - HAWK, read on 23 December 2026: its makers on <https://hawk-sign.info/>,
//!   29 July 2026: "Hawk is withdrawn from NIST's ongoing additional signature
//!   scheme standardisation process", because of an attack that "approximately
//!   halves the block size required in lattice reduction to recover an
//!   (equivalent) private key"; the page of NIST on the third round says the
//!   same.
//! - NIST IR 8413 update 1 (2022), section 2.3: "An attack on GeMSS
//!   dramatically reduced its security", and for Rainbow "private key recovery
//!   for security category 1 parameters in a little over two days of
//!   computation time on a single laptop"; section 4.5: "all of the Rainbow
//!   parameters fail to meet their purported security levels".
//! - The page of the makers of SIKE, <https://sike.org/>: "SIKE and SIDH are
//!   insecure and should not be used."

/// What is known of a scheme that is no standard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// In the third round of NIST's search for further signatures
    Studied,
    /// The same, and NIST reports attacks on some of its parameter sets
    Attacked,
    /// Was in the second round, and is no longer considered
    LeftOut,
    /// Its own makers took it out of the third round after an attack
    Withdrawn,
    /// Broken with an ordinary computer
    Broken,
}

/// What a scheme does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Does {
    /// It agrees on a key
    Keys,
    /// It signs
    Signs,
}

/// A scheme that is no standard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Scheme {
    /// The name that its makers write
    pub name: &'static str,
    /// What is known of it
    pub standing: Standing,
    /// What it is for
    pub does: Does,
    /// The words with which its names begin
    begins: &'static [&'static str],
    /// Whether these words mean something else as well, so that a number of a
    /// parameter set has to follow
    ordinary: bool,
}

impl Scheme {
    /// What is known of it, as the end of a sentence that begins with its
    /// name.
    #[must_use]
    pub fn what(&self) -> &'static str {
        match (self.standing, self.name) {
            (Standing::Studied, _) => {
                "is a candidate in the third round of NIST's search for further signatures, and \
                 no standard"
            }
            (Standing::Attacked, _) => {
                "is a candidate in the third round of NIST's search for further signatures, and \
                 no standard; NIST reports attacks on some of its parameter sets"
            }
            (Standing::LeftOut, _) => {
                "was a candidate for a standard, and NIST no longer considers it"
            }
            (Standing::Withdrawn, _) => {
                "was a candidate for a standard until its own makers withdrew it on 29 July 2026, \
                 after an attack that makes finding a private key much easier"
            }
            (Standing::Broken, "Rainbow") => {
                "is broken: an attack finds a private key of the smallest parameter sets in about \
                 two days on one laptop, and no set reaches the security it was made for"
            }
            (Standing::Broken, "GeMSS") => {
                "lost much of its security to an attack, and NIST no longer considers it"
            }
            (Standing::Broken, _) => {
                "is broken: its own makers say that it is insecure and should not be used"
            }
        }
    }

    /// Who says so.
    #[must_use]
    pub fn source(&self) -> &'static str {
        match (self.standing, self.does) {
            (Standing::Broken, Does::Keys) => "https://sike.org/",
            (Standing::Broken, Does::Signs) => "NIST IR 8413, sections 2.3 and 4.5",
            (Standing::Withdrawn, _) => "https://hawk-sign.info/, 29 July 2026",
            _ => "NIST IR 8610",
        }
    }
}

const fn signature(
    name: &'static str,
    standing: Standing,
    begins: &'static [&'static str],
    ordinary: bool,
) -> Scheme {
    Scheme {
        name,
        standing,
        does: Does::Signs,
        begins,
        ordinary,
    }
}

const fn exchange(name: &'static str, begins: &'static [&'static str]) -> Scheme {
    Scheme {
        name,
        standing: Standing::Broken,
        does: Does::Keys,
        begins,
        ordinary: false,
    }
}

const SCHEMES: &[Scheme] = &[
    signature("FAEST", Standing::Studied, &["faest"], false),
    signature("HAWK", Standing::Withdrawn, &["hawk"], true),
    signature("MAYO", Standing::Attacked, &["mayo"], true),
    signature("MQOM", Standing::Studied, &["mqom"], false),
    // Before UOV, whose name stands in it.
    signature("QR-UOV", Standing::Studied, &["qr uov", "qruov"], false),
    signature("SDitH", Standing::Studied, &["sdith"], false),
    signature("SNOVA", Standing::Attacked, &["snova"], false),
    signature("SQIsign", Standing::Studied, &["sqisign"], false),
    // liboqs calls its sets `OV-Is`, `OV-Ip`, `OV-III` and `OV-V`.
    signature(
        "UOV",
        Standing::Attacked,
        &["uov", "ov is", "ov ip", "ov iii", "ov v"],
        false,
    ),
    signature(
        "CROSS",
        Standing::LeftOut,
        &["cross rsdp", "cross rsdpg"],
        false,
    ),
    signature("LESS", Standing::LeftOut, &["less"], true),
    signature("Mirath", Standing::LeftOut, &["mirath"], false),
    signature("PERK", Standing::LeftOut, &["perk"], true),
    signature("RYDE", Standing::LeftOut, &["ryde"], true),
    signature(
        "GeMSS",
        Standing::Broken,
        &["gemss", "bluegemss", "redgemss"],
        false,
    ),
    signature("Rainbow", Standing::Broken, &["rainbow"], true),
    // `SIKEp434`, `SIDH-p503`
    exchange("SIKE", &["sike", "sikep"]),
    exchange("SIDH", &["sidh", "sidhp"]),
];

/// The most bytes of a name that are looked at.
const LONGEST: usize = 128;

/// The words of a name in lower case: a new one begins behind every sign, and
/// where letters and digits meet.
fn words(name: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut before = None;
    for c in name.chars() {
        let kind = c.is_ascii_alphanumeric().then(|| c.is_ascii_digit());
        if kind.is_some() {
            if kind != before {
                out.push(String::new());
            }
            if let Some(word) = out.last_mut() {
                word.push(c.to_ascii_lowercase());
            }
        }
        before = kind;
    }
    out
}

/// Whether a word is the number of a parameter set: digits, or the Roman
/// numbers of the security categories with the letter of a variant.
fn is_a_set(word: &str) -> bool {
    word.bytes().all(|b| b.is_ascii_digit())
        || matches!(word, "i" | "ia" | "ib" | "ic" | "iii" | "iiic" | "v" | "vc")
}

/// The scheme that a name names, alone (`MAYO-1`) or behind a classical one
/// (`p256_mayo1`). `None` for every other name.
#[must_use]
pub fn scheme(name: &str) -> Option<&'static Scheme> {
    if name.len() > LONGEST {
        return None;
    }
    let words = words(name);
    (0..words.len()).find_map(|from| {
        let rest = words.get(from..)?;
        SCHEMES.iter().find(|scheme| {
            scheme.begins.iter().any(|begins| {
                let count = begins.split(' ').count();
                let same = rest.len() >= count
                    && begins.split(' ').zip(rest).all(|(one, other)| one == other);
                same && (!scheme.ordinary || rest.get(count).is_some_and(|next| is_a_set(next)))
            })
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schemes_are_known_by_the_names_that_libraries_give_them() {
        // The names of liboqs 0.7 to 0.17 and of the submissions.
        for (name, scheme_name, standing) in [
            ("SQIsign", "SQIsign", Standing::Studied),
            ("SQIsign-L1", "SQIsign", Standing::Studied),
            ("SQIsign_lvl1", "SQIsign", Standing::Studied),
            ("MAYO-1", "MAYO", Standing::Attacked),
            ("mayo_5", "MAYO", Standing::Attacked),
            ("p256_mayo1", "MAYO", Standing::Attacked),
            ("SNOVA_24_5_4_SHAKE_esk", "SNOVA", Standing::Attacked),
            ("OV-Is-pkc", "UOV", Standing::Attacked),
            ("uov_ov_Is", "UOV", Standing::Attacked),
            ("UOV-V", "UOV", Standing::Attacked),
            ("QR-UOV-I-127-156-54-3", "QR-UOV", Standing::Studied),
            ("HAWK-512", "HAWK", Standing::Withdrawn),
            ("FAEST-EM-128f", "FAEST", Standing::Studied),
            ("MQOM2-cat1-gf16-fast-r3", "MQOM", Standing::Studied),
            ("SDitH-gf256-L1-hyp", "SDitH", Standing::Studied),
            ("cross-rsdp-128-balanced", "CROSS", Standing::LeftOut),
            ("cross-rsdpg-128-small", "CROSS", Standing::LeftOut),
            ("PERK-I-fast-3", "PERK", Standing::LeftOut),
            ("RYDE-1F", "RYDE", Standing::LeftOut),
            ("Mirath-1a-fast", "Mirath", Standing::LeftOut),
            ("LESS-1b", "LESS", Standing::LeftOut),
            ("Rainbow-I-Classic", "Rainbow", Standing::Broken),
            ("Rainbow-Vc-Classic", "Rainbow", Standing::Broken),
            ("GeMSS-128", "GeMSS", Standing::Broken),
            ("BlueGeMSS128", "GeMSS", Standing::Broken),
            ("SIKEp434", "SIKE", Standing::Broken),
            ("SIKE-p751-compressed", "SIKE", Standing::Broken),
            ("sike_p503", "SIKE", Standing::Broken),
            ("SIDH-p610", "SIDH", Standing::Broken),
            ("p256_sikep434", "SIKE", Standing::Broken),
        ] {
            let found = scheme(name).unwrap_or_else(|| panic!("{name}"));
            assert_eq!(
                (found.name, found.standing),
                (scheme_name, standing),
                "{name}"
            );
        }
    }

    #[test]
    fn a_word_that_means_something_else_is_no_scheme() {
        for name in [
            "",
            "hawk",
            "Hawk authentication with SHA-256",
            "rainbow table",
            "rainbow",
            "less than 128 bits",
            "cross",
            "cross-site token",
            "mayonnaise",
            "perk",
            "overlay",
            "ov",
            "AES-256-GCM",
            "SQIsignHD",
            "spike2",
        ] {
            assert_eq!(scheme(name), None, "{name}");
        }
        assert_eq!(scheme(&"sike ".repeat(1000)), None);
    }
}
