//! Whether an algorithm is a FIPS-approved security function.
//!
//! "FIPS-approved" here names the algorithm, not an implementation. It says
//! nothing about whether the software that uses the algorithm is validated,
//! and nothing about quantum resistance: RSA-2048 is FIPS-approved and
//! quantum-vulnerable.
//!
//! A verdict is given only for algorithms whose standing was checked against
//! NIST's lists. For every other algorithm the answer is "not determined".

use super::transitions::is_listed_binary_curve;
use crate::knowledge::modp;
use crate::model::{AlgorithmSpec, Basis, Curve, Family, HashAlg, Mode, RsaScheme};

/// Where the verdicts come from, for report notes.
pub const SOURCES: &str = "FIPS approval of each algorithm: NIST CMVP approved security \
functions and SSP establishment methods (the SP 800-140C and SP 800-140D lists, read \
2026-10-08), SP 800-131A Rev. 2, and NIST, Cryptographic Algorithm Transitions, 30 December \
2026. An algorithm that NIST only deprecates is still approved. It names the algorithm, not a validated implementation, \
and is not a statement of quantum resistance.";

/// The verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Approval {
    /// An approved security function at the parameter found
    Approved,
    /// Approved only under a condition. It was not checked (a key size, curve
    /// or group that was not read, or a use), or it was checked and is not
    /// met (a pre-hash that is too short): the basis says which.
    Conditional,
    /// Allowed only to process data already protected: verification,
    /// decryption ("legacy use" in SP 800-131A Rev. 2)
    LegacyUseOnly,
    /// Not an approved security function
    NotApproved,
    /// Not determined: the algorithm was not read from the file, or this
    /// tool did not check its standing
    NotDetermined,
}

impl Approval {
    /// The machine-readable value.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::Conditional => "conditional",
            Self::LegacyUseOnly => "legacy-use-only",
            Self::NotApproved => "not-approved",
            Self::NotDetermined => "not-determined",
        }
    }

    /// The words a report shows.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Approved => "FIPS-approved",
            Self::Conditional => {
                "FIPS-approved only under a condition that is not met or was not checked"
            }
            Self::LegacyUseOnly => "not FIPS-approved for new use (legacy use only)",
            Self::NotApproved => "not FIPS-approved",
            Self::NotDetermined => "FIPS approval not determined",
        }
    }
}

/// A verdict and its basis in NIST's lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FipsStatus {
    /// The verdict
    pub approval: Approval,
    /// Why, citing the NIST document
    pub basis: &'static str,
}

const fn status_of(approval: Approval, basis: &'static str) -> FipsStatus {
    FipsStatus { approval, basis }
}

/// The basis for a group of Diffie-Hellman that is no safe-prime group.
const FIPS_186_TYPE: &str = "finite-field Diffie-Hellman with FIPS 186-type parameters, and not a \
                             safe-prime group, is disallowed (NIST, Cryptographic Algorithm \
                             Transitions, 30 December 2026)";

fn not_listed() -> FipsStatus {
    status_of(Approval::NotApproved, "not on the CMVP approved lists")
}

/// Whether the entry names a curve that this tool holds by its name alone
/// (`GC256A`). ECMQV is a key agreement, on a curve that was not read.
fn names_a_curve(spec: &AlgorithmSpec) -> bool {
    spec.parameter_set
        .as_deref()
        .is_some_and(|set| set != "ECMQV")
}

/// Whether an entry names a parameter set for which this holds.
fn set_is(spec: &AlgorithmSpec, holds: fn(&str) -> bool) -> bool {
    spec.parameter_set.as_deref().is_some_and(holds)
}

/// Whether a group of Diffie-Hellman is one of the safe-prime groups that
/// SP 800-56A Rev. 3 lists in its Appendix D: those of RFC 3526 from 2048
/// bits on, and those of RFC 7919.
pub(super) fn safe_prime_group_of_sp_800_56a(set: &str) -> bool {
    set.strip_prefix("modp")
        .or_else(|| set.strip_prefix("ffdhe"))
        .is_some_and(|bits| matches!(bits, "2048" | "3072" | "4096" | "6144" | "8192"))
}

/// The FIPS approval of an algorithm. An algorithm that this tool did not
/// read from a file is never called approved: one that was assumed or only
/// mentioned is not determined, and one that another document reports is
/// not determined either, unless the algorithm it names is not approved at
/// all (that much the name alone says).
#[must_use]
pub fn status(spec: &AlgorithmSpec, basis: Basis) -> FipsStatus {
    match basis {
        Basis::Assumed | Basis::Mentioned => status_of(
            Approval::NotDetermined,
            "the algorithm was not read from the file's structure",
        ),
        Basis::Reported => {
            let named = of_algorithm(spec);
            if named.approval == Approval::NotApproved {
                named
            } else {
                status_of(
                    Approval::NotDetermined,
                    "reported by another document: this tool did not read the algorithm from a file",
                )
            }
        }
        Basis::FamilyOnly | Basis::Read => of_algorithm(spec),
    }
}

/// What the note of a place says of an RSA-PSS signature whose salt is longer
/// than the output of its hash.
pub(crate) const SALT_TOO_LONG: &str = "longer than the hash";

/// The same, of a salt whose length cannot be read.
pub(crate) const SALT_NOT_READ: &str = "salt whose length cannot be read";

/// What the note of a place says of an RSA key whose public exponent is
/// outside of the bounds for a new key.
pub(crate) const EXPONENT_REFUSED: &str = "which FIPS 186-5 does not allow for a new key";

/// The same, of an exponent with which there is no protection at all.
pub(crate) const EXPONENT_USELESS: &str = "with which an RSA key protects nothing";

/// Which of these things the note of a place says. The approval of the entry
/// follows from them.
pub(crate) fn remark(place: &crate::model::Occurrence) -> Option<&'static str> {
    let note = place.context.as_deref()?;
    [
        SALT_TOO_LONG,
        SALT_NOT_READ,
        EXPONENT_REFUSED,
        EXPONENT_USELESS,
    ]
    .into_iter()
    .find(|words| note.ends_with(words))
}

/// The FIPS approval of an entry, with what its places say: the entry of an
/// algorithm stands for keys and signatures of every kind. FIPS 186-5, section
/// 5.4 (g), asks that the salt of RSA-PSS be no longer than the output of the
/// hash, and section 5.4 (e) and appendix A.1.1 that the public exponent be
/// odd and between 2^16 and 2^256. FIPS 186-2 had smaller ones, and "when
/// performing a FIPS 186-2 signature verification (for legacy use)" a module
/// may still take them (Implementation Guidance for FIPS 140-3, C.F).
#[must_use]
pub fn status_of_entry(asset: &crate::model::Asset, spec: &AlgorithmSpec) -> FipsStatus {
    use Approval::{Approved, Conditional, LegacyUseOnly, NotApproved};
    let own = status(spec, asset.basis);
    // Parameters of which the order q was read, and it is not half of p.
    let subgroup = || {
        let order = asset
            .properties
            .get(crate::knowledge::strength::SUBGROUP_BITS)?;
        Some(order.parse::<u32>().ok()? < spec.key_bits?.saturating_sub(1))
    };
    if spec.family == Family::Dh && own.approval == Conditional && subgroup() == Some(true) {
        return status_of(NotApproved, FIPS_186_TYPE);
    }
    if spec.family != Family::Rsa || !matches!(own.approval, Approved | Conditional | LegacyUseOnly)
    {
        return own;
    }
    let total = asset.occurrence_total.max(asset.occurrences.len() as u64);
    let that_say = |words: &str| {
        let places = asset.occurrences.iter();
        places.filter(|place| remark(place) == Some(words)).count() as u64
    };
    let useless = that_say(EXPONENT_USELESS);
    let refused = that_say(EXPONENT_REFUSED) + useless;
    if useless > 0 && refused >= total {
        return status_of(
            NotApproved,
            "the public exponent of this RSA key is 1 or even: FIPS 186-5 (section 5.4 (e)) asks \
             for an odd one above 2^16",
        );
    }
    if own.approval == LegacyUseOnly {
        return own;
    }
    let (long, open) = if spec.rsa_scheme == Some(RsaScheme::Pss) {
        (that_say(SALT_TOO_LONG), that_say(SALT_NOT_READ))
    } else {
        (0, 0)
    };
    if long > 0 && long >= total {
        return status_of(
            NotApproved,
            "the salt of this RSA-PSS signature is longer than the output of its hash (FIPS \
             186-5, section 5.4 (g))",
        );
    }
    if refused > 0 && refused >= total {
        let transports = matches!(
            spec.rsa_scheme,
            Some(RsaScheme::Oaep | RsaScheme::Pkcs1v15Encryption)
        );
        return if transports {
            status_of(
                NotApproved,
                "RSA key transport needs an odd public exponent above 2^16 and below 2^256 (SP \
                 800-56B Rev. 2, section 6.2.1)",
            )
        } else {
            status_of(
                LegacyUseOnly,
                "RSA with a public exponent of less than 2^16 or more than 2^256: signature \
                 verification only, no key transport (FIPS 186-5, section 5.4 (e) and appendix \
                 A.1.1; SP 800-56B Rev. 2, section 6.2.1)",
            )
        };
    }
    if long > 0 {
        return status_of(
            Conditional,
            "RSA-PSS is approved with a salt no longer than the output of its hash (FIPS 186-5, \
             section 5.4 (g)); in some of these places the salt is longer",
        );
    }
    if open > 0 {
        return status_of(
            Conditional,
            "RSA-PSS is approved with a salt no longer than the output of its hash (FIPS 186-5, \
             section 5.4 (g)); of a salt here the length cannot be read",
        );
    }
    if refused > 0 {
        return status_of(
            Conditional,
            "RSA is approved with a modulus of at least 2048 bits and an odd public exponent \
             above 2^16 and below 2^256 (FIPS 186-5, section 5.4 (e) and appendix A.1.1; SP \
             800-56B Rev. 2, section 6.2.1); in some of these places the exponent is another one",
        );
    }
    own
}

/// Whether a parameter set of XMSS or XMSS^MT, by its registered name
/// (`XMSS-SHA2_10_256`, `XMSSMT-SHAKE256_20/2_192`), is one that SP 800-208
/// approves: SHA-256 or SHAKE256, at 192 or 256 bits. In the names of RFC
/// 8391, `SHAKE_` stands for SHAKE128 at 256 bits and SHAKE256 at 512 bits,
/// neither of which is approved.
fn xmss_set_of_sp_800_208(set: &str) -> bool {
    let Some((_, rest)) = set.split_once('-') else {
        return false;
    };
    (rest.starts_with("SHA2_") || rest.starts_with("SHAKE256_"))
        && (rest.ends_with("_256") || rest.ends_with("_192"))
}

/// Whether an algorithm is not approved, whatever the parameters that were
/// not read. A parameter that was not read never makes a verdict of this
/// table "not approved" (it makes it conditional), so "not approved" with
/// what was read holds for every value of the rest.
#[must_use]
pub fn never_approved(spec: &AlgorithmSpec) -> bool {
    of_algorithm(spec).approval == Approval::NotApproved
}

/// The approval of the algorithm itself, as it was read: the rule of its
/// family and size first, then the rule of the hash it is used with.
fn of_algorithm(spec: &AlgorithmSpec) -> FipsStatus {
    // A name that is not read as a whole is never approved. The strictest
    // status of the readings of its words stays where it is "not approved"
    // or "legacy use only" (`names::pieces`: `x-SPHINCS+`, `0-RSA-512`,
    // `RSA-CBC-MD5`), and so does that of the reading a component which
    // contradicts itself is identified by (`DES` beside the family AES) and
    // that of a field of it that names another algorithm (the identifier of
    // MD5 beside `ECDSA-SHA-1`). A better status is never given to such a
    // name: it is not determined.
    if spec.family == Family::Unknown {
        let placed: Vec<FipsStatus> = spec
            .pieces
            .iter()
            .flat_map(|pieces| {
                pieces
                    .contradicted
                    .as_deref()
                    .into_iter()
                    .chain(pieces.fields.iter())
                    .chain(pieces.named.iter())
            })
            .filter(|piece| piece.family != Family::Unknown)
            .map(of_algorithm)
            .collect();
        let stays = [Approval::NotApproved, Approval::LegacyUseOnly]
            .iter()
            .find_map(|approval| placed.iter().find(|own| own.approval == *approval));
        if let Some(own) = stays {
            return *own;
        }
        return of_parameters(spec);
    }
    let own = of_parameters(spec);
    if !matches!(spec.family, Family::Rsa | Family::Dsa | Family::Ecdsa) {
        return own;
    }
    let key_transport = spec.family == Family::Rsa
        && matches!(
            spec.rsa_scheme,
            Some(RsaScheme::Oaep | RsaScheme::Pkcs1v15Encryption | RsaScheme::Pkcs1v15)
        );
    if key_transport {
        of_key_transport_hash(spec, own)
    } else {
        of_signature_hash(spec, own)
    }
}

/// A signature over a digest that is no longer allowed for signing. A key
/// or a curve below the bound for verification stays not approved: SP
/// 800-131A Rev. 2, section 3, says that the verification of signatures
/// below the bounds of Table 2 "shall be regarded as having unacceptable
/// risks", whatever the hash.
///
/// SHAKE128 and SHAKE256 are no hash functions for this rule. FIPS 202,
/// section 7: "the XOFs are not approved as hash functions". FIPS 186-5,
/// section 5.4, lines 1056 to 1061: "For RSASSA-PSS, either an approved hash
/// function or XOF ... For RSASSA-PKCS-v1.5, only approved hash functions
/// shall be used", and line 3568: "XOFs are allowed for use in ECDSA,
/// RSASSA-PSS".
fn of_signature_hash(spec: &AlgorithmSpec, own: FipsStatus) -> FipsStatus {
    use Approval::{Approved, Conditional, LegacyUseOnly, NotApproved};
    match spec.digest {
        Some(HashAlg::Shake128 | HashAlg::Shake256)
            if spec.family == Family::Dsa
                || spec.rsa_scheme == Some(RsaScheme::Pkcs1v15Signature) =>
        {
            status_of(
                NotApproved,
                "SHAKE128 and SHAKE256 are not approved as hash functions (FIPS 202, section 7); \
                 FIPS 186-5 takes them in ECDSA and RSASSA-PSS, not in this signature",
            )
        }
        // The padding was not read: only PSS may take SHAKE.
        Some(HashAlg::Shake128 | HashAlg::Shake256)
            if spec.family == Family::Rsa
                && spec.rsa_scheme.is_none()
                && matches!(own.approval, Approved | Conditional) =>
        {
            status_of(
                Conditional,
                "an RSA signature over SHAKE128 or SHAKE256 is approved as RSASSA-PSS with a \
                 modulus of at least 2048 bits (FIPS 186-5, section 5.4); the padding was not read",
            )
        }
        Some(HashAlg::Md2 | HashAlg::Md4 | HashAlg::Md5) => status_of(
            NotApproved,
            "MD2, MD4 and MD5 are not on the CMVP approved lists",
        ),
        Some(HashAlg::Sha1) if own.approval == NotApproved => own,
        Some(HashAlg::Sha1) => status_of(
            LegacyUseOnly,
            "signatures over SHA-1: verification only; SHA-1 is disallowed for digital \
             signature generation (SP 800-131A Rev. 2, Table 8)",
        ),
        // FIPS 186-5 signs over the hash functions of FIPS 180-4 and
        // FIPS 202. A signature over any other hash (RIPEMD-160, SM3,
        // Whirlpool, BLAKE2, GOST) is not an approved signature,
        // whatever the size of the key.
        Some(other)
            if !matches!(
                other.spec().family,
                Family::Sha2 | Family::Sha3 | Family::Shake
            ) =>
        {
            status_of(
                NotApproved,
                "the hash function of the signature is not an approved one: FIPS 186-5 signs \
                 over the hash functions of FIPS 180-4 and FIPS 202",
            )
        }
        _ => own,
    }
}

/// RSA key transport is no signature: the rule of Table 5 of SP 800-131A
/// Rev. 2 decides, and the hash of OAEP must be an approved hash function
/// (SP 800-56B Rev. 2, section 5.1). Table 8 allows SHA-1 outside digital
/// signatures only "for applications that do not require collision
/// resistance", a condition this tool does not check.
///
/// SP 800-131A Rev. 2, line 1062, of the key transport schemes of SP 800-56B:
/// "The use of these schemes is acceptable if len(n) ≥ 2048." Lines 1267 to
/// 1269: "SHA-1 for non-digital signature applications: For
/// non-digital-signature applications, the use of SHA-1 is acceptable for
/// applications that do not require collision resistance." Table 8, lines 1219
/// to 1223, gives SHA-1 "Legacy use" for "Digital signature verification"
/// only, and "Acceptable" for "Non-digital-signature applications". No line
/// says whether OAEP needs collision resistance. So OAEP over SHA-1 is
/// conditional at 2048 bits or more and when the size was not read, and its
/// reason always names SHA-1 and its condition; below 2048 bits it is not
/// approved.
fn of_key_transport_hash(spec: &AlgorithmSpec, own: FipsStatus) -> FipsStatus {
    use Approval::{Approved, Conditional, NotApproved};
    if own.approval == NotApproved {
        return own;
    }
    match spec.digest {
        Some(HashAlg::Sha1) if own.approval == Approved => status_of(
            Conditional,
            "RSA key transport with a modulus of at least 2048 bits is acceptable (SP 800-131A \
             Rev. 2, Table 5); SHA-1 is acceptable outside digital signatures only where \
             collision resistance is not required (Table 8), which this tool does not check",
        ),
        // The size was not read: both conditions are open.
        Some(HashAlg::Sha1) => status_of(
            Conditional,
            "RSA key transport is acceptable with a modulus of at least 2048 bits (SP 800-131A \
             Rev. 2, Table 5), and the size was not read; SHA-1 is acceptable outside digital \
             signatures only where collision resistance is not required (Table 8), which this \
             tool does not check",
        ),
        Some(other)
            if !matches!(
                other.spec().family,
                Family::Sha1 | Family::Sha2 | Family::Sha3 | Family::Shake
            ) =>
        {
            status_of(
                NotApproved,
                "the hash function of RSA-OAEP is not an approved one: SP 800-56B Rev. 2 \
                 (section 5.1) takes an approved hash function (FIPS 180, FIPS 202)",
            )
        }
        _ => own,
    }
}

/// The classical security strength, in bits, that the digest of a pre-hash
/// signature needs against both collision and second preimage attacks. FIPS
/// 204, section 5.4, lines 1242 to 1245: "the digest that is signed needs to
/// be generated using an approved hash function or XOF ... that provides at
/// least λ bits of classical security strength against both collision and
/// second preimage attacks"; λ is 128, 192 and 256 for ML-DSA-44, -65 and -87
/// (Table 1, line 1062). FIPS 205, section 10.2, lines 2046 to 2050: "at least
/// 8n bits"; n is 16, 24 and 32 for the sets of 128, 192 and 256 (Table 2,
/// lines 2246 to 2263). NIST IR 8547, line 357: the digest "must provide the
/// at least the same classical security strength as the ML-DSA or SLH-DSA
/// parameter set". `None` where the set is not read.
fn pre_hash_needs(family: Family, set: &str) -> Option<u32> {
    let level = |ends: [(&str, u32); 3]| {
        ends.iter()
            .find(|(end, _)| set.ends_with(end))
            .map(|(_, bits)| *bits)
    };
    match family {
        Family::MlDsa => level([("-44", 128), ("-65", 192), ("-87", 256)]),
        Family::SlhDsa => {
            let bits = |size: &str| [format!("{size}s"), format!("{size}f")];
            [("128", 128), ("192", 192), ("256", 256)]
                .iter()
                .find(|(size, _)| bits(size).iter().any(|end| set.ends_with(end.as_str())))
                .map(|(_, bits)| *bits)
        }
        _ => None,
    }
}

/// The classical security strength of a hash function against both collision
/// and second preimage attacks, in bits, as the pre-hash of a signature of
/// `family`. FIPS 202, Table 4 (page 23): collision 112 for SHA-224,
/// SHA-512/224 and SHA3-224; 128 for SHA-256, SHA-512/256 and SHA3-256; 192
/// for SHA-384 and SHA3-384; 256 for SHA-512 and SHA3-512; min(d/2, 128) for
/// SHAKE128 and min(d/2, 256) for SHAKE256 with d bits of output; second
/// preimage at least as much, where "256 – L(M)" (SHA-256), "min(224, 256 –
/// L(M))" (SHA-224) and "512 – L(M)" (SHA-512) are more than the collision
/// strength for every message these functions take: L(M) = log2(len(M)/B), B =
/// 512 or 1024 bits (FIPS 202, page 24), and a message is shorter than 2^64
/// bits for SHA-224 and SHA-256 and than 2^128 bits for SHA-512 (FIPS 180-4,
/// item 3 of its announcement, and Figure 1 in section 1). The
/// pre-hash SHAKE128 gives 256 bits of output (FIPS 204, Algorithm 4, line
/// 1295; FIPS 205, Algorithm 23, line 2139), SHAKE256 in HashSLH-DSA 512 bits
/// (FIPS 205, line 2142); FIPS 204 gives no output length for SHAKE256, so its
/// strength there is not known (`None`), as for every other function.
fn pre_hash_gives(family: Family, hash: HashAlg) -> Option<u32> {
    match hash {
        HashAlg::Sha224 | HashAlg::Sha512_224 | HashAlg::Sha3_224 => Some(112),
        HashAlg::Sha256 | HashAlg::Sha512_256 | HashAlg::Sha3_256 | HashAlg::Shake128 => Some(128),
        HashAlg::Sha384 | HashAlg::Sha3_384 => Some(192),
        HashAlg::Sha512 | HashAlg::Sha3_512 => Some(256),
        HashAlg::Shake256 if family == Family::SlhDsa => Some(256),
        _ => None,
    }
}

/// What a pre-hash signature needs and what its pre-hash gives, where the
/// pre-hash gives less: `(needed, given)` in bits.
#[must_use]
pub fn pre_hash_shortfall(spec: &AlgorithmSpec) -> Option<(u32, u32)> {
    let pre_hash = match spec.family {
        Family::MlDsa => "HashML-DSA",
        Family::SlhDsa => "HashSLH-DSA",
        _ => return None,
    };
    let set = spec
        .parameter_set
        .as_deref()
        .filter(|set| set.starts_with(pre_hash))?;
    let needed = pre_hash_needs(spec.family, set)?;
    let given = pre_hash_gives(spec.family, spec.digest?)?;
    (given < needed).then_some((needed, given))
}

/// What a pure signature of ML-DSA or SLH-DSA over signed attributes needs of
/// the message digest in them, and what that digest gives, where it gives
/// less: `(needed, given)` in bits. RFC 9882, section 3.3: the strength "is
/// constrained by either the digest algorithm's strength or the strength of
/// the ML-DSA parameter set, whichever is lower"; its Table 1 gives SHAKE256
/// for ML-DSA-87, with 512 bits of output.
#[must_use]
pub fn message_digest_shortfall(spec: &AlgorithmSpec, digest: HashAlg) -> Option<(u32, u32)> {
    let needed = pre_hash_needs(spec.family, spec.parameter_set.as_deref()?)?;
    let given = pre_hash_gives(Family::SlhDsa, digest)?;
    (given < needed).then_some((needed, given))
}

/// The reason for a pre-hash that gives less than its set needs, with both
/// numbers.
fn short_pre_hash(family: Family, needed: u32, given: u32) -> &'static str {
    macro_rules! short {
        ($standard:literal, $bound:literal, $needed:literal, $given:literal) => {
            concat!(
                $standard,
                " says the digest needs to give at least ",
                $bound,
                " bits of classical security strength against collision and second preimage \
                 attacks: ",
                $needed,
                " bits for this parameter set; this pre-hash gives ",
                $given,
                " bits (FIPS 202, Table 4): the condition is not met"
            )
        };
    }
    match (family == Family::MlDsa, needed, given) {
        (true, 128, 112) => short!("FIPS 204 (section 5.4)", "λ", "128", "112"),
        (true, 192, 112) => short!("FIPS 204 (section 5.4)", "λ", "192", "112"),
        (true, 192, 128) => short!("FIPS 204 (section 5.4)", "λ", "192", "128"),
        (true, 256, 112) => short!("FIPS 204 (section 5.4)", "λ", "256", "112"),
        (true, 256, 128) => short!("FIPS 204 (section 5.4)", "λ", "256", "128"),
        (true, 256, 192) => short!("FIPS 204 (section 5.4)", "λ", "256", "192"),
        (false, 128, 112) => short!("FIPS 205 (section 10.2)", "8n", "128", "112"),
        (false, 192, 112) => short!("FIPS 205 (section 10.2)", "8n", "192", "112"),
        (false, 192, 128) => short!("FIPS 205 (section 10.2)", "8n", "192", "128"),
        (false, 256, 112) => short!("FIPS 205 (section 10.2)", "8n", "256", "112"),
        (false, 256, 128) => short!("FIPS 205 (section 10.2)", "8n", "256", "128"),
        (false, 256, 192) => short!("FIPS 205 (section 10.2)", "8n", "256", "192"),
        _ => {
            "the pre-hash gives less classical security strength against collision and second \
             preimage attacks than the parameter set needs (FIPS 204, section 5.4; FIPS 205, \
             section 10.2; FIPS 202, Table 4): the condition is not met"
        }
    }
}

/// ML-DSA and SLH-DSA. Their pure forms are approved in every parameter
/// set. The pre-hash forms, HashML-DSA and HashSLH-DSA, also take the hash
/// of the content: FIPS 204 (section 3.7) lets HashML-DSA "call other
/// approved hash functions for pre-hashing" besides SHAKE128 and SHAKE256,
/// and FIPS 205 (Algorithm 23) "other approved hash functions or XOFs".
/// SHA-1 for a signature is legacy use (SP 800-131A Rev. 2, Table 8). A
/// pre-hash that gives less than the strength the set needs
/// ([`pre_hash_needs`], [`pre_hash_gives`]) is not called approved: FIPS
/// 204 and 205 say it "needs to" give that strength, NIST IR 8547 says it
/// "must". It is conditional, and the reason names both numbers. A pre-hash
/// whose strength no text here gives is conditional too.
fn of_post_quantum_signature(spec: &AlgorithmSpec) -> FipsStatus {
    use Approval::{Approved, Conditional, LegacyUseOnly, NotApproved};
    let (pure, pre_hash) = if spec.family == Family::MlDsa {
        ("FIPS 204 (every parameter set)", "HashML-DSA")
    } else {
        ("FIPS 205", "HashSLH-DSA")
    };
    let Some(set) = spec
        .parameter_set
        .as_deref()
        .filter(|set| set.starts_with(pre_hash))
    else {
        return status_of(Approved, pure);
    };
    match spec.digest {
        None => status_of(
            Conditional,
            "a pre-hash signature is approved with an approved hash function or XOF (FIPS 204, \
             FIPS 205); the pre-hash was not read",
        ),
        Some(HashAlg::Sha1) => status_of(
            LegacyUseOnly,
            "a pre-hash signature over SHA-1: verification only; SHA-1 is disallowed for digital \
             signature generation (SP 800-131A Rev. 2, Table 8)",
        ),
        Some(hash)
            if !matches!(
                hash.spec().family,
                Family::Sha2 | Family::Sha3 | Family::Shake
            ) =>
        {
            status_of(
                NotApproved,
                "the pre-hash is not an approved hash function or XOF (FIPS 204, section 5.4; \
                 FIPS 205, section 10.2)",
            )
        }
        Some(_) if set == pre_hash => status_of(
            Conditional,
            "a pre-hash signature with an approved hash function; the parameter set was not read",
        ),
        Some(hash) => match (
            pre_hash_needs(spec.family, set),
            pre_hash_gives(spec.family, hash),
        ) {
            (Some(needed), Some(given)) if given < needed => {
                status_of(Conditional, short_pre_hash(spec.family, needed, given))
            }
            (Some(_), Some(_)) => status_of(Approved, pure),
            _ => status_of(
                Conditional,
                "a pre-hash signature: the strength of this pre-hash against collision and second \
                 preimage attacks was not judged (FIPS 204, section 5.4; FIPS 205, section 10.2)",
            ),
        },
    }
}

/// The approval by the family and its parameters (size, curve, mode, set).
fn of_parameters(spec: &AlgorithmSpec) -> FipsStatus {
    use Approval::{Approved, Conditional, LegacyUseOnly, NotApproved, NotDetermined};
    const RSA_OK: &str = "FIPS 186-5 signatures, SP 800-56B Rev. 2 key establishment; modulus of \
                          at least 2048 bits (SP 800-131A Rev. 2)";
    let nist_prime = |c: Curve| matches!(c, Curve::P224 | Curve::P256 | Curve::P384 | Curve::P521);
    // The size of a curve that is held only by its name (secp160r1).
    let named_bits = spec
        .parameter_set
        .as_deref()
        .and_then(crate::knowledge::strength::named_curve_bits);
    match spec.family {
        Family::Unknown => status_of(NotDetermined, "the algorithm was not identified"),
        // Key transport with the padding of PKCS #1 version 1.5 is disallowed
        // after 2023, whatever the size of the key (SP 800-131A Rev. 2,
        // Table 5). The same padding for signatures is another scheme.
        Family::Rsa if spec.rsa_scheme == Some(RsaScheme::Pkcs1v15Encryption) => status_of(
            NotApproved,
            "RSA key transport with the padding of PKCS #1 version 1.5 is disallowed after 2023 \
             (SP 800-131A Rev. 2, Table 5)",
        ),
        // The stricter of its two uses decides, and both are said.
        Family::Rsa if spec.rsa_scheme == Some(RsaScheme::Pkcs1v15) => status_of(
            NotApproved,
            "what was read does not say whether this signs or encrypts: with the padding of PKCS \
             #1 version 1.5, RSA key transport is disallowed after 2023 (SP 800-131A Rev. 2, Table \
             5), and a signature needs a modulus of at least 2048 bits and an approved hash \
             function (FIPS 186-5, section 5)",
        ),
        // The bare operation is a part of the approved schemes, and none.
        Family::Rsa
            if spec.rsa_scheme == Some(RsaScheme::NoPadding)
                && spec.key_bits.is_none_or(|bits| bits >= 2048) =>
        {
            status_of(
                Conditional,
                "RSA without a padding is no approved scheme by itself: approved only as a part of \
                 a scheme of FIPS 186-5 or SP 800-56B Rev. 2 that the program builds around it, \
                 with a modulus of at least 2048 bits; that scheme was not read",
            )
        }
        // FIPS 186-5, section 5: the hash is a part of the signature.
        Family::Rsa
            if spec.rsa_scheme == Some(RsaScheme::NoHash)
                && spec.key_bits.is_none_or(|bits| bits >= 2048) =>
        {
            status_of(
                Conditional,
                "a signature needs a modulus of at least 2048 bits and an approved hash function \
                 (FIPS 186-5, section 5): this call applies no hash, and what the program gives it \
                 was not read",
            )
        }
        // Key transport below 2048 bits is disallowed: the legacy use of
        // smaller keys is for verifying signatures only (Tables 2 and 5).
        Family::Rsa
            if spec.rsa_scheme == Some(RsaScheme::Oaep) && spec.key_bits.is_some_and(|bits| bits < 2048) =>
        {
            status_of(
                NotApproved,
                "RSA key transport below 2048 bits is disallowed (SP 800-131A Rev. 2, Table 5)",
            )
        }
        Family::Rsa => match spec.key_bits {
            None => status_of(
                Conditional,
                "RSA is approved with a modulus of at least 2048 bits (FIPS 186-5, SP 800-56B \
                 Rev. 2, SP 800-131A Rev. 2); the size was not read",
            ),
            Some(bits) if bits >= 2048 => status_of(Approved, RSA_OK),
            // A key that states no use: neither of the two is left out.
            Some(bits) if bits >= 1024 && spec.rsa_scheme.is_none() && spec.digest.is_none() => {
                status_of(
                    LegacyUseOnly,
                    "RSA below 2048 bits: signature verification only, no key transport (SP \
                     800-131A Rev. 2, Tables 2 and 5)",
                )
            }
            Some(bits) if bits >= 1024 => status_of(
                LegacyUseOnly,
                "RSA below 2048 bits: signature verification only (SP 800-131A Rev. 2, Table 2)",
            ),
            Some(_) => status_of(
                NotApproved,
                "RSA below 1024 bits is disallowed (SP 800-131A Rev. 2, Table 2)",
            ),
        },
        // A key on a short curve that states no use: neither of the two is
        // left out.
        Family::Ec
            if spec.curve == Some(Curve::P192)
                || (spec.curve.is_none()
                    && named_bits.is_some_and(|bits| (160..224).contains(&bits))) =>
        {
            status_of(
                LegacyUseOnly,
                "a curve below 224 bits: signature verification only, no key agreement (SP \
                 800-131A Rev. 2, Tables 2 and 4)",
            )
        }
        Family::Ecdsa | Family::Ec => match spec.curve {
            Some(c) if nist_prime(c) => status_of(Approved, "FIPS 186-5 on an SP 800-186 curve"),
            Some(Curve::P192) => status_of(
                LegacyUseOnly,
                "a curve below 224 bits: signature verification only (SP 800-131A Rev. 2, Table 2)",
            ),
            Some(_) => status_of(
                NotDetermined,
                "the standing of this curve under SP 800-186 was not checked by this tool",
            ),
            None if named_bits.is_some_and(|bits| bits < 160) => status_of(
                NotApproved,
                "a curve below 160 bits is not allowed, not even to verify a signature (SP 800-131A \
                 Rev. 2, Table 2)",
            ),
            None if named_bits.is_some_and(|bits| bits < 224) => status_of(
                LegacyUseOnly,
                "a curve below 224 bits: signature verification only (SP 800-131A Rev. 2, Table 2)",
            ),
            None if set_is(spec, is_listed_binary_curve) => status_of(
                Approved,
                "a curve over a binary field that NIST deprecates and still approves (NIST, \
                 Cryptographic Algorithm Transitions, 30 December 2026)",
            ),
            None if named_bits.is_some() || names_a_curve(spec) => status_of(
                NotDetermined,
                "the standing of this curve under SP 800-186 was not checked by this tool",
            ),
            None => status_of(
                Conditional,
                "ECDSA is approved on SP 800-186 curves with len(n) of at least 224 bits \
                 (FIPS 186-5, SP 800-131A Rev. 2); the curve was not read",
            ),
        },
        Family::Ecdh => match spec.curve {
            Some(c) if nist_prime(c) => status_of(
                Approved,
                "SP 800-56A Rev. 3 (ECC CDH) on an SP 800-186 curve",
            ),
            Some(Curve::P192) => status_of(
                NotApproved,
                "key agreement on a curve below 224 bits is disallowed (SP 800-131A Rev. 2, Table 4)",
            ),
            Some(_) => status_of(
                NotDetermined,
                "the standing of this curve under SP 800-186 was not checked by this tool",
            ),
            None if named_bits.is_some_and(|bits| bits < 224) => status_of(
                NotApproved,
                "key agreement on a curve below 224 bits is disallowed (SP 800-131A Rev. 2, Table 4)",
            ),
            // The password-authenticated key exchange of RFC 8492 in TLS.
            None if spec.parameter_set.as_deref() == Some("ECCPWD") => status_of(
                NotApproved,
                "ECCPWD is not a key-agreement scheme of SP 800-56A Rev. 3, which takes \
                 Diffie-Hellman and MQV",
            ),
            None if set_is(spec, is_listed_binary_curve) => status_of(
                Approved,
                "a curve over a binary field that NIST deprecates and still approves (NIST, \
                 Cryptographic Algorithm Transitions, 30 December 2026)",
            ),
            // A curve that was read, by a name whose size is not known here.
            None if named_bits.is_some() || names_a_curve(spec) => status_of(
                NotDetermined,
                "the standing of this curve under SP 800-186 was not checked by this tool",
            ),
            None => status_of(
                Conditional,
                "ECDH is approved in SP 800-56A Rev. 3 schemes on SP 800-186 curves; the curve \
                 was not read",
            ),
        },
        Family::Dsa => match spec.key_bits {
            Some(bits) if bits < 512 => status_of(
                NotApproved,
                "DSA below 512 bits is not allowed, not even to verify a signature (SP 800-131A \
                 Rev. 2, Table 2)",
            ),
            _ => status_of(
                LegacyUseOnly,
                "DSA: signature verification only; FIPS 186-5 no longer approves DSA signature \
                 generation",
            ),
        },
        // The password-authenticated key exchange of RFC 5054 in TLS.
        Family::Dh if spec.parameter_set.as_deref() == Some("SRP") => status_of(
            NotApproved,
            "SRP is not a key-agreement scheme of SP 800-56A Rev. 3, which takes Diffie-Hellman \
             and MQV",
        ),
        Family::Dh => match spec.key_bits {
            Some(bits) if bits < 2048 => status_of(
                NotApproved,
                "finite-field Diffie-Hellman below 2048 bits is disallowed (SP 800-131A Rev. 2, \
                 Table 4)",
            ),
            _ if set_is(spec, safe_prime_group_of_sp_800_56a) => status_of(
                Approved,
                "SP 800-56A Rev. 3 on one of its approved safe-prime groups (Appendix D)",
            ),
            _ if set_is(spec, modp::has_a_small_subgroup) => status_of(NotApproved, FIPS_186_TYPE),
            _ => status_of(
                Conditional,
                "finite-field Diffie-Hellman is approved in SP 800-56A Rev. 3 schemes with its \
                 approved (safe-prime) groups; the group was not checked",
            ),
        },
        Family::ElGamal => status_of(NotApproved, "ElGamal is not on the CMVP approved lists"),
        Family::EdDsa => match spec.curve {
            Some(Curve::Ed448) => status_of(
                Approved,
                "FIPS 186-5 EdDSA on edwards448 (SP 800-186)",
            ),
            Some(_) => status_of(
                Approved,
                "FIPS 186-5 EdDSA on edwards25519 (SP 800-186)",
            ),
            None => status_of(
                Conditional,
                "EdDSA is approved on edwards25519 and edwards448 (FIPS 186-5); the curve was \
                 not read",
            ),
        },
        Family::Xdh => status_of(
            NotApproved,
            "X25519 and X448 key agreement are not SP 800-56A Rev. 3 schemes",
        ),
        // AES is approved in the modes of the SP 800-38 series (A: ECB, CBC,
        // CFB, OFB, CTR; C: CCM; D: GCM; E: XTS; F: key wrap), and with CBC
        // under an approved MAC. The Addendum to part A has CBC with ciphertext
        // stealing. EAX, OCB, SIV, XCTR and HCTR2 are not in the series.
        Family::Aes => match spec.mode {
            Some(Mode::Eax | Mode::Ocb | Mode::Siv | Mode::Xctr | Mode::Hctr2) => status_of(
                NotApproved,
                "AES in a mode of operation that is not in the SP 800-38 series",
            ),
            Some(Mode::Ff1) => status_of(
                Conditional,
                "FF1 (SP 800-38G) is approved with a domain of a million values or more, and \
                 encryption with a smaller one is disallowed (NIST, Cryptographic Algorithm \
                 Transitions, 30 December 2026); the size of the domain was not read",
            ),
            Some(Mode::Ecb) => status_of(
                Conditional,
                "AES in ECB: encryption is disallowed and decryption is legacy use; approved only \
                 as a part that another NIST standard asks for (NIST, Cryptographic Algorithm \
                 Transitions, 30 December 2026)",
            ),
            // The HMAC beside CBC is judged as one that stands alone. Kerberos
            // has it with ciphertext stealing (RFC 3962, RFC 8009).
            Some(mode)
                if mode == Mode::CbcHmac || (mode == Mode::Cts && spec.digest.is_some()) =>
            {
                let mut code = AlgorithmSpec::new(Family::Hmac);
                code.digest = spec.digest;
                match of_algorithm(&code) {
                    code if code.approval == Approved => status_of(
                        Approved,
                        "FIPS 197 in a mode of the SP 800-38 series, and FIPS 198-1 with an \
                         approved hash function",
                    ),
                    code => code,
                }
            }
            Some(_) => status_of(Approved, "FIPS 197 in a mode of the SP 800-38 series"),
            None => status_of(
                Conditional,
                "AES (FIPS 197) is approved in the modes of the SP 800-38 series; the mode was not \
                 read",
            ),
        },
        // An encryption type of Kerberos (`des3-cbc-md5`).
        Family::TripleDes if spec.digest.is_some() => status_of(
            NotApproved,
            "Triple DES over a text and its hash: MD4 and MD5 are not on the CMVP approved lists",
        ),
        Family::TripleDes if spec.mode == Some(Mode::CbcMac) => status_of(
            NotApproved,
            "CBC-MAC on Triple DES: SP 800-38B approves CMAC, another construction",
        ),
        Family::TripleDes => status_of(
            LegacyUseOnly,
            "Triple DES: since 2024-01-01 three-key TDEA only for decryption, unwrapping or CMAC \
             verification; two-key TDEA encryption is disallowed (CMVP SP 800-140C list, \
             SP 800-131A Rev. 2 Table 1)",
        ),
        Family::ChaCha20 => status_of(
            NotApproved,
            "ChaCha20-Poly1305 is not on the CMVP approved lists",
        ),
        Family::Des
        | Family::Rc2
        | Family::Rc4
        | Family::ZipCrypto
        | Family::Blowfish
        | Family::Twofish
        | Family::Camellia
        | Family::Cast5
        | Family::Idea
        | Family::Aria
        | Family::Seed
        | Family::Sm4
        | Family::Serpent
        | Family::Salsa20
        | Family::Gost28147
        | Family::Magma
        | Family::Kuznyechik
        | Family::Rc5
        | Family::Rc6
        | Family::Cast6
        | Family::DesX
        | Family::A51
        | Family::A52
        | Family::Cmea => not_listed(),
        Family::Skipjack => status_of(
            LegacyUseOnly,
            "SKIPJACK (FIPS 185, withdrawn 2015-10-19): only for decryption; encryption is \
             disallowed (SP 800-131A Rev. 2, section 2)",
        ),
        Family::Sha1 => status_of(
            Conditional,
            "SHA-1 is approved except for digital-signature generation; signature verification \
             is legacy use (SP 800-131A Rev. 2, Table 8)",
        ),
        Family::Sha2 => status_of(Approved, "FIPS 180-4"),
        Family::Sha3 => status_of(Approved, "FIPS 202"),
        Family::Md2
        | Family::Md4
        | Family::Md5
        | Family::Ripemd
        | Family::Blake2
        | Family::Blake3
        | Family::Sm3
        | Family::Whirlpool
        | Family::Gost3411 => not_listed(),
        Family::Drbg => match spec.parameter_set.as_deref() {
            Some("Dual_EC_DRBG") => status_of(
                NotApproved,
                "SP 800-131A Rev. 2, section 4: DUAL_EC_DRBG is disallowed",
            ),
            _ => status_of(
                NotDetermined,
                "the standing of this function was not checked by this tool",
            ),
        },
        Family::MlKem => status_of(Approved, "FIPS 203 (every parameter set)"),
        Family::MlDsa | Family::SlhDsa => of_post_quantum_signature(spec),
        // SP 800-208 approves every parameter set of LMS and HSS it lists
        // (SHA-256 and SHAKE256, 192 and 256 bits).
        Family::Lms => status_of(Approved, "SP 800-208"),
        // Of XMSS and XMSS^MT it approves the sets with SHA-256 and with
        // SHAKE256 at 192 or 256 bits. The sets of RFC 8391 with SHA-512,
        // with SHAKE128 and with SHAKE256 at 512 bits are not approved:
        // sections 5.1 to 5.4 list the approved ones.
        Family::Xmss => match spec.parameter_set.as_deref() {
            Some(set) if xmss_set_of_sp_800_208(set) => status_of(Approved, "SP 800-208"),
            None | Some("XMSSMT") => status_of(
                Conditional,
                "SP 800-208 approves XMSS and XMSS^MT with SHA-256 and with SHAKE256 at 192 or 256 \
                 bits; the parameter set was not read",
            ),
            Some(_) => status_of(
                NotApproved,
                "a parameter set that SP 800-208 does not approve: sections 5.1 to 5.4 list the \
                 approved ones, and those of RFC 8391 with SHA-512, SHAKE128 or SHAKE256 at 512 \
                 bits are not among them",
            ),
        },
        Family::Falcon => status_of(
            NotApproved,
            "FN-DSA (FIPS 206) is not on the CMVP approved lists (read 2026-10-08)",
        ),
        Family::Hqc => status_of(
            NotApproved,
            "HQC is not on the CMVP approved lists (read 2026-10-08)",
        ),
        Family::Kyber
        | Family::Dilithium
        | Family::SphincsPlus
        | Family::NtruPrime
        | Family::Ntru
        | Family::FrodoKem
        | Family::ClassicMcEliece
        | Family::Bike
        | Family::Sm2
        | Family::Gost3410
        | Family::Ecies => not_listed(),
        Family::Hybrid => status_of(
            Conditional,
            "a hybrid: its post-quantum part may be FIPS-approved and its classical part may \
             not be; FIPS 140-3 IG D.S lets a hybrid run in an approved mode only with an \
             approved key-derivation step and no security claimed for a part that is not \
             approved",
        ),
        Family::Hmac => match spec.digest {
            Some(
                HashAlg::Md2
                | HashAlg::Md4
                | HashAlg::Md5
                | HashAlg::Ripemd128
                | HashAlg::Ripemd160
                | HashAlg::Ripemd256
                | HashAlg::Ripemd320,
            ) => not_listed(),
            Some(
                HashAlg::Sha1
                | HashAlg::Sha224
                | HashAlg::Sha256
                | HashAlg::Sha384
                | HashAlg::Sha512
                | HashAlg::Sha512_224
                | HashAlg::Sha512_256
                | HashAlg::Sha3_224
                | HashAlg::Sha3_256
                | HashAlg::Sha3_384
                | HashAlg::Sha3_512,
            ) if spec.key_bits.is_some_and(|bits| bits < 112) => status_of(
                LegacyUseOnly,
                "HMAC with a key below 112 bits: only to check a code that exists; making one is \
                 disallowed (NIST, Cryptographic Algorithm Transitions, 30 December 2026)",
            ),
            Some(
                HashAlg::Sha1
                | HashAlg::Sha224
                | HashAlg::Sha256
                | HashAlg::Sha384
                | HashAlg::Sha512
                | HashAlg::Sha512_224
                | HashAlg::Sha512_256
                | HashAlg::Sha3_224
                | HashAlg::Sha3_256
                | HashAlg::Sha3_384
                | HashAlg::Sha3_512,
            ) => status_of(Approved, "FIPS 198-1 with an approved hash function"),
            // FIPS 198-1: "HMAC shall use an Approved cryptographic hash
            // function". These are not among the hash functions of SP
            // 800-131A Rev. 2, Table 8.
            Some(
                HashAlg::Sm3
                | HashAlg::Whirlpool
                | HashAlg::Blake2b512
                | HashAlg::Blake2s256
                | HashAlg::Gost3411
                | HashAlg::Gost3411_94
                | HashAlg::Gost3411_2012,
            ) => status_of(
                NotApproved,
                "HMAC over a hash function that is not an approved one: FIPS 198-1 takes an \
                 approved hash function (SP 800-131A Rev. 2, Table 8)",
            ),
            // FIPS 202, section 7: "SHAKE128 and SHAKE256 are approved XOFs
            // ... the XOFs are not approved as hash functions". FIPS 140-3
            // IG, C.C: outside of the standards that say so, they "shall only
            // be used as standalone algorithms".
            Some(HashAlg::Shake128 | HashAlg::Shake256) => status_of(
                NotApproved,
                "HMAC over SHAKE128 or SHAKE256: FIPS 198-1 takes an approved hash function, and \
                 the XOFs are not approved as hash functions (FIPS 202, section 7)",
            ),
            None => status_of(
                Conditional,
                "HMAC is approved with an approved hash function (FIPS 198-1); the hash was not \
                 read",
            ),
        },
        // CMAC is approved on an approved block cipher (SP 800-38B). XCBC
        // (RFC 3566) is another construction and is not in the series.
        Family::Cmac => match spec.parameter_set.as_deref() {
            Some("AES") => status_of(Approved, "SP 800-38B (CMAC) on AES"),
            Some("3DES") => status_of(
                LegacyUseOnly,
                "CMAC on Triple DES: verification only since 2024-01-01 (SP 800-131A Rev. 2, \
                 Table 9; CMVP SP 800-140C list)",
            ),
            Some(_) => status_of(
                NotApproved,
                "a message authentication code on a block cipher or in a construction that is not \
                 approved (SP 800-38B takes an approved block cipher)",
            ),
            None => status_of(
                Conditional,
                "CMAC is approved on an approved block cipher (SP 800-38B); the cipher was not read",
            ),
        },
        // SP 800-131A Rev. 2, section 10: "the GMAC mode defined in SP
        // 800-38D is specified only for AES". A GMAC that names no cipher is
        // on AES.
        Family::Gmac => match spec.parameter_set.as_deref() {
            None | Some("AES") => status_of(Approved, "SP 800-38D (GMAC, on AES)"),
            Some(_) => status_of(
                NotApproved,
                "GMAC on another cipher than AES: SP 800-38D specifies GMAC only for AES \
                 (SP 800-131A Rev. 2, section 10)",
            ),
        },
        // Key derivations, password hashes and the rest: not assessed here.
        Family::Shake
        | Family::Poly1305
        | Family::Umac
        | Family::SipHash
        | Family::Pbkdf1
        | Family::Pbkdf2
        | Family::Scrypt
        | Family::Argon2
        | Family::Bcrypt
        | Family::BcryptPbkdf
        | Family::Hkdf
        | Family::Pkcs12Kdf
        | Family::EvpBytesToKey
        | Family::OpenPgpS2k
        | Family::Md5Crypt
        | Family::Sha256Crypt
        | Family::Sha512Crypt
        | Family::Yescrypt
        | Family::DesCrypt
        | Family::JksKeyProtector => status_of(
            NotDetermined,
            "the standing of this function was not checked by this tool",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::RsaScheme;

    #[test]
    fn an_algorithm_that_was_not_read_is_never_called_approved() {
        for family in Family::ALL {
            let spec = AlgorithmSpec::new(*family).bits(4096);
            for basis in [Basis::Assumed, Basis::Mentioned] {
                assert_eq!(status(&spec, basis).approval, Approval::NotDetermined);
            }
            // What another document reports is never called approved either.
            let reported = status(&spec, Basis::Reported).approval;
            assert!(
                matches!(reported, Approval::NotDetermined | Approval::NotApproved),
                "{family:?}: {reported:?}"
            );
        }
    }

    #[test]
    fn a_reported_algorithm_keeps_a_verdict_only_when_it_is_not_approved() {
        let aes = AlgorithmSpec::new(Family::Aes).bits(256).mode(Mode::Gcm);
        assert_eq!(status(&aes, Basis::Read).approval, Approval::Approved);
        assert_eq!(
            status(&aes, Basis::Reported).approval,
            Approval::NotDetermined
        );
        let md5 = AlgorithmSpec::new(Family::Md5);
        assert_eq!(
            status(&md5, Basis::Reported).approval,
            Approval::NotApproved
        );
    }

    #[test]
    fn what_sp_800_131a_disallows_is_never_called_approved() {
        use Approval::{Approved, Conditional, LegacyUseOnly, NotApproved};
        let of = |spec: AlgorithmSpec| status(&spec, Basis::Read).approval;
        // Signatures: FIPS 186-5 signs over FIPS 180-4 and FIPS 202 hashes.
        for digest in [
            HashAlg::Ripemd160,
            HashAlg::Sm3,
            HashAlg::Whirlpool,
            HashAlg::Blake2b512,
            HashAlg::Gost3411,
            HashAlg::Gost3411_94,
            HashAlg::Gost3411_2012,
        ] {
            for family in [Family::Rsa, Family::Ecdsa] {
                let spec = AlgorithmSpec::new(family).bits(4096).with_digest(digest);
                assert_eq!(of(spec), NotApproved, "{family:?} over {}", digest.name());
            }
        }
        let rsa = AlgorithmSpec::new(Family::Rsa).bits(3072);
        assert_eq!(of(rsa.clone().with_digest(HashAlg::Sha256)), Approved);
        assert_eq!(of(rsa.clone().with_digest(HashAlg::Sha3_384)), Approved);
        assert_eq!(of(rsa.with_digest(HashAlg::Sha1)), LegacyUseOnly);
        // Table 2: DSA is allowed for verification from 512 bits.
        assert_eq!(of(AlgorithmSpec::new(Family::Dsa).bits(511)), NotApproved);
        assert_eq!(of(AlgorithmSpec::new(Family::Dsa).bits(512)), LegacyUseOnly);
        assert_eq!(
            of(AlgorithmSpec::new(Family::Dsa).bits(1024)),
            LegacyUseOnly
        );
        assert_eq!(of(AlgorithmSpec::new(Family::Dsa)), LegacyUseOnly);
        // Table 4: key agreement below 2048 bits, or on a curve below 224
        // bits, is disallowed.
        assert_eq!(of(AlgorithmSpec::new(Family::Dh).bits(1024)), NotApproved);
        assert_eq!(of(AlgorithmSpec::new(Family::Dh).bits(2047)), NotApproved);
        assert_eq!(of(AlgorithmSpec::new(Family::Dh).bits(2048)), Conditional);
        assert_eq!(of(AlgorithmSpec::new(Family::Dh)), Conditional);
        // What is said of the group is what was read.
        for (set, approval, said) in [
            ("modp2048s224", NotApproved, "30 December 2026)"),
            ("modp2048s224-prime-only", NotApproved, "30 December 2026)"),
            ("modp2048", Approved, "safe-prime groups (Appendix D)"),
            ("ffdhe3072", Approved, "safe-prime groups (Appendix D)"),
            ("ffdhe3072-prime-only", Conditional, "was not checked"),
            ("group-exchange", Conditional, "was not checked"),
        ] {
            let spec = AlgorithmSpec::new(Family::Dh).bits(3072).set(set);
            let status = status(&spec, Basis::Read);
            assert_eq!(status.approval, approval, "{set}");
            assert!(status.basis.ends_with(said), "{set}: {}", status.basis);
        }
        assert_eq!(
            of(AlgorithmSpec::new(Family::Ecdh).on(Curve::P192)),
            NotApproved
        );
        assert_eq!(
            of(AlgorithmSpec::new(Family::Ecdh).on(Curve::P256)),
            Approved
        );
        // A curve held only by its name is judged by the size in the name.
        let on = |family: Family, curve: &str| AlgorithmSpec::new(family).set(curve.to_string());
        assert_eq!(of(on(Family::Ecdsa, "secp112r1")), NotApproved);
        assert_eq!(of(on(Family::Ecdsa, "secp160r1")), LegacyUseOnly);
        assert_eq!(of(on(Family::Ecdh, "sect163k1")), NotApproved);
        assert_eq!(of(on(Family::Ecdh, "secp224k1")), Approval::NotDetermined);
        assert_eq!(of(AlgorithmSpec::new(Family::Ecdsa)), Conditional);
        // AES by its mode.
        let aes = |mode: Option<Mode>| {
            let mut spec = AlgorithmSpec::new(Family::Aes).bits(256);
            spec.mode = mode;
            spec
        };
        for mode in [
            Mode::Gcm,
            Mode::Cbc,
            Mode::Ctr,
            Mode::Ccm,
            Mode::Xts,
            Mode::Kw,
            Mode::Kwp,
            Mode::Cfb,
            Mode::Cfb1,
            Mode::Cfb8,
            Mode::Cts,
        ] {
            assert_eq!(of(aes(Some(mode))), Approved, "{}", mode.name());
        }
        for mode in [Mode::Ocb, Mode::Eax, Mode::Siv, Mode::Xctr, Mode::Hctr2] {
            assert_eq!(of(aes(Some(mode))), NotApproved, "{}", mode.name());
        }
        assert_eq!(of(aes(None)), Conditional);
        // The HMAC beside CBC is judged with its hash (FIPS 198-1).
        for (digest, want) in [
            (Some(HashAlg::Sha256), Approved),
            (Some(HashAlg::Sha1), Approved),
            (Some(HashAlg::Md5), NotApproved),
            (None, Conditional),
        ] {
            let mut spec = aes(Some(Mode::CbcHmac));
            spec.digest = digest;
            assert_eq!(of(spec), want, "{digest:?}");
        }
    }

    #[test]
    fn key_transport_stateful_signatures_and_cmac_by_what_the_standards_approve() {
        use Approval::{Approved, Conditional, LegacyUseOnly, NotApproved};
        let of = |spec: AlgorithmSpec| status(&spec, Basis::Read).approval;
        let rsa = |bits: u32, scheme: RsaScheme| {
            AlgorithmSpec::new(Family::Rsa).bits(bits).scheme(scheme)
        };
        // SP 800-131A Rev. 2, Table 5.
        assert_eq!(of(rsa(4096, RsaScheme::Pkcs1v15Encryption)), NotApproved);
        assert_eq!(of(rsa(2048, RsaScheme::Oaep)), Approved);
        assert_eq!(of(rsa(1024, RsaScheme::Oaep)), NotApproved);
        assert_eq!(of(rsa(2048, RsaScheme::NoPadding)), Conditional);
        assert_eq!(of(rsa(1024, RsaScheme::NoPadding)), LegacyUseOnly);
        assert_eq!(of(rsa(512, RsaScheme::NoPadding)), NotApproved);
        // Table 2: signatures.
        assert_eq!(of(rsa(2048, RsaScheme::Pkcs1v15Signature)), Approved);
        assert_eq!(of(rsa(1024, RsaScheme::Pkcs1v15Signature)), LegacyUseOnly);
        assert_eq!(of(rsa(2048, RsaScheme::Pss)), Approved);
        // SP 800-208, sections 5.1 to 5.4.
        let xmss = |set: &str| AlgorithmSpec::new(Family::Xmss).set(set.to_string());
        for set in [
            "XMSS-SHA2_10_256",
            "XMSS-SHA2_20_192",
            "XMSS-SHAKE256_16_256",
            "XMSS-SHAKE256_10_192",
            "XMSSMT-SHA2_20/2_256",
            "XMSSMT-SHAKE256_60/12_192",
        ] {
            assert_eq!(of(xmss(set)), Approved, "{set}");
        }
        for set in [
            "XMSS-SHA2_10_512",
            "XMSS-SHAKE_10_256",
            "XMSS-SHAKE_20_512",
            "XMSSMT-SHA2_20/2_512",
            "XMSSMT-SHAKE_20/2_256",
        ] {
            assert_eq!(of(xmss(set)), NotApproved, "{set}");
        }
        assert_eq!(of(AlgorithmSpec::new(Family::Xmss)), Conditional);
        assert_eq!(of(xmss("XMSSMT")), Conditional);
        assert_eq!(
            of(AlgorithmSpec::new(Family::Lms).set("LMS_SHA256_M24_H10")),
            Approved
        );
        // SP 800-38B.
        let cmac = |on: &str| AlgorithmSpec::new(Family::Cmac).set(on.to_string());
        assert_eq!(of(cmac("AES")), Approved);
        assert_eq!(of(cmac("3DES")), LegacyUseOnly);
        assert_eq!(of(cmac("Camellia")), NotApproved);
        assert_eq!(of(cmac("AES-XCBC")), NotApproved);
        assert_eq!(of(AlgorithmSpec::new(Family::Cmac)), Conditional);
        assert_eq!(of(AlgorithmSpec::new(Family::Gmac)), Approved);
    }

    #[test]
    fn rsa_by_size() {
        let rsa = |b| AlgorithmSpec::new(Family::Rsa).bits(b);
        assert_eq!(status(&rsa(4096), Basis::Read).approval, Approval::Approved);
        assert_eq!(status(&rsa(2048), Basis::Read).approval, Approval::Approved);
        assert_eq!(
            status(&rsa(1024), Basis::Read).approval,
            Approval::LegacyUseOnly
        );
        assert_eq!(
            status(&rsa(512), Basis::Read).approval,
            Approval::NotApproved
        );
        assert_eq!(
            status(&AlgorithmSpec::new(Family::Rsa), Basis::FamilyOnly).approval,
            Approval::Conditional
        );
    }

    #[test]
    fn a_sha1_signature_is_legacy_use_whatever_the_key_size() {
        let spec = AlgorithmSpec::new(Family::Rsa)
            .bits(4096)
            .scheme(RsaScheme::Pkcs1v15Signature)
            .with_digest(HashAlg::Sha1);
        assert_eq!(status(&spec, Basis::Read).approval, Approval::LegacyUseOnly);
        let md5 = AlgorithmSpec::new(Family::Rsa)
            .bits(4096)
            .scheme(RsaScheme::Pkcs1v15Signature)
            .with_digest(HashAlg::Md5);
        assert_eq!(status(&md5, Basis::Read).approval, Approval::NotApproved);
    }

    #[test]
    fn key_transport_over_sha1_is_judged_by_its_own_rule_not_as_a_signature() {
        use Approval::{Conditional, NotApproved};
        // RFC 4432: the key of rsa1024-sha1 encrypts the secret with
        // RSAES-OAEP and is not used for signatures. SP 800-131A Rev. 2,
        // Table 5: key transport below 2048 bits is disallowed.
        let Some(kex) = crate::knowledge::ssh_names::kex("rsa1024-sha1") else {
            panic!("rsa1024-sha1 is a known method");
        };
        let judged = status(&kex, Basis::Read);
        assert_eq!(judged.approval, NotApproved, "{}", judged.basis);
        assert!(judged.basis.contains("key transport"), "{}", judged.basis);
        assert!(
            !judged.basis.contains("signatures over"),
            "{}",
            judged.basis
        );
        let oaep = |bits: u32, digest: HashAlg| {
            AlgorithmSpec::new(Family::Rsa)
                .bits(bits)
                .scheme(RsaScheme::Oaep)
                .with_digest(digest)
        };
        assert_eq!(
            status(&oaep(2047, HashAlg::Sha1), Basis::Read).approval,
            NotApproved
        );
        // The padding of PKCS #1 version 1.5 is disallowed for key
        // transport, whatever hash stands beside it.
        let pkcs1 = AlgorithmSpec::new(Family::Rsa)
            .bits(4096)
            .scheme(RsaScheme::Pkcs1v15Encryption)
            .with_digest(HashAlg::Sha1);
        let judged = status(&pkcs1, Basis::Read);
        assert_eq!(judged.approval, NotApproved, "{}", judged.basis);
        // SP 800-56B Rev. 2, section 5.1: an approved hash function shall
        // be used. MD5 and SM3 are not approved hash functions.
        for digest in [HashAlg::Md5, HashAlg::Sm3, HashAlg::Ripemd160] {
            let judged = status(&oaep(4096, digest), Basis::Read);
            assert_eq!(judged.approval, NotApproved, "{}", digest.name());
            assert!(!judged.basis.contains("signs over"), "{}", judged.basis);
        }
        // SHA-1 outside signatures is acceptable only where collision
        // resistance is not needed (Table 8): a condition this tool does
        // not check, and never the legacy use of a signature.
        let judged = status(&oaep(2048, HashAlg::Sha1), Basis::Read);
        assert_eq!(judged.approval, Conditional, "{}", judged.basis);
        assert!(judged.basis.contains("key transport"), "{}", judged.basis);
        assert!(
            !judged.basis.contains("signatures over"),
            "{}",
            judged.basis
        );
        assert_eq!(
            status(&oaep(2048, HashAlg::Sha256), Basis::Read).approval,
            Approval::Approved
        );
    }

    #[test]
    fn a_pre_hash_that_gives_less_than_its_parameter_set_needs_is_conditional() {
        use Approval::{Approved, Conditional, LegacyUseOnly, NotApproved};
        use HashAlg as H;
        let ml = |set: &str, hash| AlgorithmSpec::new(Family::MlDsa).set(set).with_digest(hash);
        let slh = |set: &str, hash| {
            AlgorithmSpec::new(Family::SlhDsa)
                .set(set)
                .with_digest(hash)
        };
        // Spec, verdict, and the two numbers the reason names (what the set
        // needs, what the pre-hash gives).
        let rows = [
            (ml("HashML-DSA-44", H::Sha256), Approved, None),
            (ml("HashML-DSA-44", H::Shake128), Approved, None),
            (
                ml("HashML-DSA-44", H::Sha224),
                Conditional,
                Some(("128", "112")),
            ),
            (
                ml("HashML-DSA-44", H::Sha512_224),
                Conditional,
                Some(("128", "112")),
            ),
            (
                ml("HashML-DSA-44", H::Sha3_224),
                Conditional,
                Some(("128", "112")),
            ),
            (ml("HashML-DSA-65", H::Sha384), Approved, None),
            (
                ml("HashML-DSA-65", H::Sha256),
                Conditional,
                Some(("192", "128")),
            ),
            (
                ml("HashML-DSA-65", H::Shake128),
                Conditional,
                Some(("192", "128")),
            ),
            (ml("HashML-DSA-87", H::Sha512), Approved, None),
            (ml("HashML-DSA-87", H::Sha3_512), Approved, None),
            (
                ml("HashML-DSA-87", H::Sha384),
                Conditional,
                Some(("256", "192")),
            ),
            (
                ml("HashML-DSA-87", H::Sha512_256),
                Conditional,
                Some(("256", "128")),
            ),
            (slh("HashSLH-DSA-SHA2-128s", H::Sha256), Approved, None),
            (slh("HashSLH-DSA-SHAKE-128f", H::Shake128), Approved, None),
            (
                slh("HashSLH-DSA-SHA2-192s", H::Sha256),
                Conditional,
                Some(("192", "128")),
            ),
            (slh("HashSLH-DSA-SHAKE-192f", H::Shake256), Approved, None),
            (slh("HashSLH-DSA-SHA2-256s", H::Sha512), Approved, None),
            (
                slh("HashSLH-DSA-SHA2-256s", H::Sha384),
                Conditional,
                Some(("256", "192")),
            ),
            (
                slh("HashSLH-DSA-SHAKE-256f", H::Shake128),
                Conditional,
                Some(("256", "128")),
            ),
            (
                slh("HashSLH-DSA-SHA2-256f", H::Sha3_224),
                Conditional,
                Some(("256", "112")),
            ),
            // The stricter verdicts stay.
            (ml("HashML-DSA-87", H::Sha1), LegacyUseOnly, None),
            (ml("HashML-DSA-87", H::Md5), NotApproved, None),
            (slh("HashSLH-DSA-SHA2-128s", H::Sm3), NotApproved, None),
        ];
        for (spec, verdict, numbers) in &rows {
            let judged = status(spec, Basis::Read);
            assert_eq!(judged.approval, *verdict, "{spec:?}: {}", judged.basis);
            let weak = crate::assess::classify::weaknesses(spec)
                .iter()
                .any(|w| w.rule == "weak/pre-hash");
            assert_eq!(weak, numbers.is_some(), "{spec:?}");
            if let Some((needed, given)) = numbers {
                assert!(
                    judged
                        .basis
                        .contains(&format!("{needed} bits for this parameter set"))
                        && judged
                            .basis
                            .contains(&format!("this pre-hash gives {given} bits")),
                    "{spec:?}: {}",
                    judged.basis
                );
            }
        }
        // FIPS 204 gives no output length for SHAKE256 as a pre-hash: its
        // strength is not judged, and it is never called approved.
        let judged = status(&ml("HashML-DSA-87", H::Shake256), Basis::Read);
        assert_eq!(judged.approval, Conditional, "{}", judged.basis);
        assert!(judged.basis.contains("was not judged"), "{}", judged.basis);
        // By name: the set of the name and its pre-hash.
        for (name, verdict) in [
            ("HashSLH-DSA-SHA2-128s-SHAKE256", Approved),
            ("HashSLH-DSA-SHA2-256s-SHA256", Conditional),
        ] {
            let Some(spec) = crate::knowledge::names::parse(name) else {
                panic!("{name} is read");
            };
            assert_eq!(status(&spec, Basis::Read).approval, verdict, "{name}");
        }
    }

    #[test]
    fn oaep_over_sha1_is_conditional_and_its_reason_always_names_sha1_and_its_condition() {
        use Approval::{Conditional, NotApproved, NotDetermined};
        let oaep = |bits: Option<u32>| {
            let mut spec = AlgorithmSpec::new(Family::Rsa)
                .scheme(RsaScheme::Oaep)
                .with_digest(HashAlg::Sha1);
            spec.key_bits = bits;
            spec
        };
        let names_sha1 = |basis: &str| {
            basis.contains("SHA-1") && basis.contains("collision resistance is not required")
        };
        // A size of 2048 bits or more: the reason names the condition of
        // SHA-1. No size read: it names the size too.
        for bits in [Some(2048), Some(3072), Some(4096), Some(15360), None] {
            let judged = status(&oaep(bits), Basis::Read);
            assert_eq!(judged.approval, Conditional, "{bits:?}: {}", judged.basis);
            assert!(names_sha1(judged.basis), "{bits:?}: {}", judged.basis);
            assert!(
                !judged.basis.contains("signatures over"),
                "{}",
                judged.basis
            );
        }
        let judged = status(&oaep(None), Basis::Read);
        assert!(
            judged.basis.contains("the size was not read"),
            "{}",
            judged.basis
        );
        // Below 2048 bits: not approved.
        for bits in [512, 1024, 2047] {
            assert_eq!(status(&oaep(Some(bits)), Basis::Read).approval, NotApproved);
        }
        // The names that mean OAEP with SHA-1: this tool's own, and that of
        // Java. (`RSA-OAEP` means it in a field of JOSE alone.)
        for name in ["RSA-OAEP-SHA-1", "RSA/ECB/OAEPWithSHA-1AndMGF1Padding"] {
            let Some(spec) = crate::knowledge::names::parse(name) else {
                panic!("{name} is read");
            };
            let judged = status(&spec, Basis::Read);
            assert_eq!(judged.approval, Conditional, "{name}: {}", judged.basis);
            assert!(names_sha1(judged.basis), "{name}: {}", judged.basis);
        }
        // Reported by another document: not determined, never approved.
        assert_eq!(status(&oaep(None), Basis::Reported).approval, NotDetermined);
    }

    #[test]
    fn a_sha1_signature_below_the_bound_for_verification_is_not_approved() {
        use Approval::{LegacyUseOnly, NotApproved};
        let of = |spec: &AlgorithmSpec| status(spec, Basis::Read);
        // SP 800-131A Rev. 2, Table 2: below these bounds even the
        // verification of a signature has unacceptable risks.
        for spec in [
            AlgorithmSpec::new(Family::Rsa).bits(512),
            AlgorithmSpec::new(Family::Rsa).bits(1023),
            AlgorithmSpec::new(Family::Rsa)
                .bits(512)
                .scheme(RsaScheme::Pkcs1v15Signature),
            AlgorithmSpec::new(Family::Dsa).bits(400),
            AlgorithmSpec::new(Family::Ecdsa).set("secp112r1"),
            AlgorithmSpec::new(Family::Ecdsa).set("secp128r1"),
        ]
        .map(|spec| spec.with_digest(HashAlg::Sha1))
        {
            let judged = of(&spec);
            assert_eq!(judged.approval, NotApproved, "{spec:?}: {}", judged.basis);
        }
        // At and above the bounds a SHA-1 signature stays legacy use.
        for spec in [
            AlgorithmSpec::new(Family::Rsa).bits(1024),
            AlgorithmSpec::new(Family::Rsa).bits(4096),
            AlgorithmSpec::new(Family::Dsa).bits(512),
            AlgorithmSpec::new(Family::Dsa).bits(2048),
            AlgorithmSpec::new(Family::Dsa),
            AlgorithmSpec::new(Family::Ecdsa).set("secp160r1"),
            AlgorithmSpec::new(Family::Ecdsa).on(Curve::P192),
            AlgorithmSpec::new(Family::Ecdsa).on(Curve::P256),
            AlgorithmSpec::new(Family::Ecdsa),
            AlgorithmSpec::new(Family::Rsa),
        ]
        .map(|spec| spec.with_digest(HashAlg::Sha1))
        {
            let judged = of(&spec);
            assert_eq!(judged.approval, LegacyUseOnly, "{spec:?}: {}", judged.basis);
        }
    }

    #[test]
    fn hmac_pre_hash_signatures_and_gmac_are_approved_only_with_what_the_standards_name() {
        use Approval::{Approved, Conditional, LegacyUseOnly, NotApproved};
        let of = |spec: &AlgorithmSpec| status(spec, Basis::Read);
        // FIPS 198-1: "HMAC shall use an Approved cryptographic hash
        // function". SP 800-131A Rev. 2, Table 8, lists them.
        for digest in [
            HashAlg::Sm3,
            HashAlg::Whirlpool,
            HashAlg::Blake2b512,
            HashAlg::Blake2s256,
            HashAlg::Gost3411,
            HashAlg::Gost3411_94,
            HashAlg::Gost3411_2012,
        ] {
            let hmac = AlgorithmSpec::new(Family::Hmac).with_digest(digest);
            assert_eq!(of(&hmac).approval, NotApproved, "{}", digest.name());
        }
        let hmac = |digest: HashAlg| AlgorithmSpec::new(Family::Hmac).with_digest(digest);
        assert_eq!(of(&hmac(HashAlg::Sha256)).approval, Approved);
        assert_eq!(of(&hmac(HashAlg::Sha3_512)).approval, Approved);
        assert_eq!(of(&AlgorithmSpec::new(Family::Hmac)).approval, Conditional);
        for (bits, want) in [(64, LegacyUseOnly), (111, LegacyUseOnly), (112, Approved)] {
            assert_eq!(
                of(&hmac(HashAlg::Sha256).bits(bits)).approval,
                want,
                "{bits}"
            );
        }
        // FIPS 204, section 5.4, and FIPS 205, section 10.2: the pre-hash
        // is an approved hash function or XOF. SHA-1 in a signature is
        // legacy use (SP 800-131A Rev. 2, Table 8).
        let pre = |family: Family, set: &str, digest: Option<HashAlg>| {
            AlgorithmSpec::new(family).set(set).maybe_digest(digest)
        };
        // Approved only with a pre-hash that gives the strength of the set:
        // 256 bits for ML-DSA-87, 128 for the SLH-DSA sets of 128.
        for (family, set, approved) in [
            (
                Family::MlDsa,
                "HashML-DSA-87",
                &[HashAlg::Sha512, HashAlg::Sha3_512][..],
            ),
            (
                Family::SlhDsa,
                "HashSLH-DSA-SHA2-128s",
                &[
                    HashAlg::Sha256,
                    HashAlg::Sha512,
                    HashAlg::Sha3_384,
                    HashAlg::Shake256,
                ][..],
            ),
        ] {
            for digest in [HashAlg::Md5, HashAlg::Sm3, HashAlg::Ripemd160, HashAlg::Md2] {
                let judged = of(&pre(family, set, Some(digest)));
                assert_eq!(judged.approval, NotApproved, "{set} {}", digest.name());
            }
            let judged = of(&pre(family, set, Some(HashAlg::Sha1)));
            assert_eq!(judged.approval, LegacyUseOnly, "{set}: {}", judged.basis);
            for digest in approved {
                let judged = of(&pre(family, set, Some(*digest)));
                assert_eq!(judged.approval, Approved, "{set} {}", digest.name());
            }
            // The pre-hash or the parameter set not read: a condition.
            assert_eq!(of(&pre(family, set, None)).approval, Conditional, "{set}");
        }
        assert_eq!(
            of(&pre(Family::MlDsa, "HashML-DSA", Some(HashAlg::Sha512))).approval,
            Conditional
        );
        assert_eq!(
            of(&pre(Family::SlhDsa, "HashSLH-DSA", Some(HashAlg::Sha256))).approval,
            Conditional
        );
        // The pure forms are not changed.
        assert_eq!(
            of(&pre(Family::MlDsa, "ML-DSA-87", None)).approval,
            Approved
        );
        assert_eq!(
            of(&pre(Family::SlhDsa, "SLH-DSA-SHAKE-256f", None)).approval,
            Approved
        );
        // SP 800-131A Rev. 2, section 10: "the GMAC mode defined in SP
        // 800-38D is specified only for AES".
        let gmac = |on: Option<&str>| {
            let mut spec = AlgorithmSpec::new(Family::Gmac).bits(128);
            spec.parameter_set = on.map(str::to_string);
            spec
        };
        assert_eq!(of(&gmac(Some("CAMELLIA"))).approval, NotApproved);
        assert_eq!(of(&gmac(Some("ARIA"))).approval, NotApproved);
        assert_eq!(of(&gmac(Some("AES"))).approval, Approved);
        assert_eq!(of(&gmac(None)).approval, Approved);
    }

    #[test]
    fn approved_and_quantum_vulnerable_are_different_questions() {
        // RSA-2048 is approved; ML-KEM is approved; X25519 is neither a
        // NIST scheme nor quantum-safe; ChaCha20 is quantum-resistant and
        // not approved.
        assert_eq!(
            status(
                &AlgorithmSpec::new(Family::MlKem).set("ML-KEM-768"),
                Basis::Read
            )
            .approval,
            Approval::Approved
        );
        assert_eq!(
            status(
                &AlgorithmSpec::new(Family::Xdh).on(Curve::Curve25519),
                Basis::Read
            )
            .approval,
            Approval::NotApproved
        );
        assert_eq!(
            status(&AlgorithmSpec::new(Family::ChaCha20), Basis::Read).approval,
            Approval::NotApproved
        );
        assert_eq!(
            status(
                &AlgorithmSpec::new(Family::Ecdsa).on(Curve::P256),
                Basis::Read
            )
            .approval,
            Approval::Approved
        );
        assert_eq!(
            status(
                &AlgorithmSpec::new(Family::Ecdsa).on(Curve::Secp256k1),
                Basis::Read
            )
            .approval,
            Approval::NotDetermined
        );
        assert_eq!(
            status(&AlgorithmSpec::new(Family::Falcon), Basis::Read).approval,
            Approval::NotApproved
        );
        assert_eq!(
            status(&AlgorithmSpec::new(Family::Pbkdf2), Basis::Read).approval,
            Approval::NotDetermined
        );
    }

    #[test]
    fn a_family_that_is_not_approved_bare_is_not_approved_with_any_parameter() {
        use HashAlg as H;
        let digests = [
            H::Md2,
            H::Md4,
            H::Md5,
            H::Sha1,
            H::Sha224,
            H::Sha256,
            H::Sha384,
            H::Sha512,
            H::Sha512_224,
            H::Sha512_256,
            H::Sha3_224,
            H::Sha3_256,
            H::Sha3_384,
            H::Sha3_512,
            H::Shake128,
            H::Shake256,
            H::Ripemd160,
            H::Sm3,
            H::Whirlpool,
            H::Blake2b512,
            H::Blake2s256,
            H::Gost3411,
            H::Gost3411_94,
            H::Gost3411_2012,
        ];
        let modes = [
            Mode::Cbc,
            Mode::Ecb,
            Mode::Ccm,
            Mode::Gcm,
            Mode::Cfb,
            Mode::Ofb,
            Mode::Ctr,
            Mode::Xts,
            Mode::Kw,
            Mode::Kwp,
            Mode::Eax,
            Mode::Ocb,
            Mode::Siv,
            Mode::CbcHmac,
            Mode::Cts,
            Mode::Cfb1,
            Mode::Cfb8,
            Mode::Xctr,
            Mode::Hctr2,
            Mode::Ff1,
        ];
        let schemes = [
            RsaScheme::Pkcs1v15Signature,
            RsaScheme::Pss,
            RsaScheme::Pkcs1v15Encryption,
            RsaScheme::Oaep,
            RsaScheme::NoPadding,
        ];
        let sizes = [
            56, 64, 80, 112, 128, 160, 192, 224, 256, 384, 512, 1024, 2048, 3072, 4096, 7680, 15360,
        ];
        let sets = [
            "AES",
            "ML-KEM-768",
            "ffdhe2048",
            "XMSS-SHA2_10_256",
            "Falcon-512",
        ];
        let mut never = Vec::new();
        for family in Family::ALL
            .iter()
            .copied()
            .filter(|f| *f != Family::Unknown)
        {
            let bare = AlgorithmSpec::new(family);
            if !never_approved(&bare) {
                continue;
            }
            never.push(family);
            let mut variants: Vec<AlgorithmSpec> = Vec::new();
            variants.extend(Curve::ALL.iter().map(|curve| bare.clone().on(*curve)));
            variants.extend(sizes.iter().map(|bits| bare.clone().bits(*bits)));
            variants.extend(sets.iter().map(|set| bare.clone().set(*set)));
            for digest in digests {
                let mut spec = bare.clone();
                spec.digest = Some(digest);
                variants.push(spec);
            }
            for mode in modes {
                let mut spec = bare.clone();
                spec.mode = Some(mode);
                variants.push(spec);
            }
            for scheme in schemes {
                let mut spec = bare.clone();
                spec.rsa_scheme = Some(scheme);
                variants.push(spec);
            }
            for spec in &variants {
                assert!(never_approved(spec), "{family:?}: {spec:?}");
            }
        }
        // The families of the rows that were not approved before every
        // piece of a name had to have its place.
        for family in [
            Family::FrodoKem,
            Family::ClassicMcEliece,
            Family::Falcon,
            Family::Xdh,
            Family::Md5,
            Family::Rc4,
        ] {
            assert!(never.contains(&family), "{family:?}");
        }
        // A family with an approved form is never on that list.
        for family in [
            Family::Rsa,
            Family::Ecdsa,
            Family::Ecdh,
            Family::Aes,
            Family::Hmac,
            Family::Cmac,
            Family::MlKem,
            Family::MlDsa,
            Family::SlhDsa,
            Family::Sha1,
            Family::Lms,
            Family::Xmss,
            Family::Hybrid,
            Family::Unknown,
        ] {
            assert!(!never.contains(&family), "{family:?}");
        }
        // HMAC on a hash that is not approved, with any key size.
        let mut hmac = AlgorithmSpec::new(Family::Hmac);
        hmac.digest = Some(H::Gost3411);
        assert!(never_approved(&hmac));
        assert!(sizes
            .iter()
            .all(|bits| never_approved(&hmac.clone().bits(*bits))));
    }

    /// A pre-hash that is too short was looked at: neither the reason nor the
    /// label may say that a condition was left unchecked.
    #[test]
    fn a_condition_that_is_not_met_is_not_called_unchecked() {
        use Approval::Conditional;
        let of = |family: Family, set: &str, hash: HashAlg| {
            status(
                &AlgorithmSpec::new(family).set(set).with_digest(hash),
                Basis::Read,
            )
        };
        for (family, set, hash) in [
            (Family::MlDsa, "HashML-DSA-87", HashAlg::Sha256),
            (Family::MlDsa, "HashML-DSA-65", HashAlg::Sha224),
            (Family::SlhDsa, "HashSLH-DSA-SHA2-256s", HashAlg::Sha256),
        ] {
            let status = of(family, set, hash);
            assert_eq!(status.approval, Conditional, "{set}");
            assert!(
                status.basis.contains("the condition is not met"),
                "{set}: {}",
                status.basis
            );
            assert!(
                status.basis.contains("this pre-hash gives"),
                "{set}: {}",
                status.basis
            );
            assert!(
                !status.basis.contains("not checked"),
                "{set}: {}",
                status.basis
            );
        }
        // One that is long enough meets it.
        assert_eq!(
            of(Family::MlDsa, "HashML-DSA-87", HashAlg::Sha512).approval,
            Approval::Approved
        );
        // The label stands for every condition, so it says only what is true
        // of all of them.
        let label = Conditional.label();
        assert!(label.contains("condition"), "{label}");
        assert!(label.contains("not met or was not checked"), "{label}");
    }

    #[test]
    fn every_verdict_has_a_basis() {
        for family in Family::ALL {
            let s = status(&AlgorithmSpec::new(*family), Basis::Read);
            assert!(!s.basis.is_empty());
            assert!(!s.approval.label().is_empty());
            assert!(!s.approval.code().is_empty());
        }
    }

    #[test]
    fn shake_is_no_hash_function_outside_the_schemes_that_take_it() {
        use Approval::{Approved, Conditional, LegacyUseOnly, NotApproved};
        let of = |spec: AlgorithmSpec| status(&spec, Basis::Read);
        for shake in [HashAlg::Shake128, HashAlg::Shake256] {
            let rsa = |scheme: Option<RsaScheme>, bits: u32| {
                let mut spec = AlgorithmSpec::new(Family::Rsa)
                    .bits(bits)
                    .with_digest(shake);
                spec.rsa_scheme = scheme;
                spec
            };
            // FIPS 202, section 7, and FIPS 198-1.
            assert_eq!(
                of(AlgorithmSpec::new(Family::Hmac).with_digest(shake)).approval,
                NotApproved
            );
            // FIPS 186-5, section 5.4 (b) and (c).
            assert_eq!(
                of(rsa(Some(RsaScheme::Pkcs1v15Signature), 3072)).approval,
                NotApproved
            );
            assert_eq!(of(rsa(Some(RsaScheme::Pss), 3072)).approval, Approved);
            assert_eq!(of(rsa(Some(RsaScheme::Pss), 1024)).approval, LegacyUseOnly);
            // The padding was not read: a condition, never "not approved".
            assert_eq!(of(rsa(None, 3072)).approval, Conditional);
            assert_eq!(of(rsa(None, 1024)).approval, LegacyUseOnly);
            assert_eq!(of(rsa(None, 512)).approval, NotApproved);
            assert_eq!(
                of(AlgorithmSpec::new(Family::Dsa)
                    .bits(2048)
                    .with_digest(shake))
                .approval,
                NotApproved
            );
            assert_eq!(
                of(AlgorithmSpec::new(Family::Ecdsa)
                    .on(Curve::P256)
                    .with_digest(shake))
                .approval,
                Approved
            );
        }
        // The hash functions of FIPS 202 stay hash functions.
        assert_eq!(
            of(AlgorithmSpec::new(Family::Hmac).with_digest(HashAlg::Sha3_256)).approval,
            Approved
        );
        assert_eq!(
            of(AlgorithmSpec::new(Family::Rsa)
                .bits(3072)
                .scheme(RsaScheme::Pkcs1v15Signature)
                .with_digest(HashAlg::Sha3_256))
            .approval,
            Approved
        );
    }

    #[test]
    fn a_curve_known_by_name_alone_is_never_called_approved_under_a_condition() {
        use Approval::{Conditional, NotApproved, NotDetermined};
        let of = |family: Family, set: &str| {
            status(&AlgorithmSpec::new(family).set(set), Basis::Read).approval
        };
        for family in [Family::Ecdh, Family::Ecdsa, Family::Ec] {
            for curve in ["GC256A", "bign-curve256v1", "BLS12-381"] {
                assert_eq!(of(family, curve), NotDetermined, "{family:?} {curve}");
            }
            // No curve at all: the condition stands.
            assert_eq!(
                status(&AlgorithmSpec::new(family), Basis::Read).approval,
                Conditional
            );
        }
        // MQV is one of the schemes; the two with a password are not.
        assert_eq!(of(Family::Ecdh, "ECMQV"), Conditional);
        assert_eq!(of(Family::Ecdh, "ECCPWD"), NotApproved);
        assert_eq!(of(Family::Dh, "SRP"), NotApproved);
        assert_eq!(of(Family::Dh, "group-exchange"), Conditional);
    }

    #[test]
    fn a_known_group_of_diffie_hellman_is_not_called_unchecked() {
        use Approval::{Approved, Conditional, NotApproved, NotDetermined};
        let of = |spec: AlgorithmSpec| status(&spec, Basis::Read);
        let known = |name: &str| modp::group(name).unwrap();
        let dh = || AlgorithmSpec::new(Family::Dh);
        // SP 800-56A Rev. 3, Appendix D: RFC 3526 and RFC 7919.
        for bits in [2048, 3072, 4096, 6144, 8192] {
            let modp = known(&format!("modp{bits}"));
            assert_eq!(of(modp.clone()).approval, Approved, "modp{bits}");
            assert_eq!(of(modp.ephemeral()).approval, Approved, "modp{bits}");
            let ffdhe = dh().bits(bits).set(format!("ffdhe{bits}"));
            assert_eq!(of(ffdhe).approval, Approved, "ffdhe{bits}");
        }
        // Safe primes that are too short, and the short group of RFC 5114.
        for name in ["modp768", "modp1024", "modp1536", "modp1024s160"] {
            assert_eq!(of(known(name)).approval, NotApproved, "{name}");
        }
        // The other two of RFC 5114: long enough, and no safe primes.
        for name in ["modp2048s224", "modp2048s256"] {
            let found = of(known(name));
            assert_eq!(found.approval, NotApproved, "{name}");
            assert!(found.basis.contains("FIPS 186-type"), "{name}");
            assert!(!found.basis.contains("not checked"), "{name}");
        }
        // No group, one that is agreed on later, and names of no known group.
        for spec in [
            dh().bits(2048),
            dh().set("group-exchange"),
            dh().bits(2048).set("modp2048x"),
            dh().bits(2048).set("modp"),
            dh().bits(5000).set("ffdhe5000"),
        ] {
            let found = of(spec.clone());
            assert_eq!(found.approval, Conditional, "{spec:?}");
            assert!(found.basis.contains("the group was not checked"));
        }
        // A group that no file states is not approved by its name.
        for basis in [Basis::Mentioned, Basis::Assumed, Basis::Reported] {
            let found = status(&known("modp2048"), basis);
            assert_eq!(found.approval, NotDetermined, "{basis:?}");
        }
    }

    #[test]
    fn a_short_key_that_states_no_use_is_told_of_both_uses() {
        let basis = |spec: AlgorithmSpec| status(&spec, Basis::Read).basis;
        for (spec, other_use) in [
            (
                AlgorithmSpec::new(Family::Rsa).bits(1024),
                "no key transport",
            ),
            (
                AlgorithmSpec::new(Family::Ec).on(Curve::P192),
                "no key agreement",
            ),
            (
                AlgorithmSpec::new(Family::Ec).set("secp160r1"),
                "no key agreement",
            ),
        ] {
            let said = basis(spec);
            assert!(
                said.contains("signature verification only") && said.contains(other_use),
                "{said}"
            );
        }
        // A signature has one use, and its reason names that one.
        for spec in [
            AlgorithmSpec::new(Family::Rsa)
                .bits(1024)
                .scheme(RsaScheme::Pss),
            AlgorithmSpec::new(Family::Ecdsa).on(Curve::P192),
            AlgorithmSpec::new(Family::Ecdsa).set("secp160r1"),
        ] {
            let said = basis(spec);
            assert!(!said.contains("no key"), "{said}");
        }
    }
}
