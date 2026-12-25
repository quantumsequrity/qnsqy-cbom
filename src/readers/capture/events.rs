//! The events of Suricata's log that tell of cryptography besides TLS: `ike`,
//! `krb5`, `ssh` and `quic`.
//!
//! The names of the fields are those of "EVE JSON Format" in the user guide of
//! Suricata. The names of the values are those that Suricata 8.0 writes:
//! `rust/src/ike/parser.rs` for version 1 of IKE, the names of its library
//! ipsec-parser (`src/ikev2_transforms.rs`, 0.3 to 0.7) for version 2, those of
//! kerberos-parser (`src/krb5_constants.rs`) for Kerberos, and
//! `rust/src/quic/parser.rs`. The numbers are those of the registries of IANA.

use super::super::kerberos;
use super::{ike, ssh, Talk};
use crate::knowledge::iana::{self, IkeTransformType};
use serde_json::Value;

/// What an event says. The outer `None` is an event with a name or a number
/// that is not known here; the inner one is an event that says nothing of an
/// algorithm, as the first message of a client.
type Said = Option<Option<Talk>>;

/// The names of the ciphers of version 1.
const OLD_CIPHERS: &[(&str, u16)] = &[
    ("EncDesCbc", 1),
    ("EncIdeaCbc", 2),
    ("EncBlowfishCbc", 3),
    ("EncRc5R16B64Cbc", 4),
    ("EncTripleDesCbc", 5),
    ("EncCastCbc", 6),
    ("EncAesCbc", 7),
    ("EncCamelliaCbc", 8),
];
const OLD_HASHES: &[(&str, u16)] = &[
    ("HashMd5", 1),
    ("HashSha", 2),
    ("HashTiger", 3),
    ("HashSha2_256", 4),
    ("HashSha2_384", 5),
    ("HashSha2_512", 6),
];
const OLD_PROOFS: &[(&str, u16)] = &[
    ("AuthPreSharedKey", 1),
    ("AuthDssSignatures", 2),
    ("AuthRsaSignatures", 3),
    ("AuthEncryptionWithRsa", 4),
    ("AuthRevisedEncryptionWithRsa", 5),
    ("AuthEcdsaSha256", 9),
    ("AuthEcdsaSha384", 10),
    ("AuthEcdsaSha512", 11),
];
/// Two groups over the same field share a name there, and are left out: the
/// number beside the name tells them apart.
const OLD_GROUPS: &[(&str, u16)] = &[
    ("GroupDefault768BitModp", 1),
    ("GroupAlternate1024BitModpGroup", 2),
    ("GroupEc2nOnGp2p155", 3),
    ("GroupEc2nOnGp2p185", 4),
    ("GroupModp1536Bit", 5),
    ("GroupModp2048Bit", 14),
    ("GroupModp3072Bit", 15),
    ("GroupModp4096Bit", 16),
    ("GroupModp6144Bit", 17),
    ("GroupModp8192Bit", 18),
    ("GroupRandomEcp256", 19),
    ("GroupRandomEcp384", 20),
    ("GroupRandomEcp521", 21),
    ("GroupModp1024With160BitPrime", 22),
    ("GroupModp2048With224BitPrime", 23),
    ("GroupModp2048With256BitPrime", 24),
    ("GroupRandomEcp192", 25),
    ("GroupRandomEcp224", 26),
    ("GroupBrainpoolEcp224", 27),
    ("GroupBrainpoolEcp256", 28),
    ("GroupBrainpoolEcp384", 29),
    ("GroupBrainpoolEcp512", 30),
];

/// The names of the groups of version 2. Its other names are those of the
/// registry.
const GROUPS: &[(&str, u16)] = &[
    ("None", 0),
    ("Modp768", 1),
    ("Modp1024", 2),
    ("Modp1536", 5),
    ("Modp2048", 14),
    ("Modp3072", 15),
    ("Modp4096", 16),
    ("Modp6144", 17),
    ("Modp8192", 18),
    ("Ecp256", 19),
    ("Ecp384", 20),
    ("Ecp521", 21),
    ("Modp1024s160", 22),
    ("Modp2048s224", 23),
    ("Modp2048s256", 24),
    ("Ecp192", 25),
    ("Ecp224", 26),
    ("BrainpoolP224r1", 27),
    ("BrainpoolP256r1", 28),
    ("BrainpoolP384r1", 29),
    ("BrainpoolP512r1", 30),
    ("Curve25519", 31),
    ("Curve448", 32),
];

fn by_name(table: &[(&str, u16)], name: &str) -> Option<u16> {
    table
        .iter()
        .find(|(known, _)| *known == name)
        .map(|(_, number)| *number)
}

/// The number that a name of the registry has.
fn registered(kind: IkeTransformType, name: &str) -> Option<u16> {
    (0..=255).find(|number| iana::ikev2(kind, *number).is_some_and(|(known, _)| known == name))
}

fn text<'a>(said: &'a Value, name: &str) -> Option<&'a str> {
    said.get(name).and_then(Value::as_str)
}

fn number(said: &Value, name: &str) -> Option<u16> {
    said.get(name)
        .and_then(Value::as_u64)
        .and_then(|number| u16::try_from(number).ok())
}

/// Whose choice stands in an event of IKE. Suricata writes what it remembers
/// of the whole flow (`rust/src/ike/logger.rs`), also beside a message that
/// has nothing to do with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Chosen {
    /// The message is the answer, and the choice stands in it.
    Here,
    /// The message comes later and repeats what was chosen.
    Repeated,
    /// The message opens an exchange, and the choice is that of one before.
    Before,
}

/// A message of IKE: whose choice stands beside it, and whether its sender is
/// the side that answered. `None` when no choice stands beside it.
pub(super) fn message(said: &Value) -> Option<(Chosen, bool)> {
    let payloads = said.get("payload").and_then(Value::as_array);
    let proposes =
        payloads.is_some_and(|parts| parts.iter().any(|part| part == "SecurityAssociation"));
    if number(said, "version_major") != Some(1) {
        let answers = text(said, "role") == Some("responder");
        // An answer to the first message without a proposal is a refusal.
        let first = number(said, "exchange_type") == Some(34) && payloads.is_some();
        return match (answers, proposes) {
            (true, true) => Some((Chosen::Here, true)),
            (true, false) if first => None,
            _ => Some((Chosen::Repeated, answers)),
        };
    }
    if !proposes {
        return Some((Chosen::Repeated, false));
    }
    // The first message and its answer both hold a proposal (RFC 2409,
    // section 5.1). In the first one the cookie of the responder is zero.
    let cookie = text(said, "resp_spi").filter(|cookie| !cookie.is_empty());
    let opens = cookie.map(|cookie| cookie.bytes().all(|byte| byte == b'0'));
    let to_server = !listed(said).is_empty();
    match (opens, to_server) {
        (Some(true) | None, true) => Some((Chosen::Before, false)),
        // Suricata takes the proposals of this side for the choice.
        (Some(true), false) => None,
        (Some(false), _) => Some((Chosen::Here, !to_server)),
        (None, false) => Some((Chosen::Here, false)),
    }
}

/// The proposals of version 1 in a message to the side that Suricata takes
/// for the server.
fn listed(said: &Value) -> &[Value] {
    said.get("ikev1")
        .and_then(|old| old.get("client"))
        .and_then(|client| client.get("proposals"))
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

/// What the answering side of IKE chose. The fields stand in the events from
/// its answer on.
pub(super) fn ike(said: &Value) -> Said {
    let Some((chosen, _)) = message(said) else {
        return Some(None);
    };
    // The side that opened the flow answers an exchange of the other side.
    // Its choice is the one proposal in its message, and the fields beside it
    // hold what the other side proposed first.
    let old = number(said, "version_major") == Some(1);
    let said = match (chosen, listed(said)) {
        (Chosen::Here, [only]) if old => only,
        _ => said,
    };
    let Some(cipher) = text(said, "alg_enc") else {
        return Some(None);
    };
    if old {
        // The number stands beside the name. `None`: the field is there and
        // is not known here.
        let one = |name: &str, raw: &str, table: &[(&str, u16)]| -> Option<Option<u16>> {
            match (number(said, raw), text(said, name)) {
                (Some(number), _) => Some(Some(number)),
                (None, Some(word)) => by_name(table, word).map(Some),
                (None, None) => Some(None),
            }
        };
        let cipher = one("alg_enc", "alg_enc_raw", OLD_CIPHERS)??;
        return Some(Some(Talk::Ike(ike::Choice {
            old: true,
            encryption: Some((cipher, number(said, "sa_key_length_raw"))),
            prf: one("alg_hash", "alg_hash_raw", OLD_HASHES)?,
            group: one("alg_dh", "alg_dh_raw", OLD_GROUPS)?,
            authentication: one("alg_auth", "alg_auth_raw", OLD_PROOFS)?,
            ..ike::Choice::default()
        })));
    }
    // What Suricata writes before it saw a choice, up to version 6.0 and from
    // 7.0 on. It never leaves the field out.
    let prf = text(said, "alg_prf")?;
    if matches!(prf, "Null" | "PRF_NULL") {
        return Some(None);
    }
    let integrity = match text(said, "alg_auth").unwrap_or("NONE") {
        // The name of AUTH_HMAC_SHA1_160 up to version 6.0.
        "AUTH_HMAC_SHA1_128" => 7,
        name => registered(IkeTransformType::Integ, name)?,
    };
    // Up to version 6.0 the groups have the names of the registry.
    let group = text(said, "alg_dh").unwrap_or("None");
    let group = by_name(GROUPS, group).or_else(|| registered(IkeTransformType::Ke, group))?;
    Some(Some(Talk::Ike(ike::Choice {
        encryption: Some((registered(IkeTransformType::Encr, cipher)?, None)),
        prf: Some(registered(IkeTransformType::Prf, prf)?),
        integrity: Some(integrity).filter(|number| *number != 0),
        group: Some(group).filter(|number| *number != 0),
        ..ike::Choice::default()
    })))
}

/// The encryption types of an answer of Kerberos and of the ticket in it.
pub(super) fn ticket(said: &Value) -> Said {
    // `<none>` stands in an answer that is an error.
    let one = |name: &str| -> Option<Option<u16>> {
        match text(said, name).filter(|word| *word != "<none>") {
            Some(word) => kerberos::number_of(word).map(Some),
            None => Some(None),
        }
    };
    let (answer, ticket) = (one("encryption")?, one("ticket_encryption")?);
    let seen = answer.is_some() || ticket.is_some();
    Some(seen.then_some(Talk::Ticket { answer, ticket }))
}

/// Which version of SSH was spoken. The lists of algorithms are not in the
/// log, or only as each side offers them for one direction (`hassh`). A side
/// that names a version that is not known counts as one that was not seen.
pub(super) fn shell(said: &Value) -> Said {
    let named = |who: &str| said.get(who).and_then(|side| text(side, "proto_version"));
    let (client, server) = (named("client"), named("server"));
    if client.is_none() && server.is_none() {
        return Some(None);
    }
    let known = |version: &&str| ssh::is_known(version);
    let (client, server) = (client.filter(known), server.filter(known));
    if client.is_none() && server.is_none() {
        return None;
    }
    let (version, old_too) = ssh::spoken(client, server);
    Some(Some(Talk::SshOther {
        version,
        one_side: client.is_none() || server.is_none(),
        old_too,
    }))
}

/// The software that the server of SSH says it is.
pub(super) fn software(said: &Value) -> Option<String> {
    let name = text(said.get("server")?, "software_version")?;
    let name = name.split(' ').next().unwrap_or_default();
    let plain = (1..=64).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_graphic());
    plain.then(|| name.to_string())
}

/// The version of QUIC. Older ones than version 1 are drafts, and those of
/// Google have a key exchange of their own.
pub(super) fn quic(said: &Value) -> Said {
    match text(said, "version") {
        // A packet without the number of a version, and the answer to one
        // with a number that the server does not have.
        None | Some("0") => Some(None),
        Some("1") => Some(Some(Talk::Quic(1))),
        Some("v2") => Some(Some(Talk::Quic(2))),
        Some(_) => None,
    }
}
