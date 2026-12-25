//! What a program does with cryptography that is no call of one algorithm:
//! the connections it makes, whether it checks who is at the other end, the
//! cipher list it sets, and keys out of numbers that are not made for keys.

use super::{CALL, FOUND_BY};
use crate::model::{
    AlgorithmSpec, Asset, AssetKind, Basis, Found, Function, Occurrence, ProtocolAsset,
    ProtocolType,
};
use crate::readers::tlsconf::Policy;

/// The property of a connection whose check of the other end the program
/// switches off, with what
/// says so.
pub(crate) const PEER_NOT_CHECKED: &str = "protocol.peerNotChecked";
/// The property of a random generator that a program makes keys with and that
/// is not made for keys.
pub(crate) const NOT_FOR_KEYS: &str = "random.notForKeys";

/// One such thing, and where it stands.
#[derive(Debug)]
pub(super) struct Fact {
    pub(super) line: u32,
    /// The call, as its library writes it
    pub(super) symbol: String,
    pub(super) what: What,
}

#[derive(Debug)]
pub(super) enum What {
    /// It makes connections and leaves the version to the library
    Connects(ProtocolType),
    /// It switches off the check of who is at the other end
    PeerNotChecked(ProtocolType, &'static str),
    /// It sets a cipher list as OpenSSL writes it, for TLS 1.2 and earlier:
    /// the library, and the list
    CipherList(&'static str, String),
    /// It sets the cipher suites of TLS 1.3
    Suites13(&'static str, String),
    /// It allows these cipher suites only: the library, and their names
    Suites(&'static str, Vec<String>),
    /// It makes a key with a generator that is not for keys: the generator
    KeyByRandom(&'static str),
}

/// The words for a call of which it is not known whether it runs.
const PLACE: &str = "call in source code; whether it ever runs is not known";

/// Put a fact into the report.
pub(super) fn report(rel: &str, fact: Fact, out: &mut Found) {
    let place = |says: &str| {
        Occurrence::at(rel)
            .line(fact.line)
            .symbol(fact.symbol.clone())
            .context(format!("{says}: {PLACE}"))
    };
    let label = |kind: ProtocolType| match kind {
        ProtocolType::Ssh => "SSH",
        _ => "TLS",
    };
    match fact.what {
        What::Connects(kind) => {
            let label = label(kind);
            out.add(
                Asset::new(
                    format!("crypto/code/{}", label.to_ascii_lowercase()),
                    label.to_string(),
                    AssetKind::Protocol(Box::new(ProtocolAsset::new(kind, None::<&str>))),
                    Basis::Mentioned,
                    place("makes connections, the version is left to the library"),
                )
                .with(FOUND_BY, CALL),
            );
        }
        What::PeerNotChecked(kind, why) => {
            let label = label(kind);
            out.add(
                Asset::new(
                    format!(
                        "crypto/code/{}-peer-not-checked",
                        label.to_ascii_lowercase()
                    ),
                    format!("{label}, the check of the other end switched off"),
                    AssetKind::Protocol(Box::new(ProtocolAsset::new(kind, None::<&str>))),
                    Basis::Mentioned,
                    place(why),
                )
                .with(FOUND_BY, CALL)
                .with(PEER_NOT_CHECKED, why),
            );
        }
        What::CipherList(library, list) => {
            let mut policy = Policy::of_program(library, fact.line);
            policy.cipher_list(fact.line, &list);
            policy.emit_as(Basis::Mentioned, rel, out);
        }
        What::Suites13(library, list) => {
            let mut policy = Policy::of_program(library, fact.line);
            policy.suites13(fact.line, &list);
            policy.emit_as(Basis::Mentioned, rel, out);
        }
        What::Suites(library, names) => {
            let mut policy = Policy::of_program(library, fact.line);
            for name in &names {
                policy.suite(fact.line, name);
            }
            policy.emit_as(Basis::Mentioned, rel, out);
        }
        What::KeyByRandom(generator) => {
            let spec = AlgorithmSpec::unknown(generator);
            let mut asset =
                Asset::algorithm(spec, Basis::Mentioned, place("a key is made with it"));
            asset.bom_ref = asset
                .bom_ref
                .replacen("crypto/algorithm/", "crypto/code/", 1);
            if let AssetKind::Algorithm(algorithm) = &mut asset.kind {
                algorithm.functions.extend(Some(Function::Generate));
            }
            out.add(asset.with(FOUND_BY, CALL).with(NOT_FOR_KEYS, generator));
        }
    }
}
