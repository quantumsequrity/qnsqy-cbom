//! WireGuard configuration files (`wg0.conf`, as `wg` and `wg-quick` read
//! them), its profiles of NetworkManager, its interfaces in the file `network`
//! of OpenWrt, and the `.netdev` files of systemd.
//!
//! WireGuard has no choice of algorithms: the protocol fixes Curve25519 for
//! the key exchange, ChaCha20-Poly1305 for the data and BLAKE2s as its hash
//! (WireGuard protocol description, "Primitives"). What a configuration
//! file adds is the keys: the interface's private key, each peer's public
//! key, and for a peer optionally a pre-shared key that is mixed into the
//! key exchange.
//!
//! The key exchange is classical. A recorded tunnel can be decrypted once a
//! large quantum computer exists, unless a pre-shared key was mixed in and
//! stays secret.

use super::conftext::{self, Sep};
use super::keys::{self, KeyProtection};
use super::{network, wifi, Ctx};
use crate::error::Result;
use crate::fsio::FileView;
use crate::model::{
    AlgorithmSpec, Asset, AssetKind, Basis, Curve, Family, Found, MaterialAsset, MaterialType,
    Occurrence, Protection, ProtocolAsset, ProtocolType, Related,
};
use crate::parse::looks_like_text;
use crate::parse::pem::decode_base64;
use std::collections::BTreeMap;
use zeroize::{Zeroize, Zeroizing};

/// What this reader looks for.
pub const ABOUT: &str = "WireGuard configuration files, also of NetworkManager, OpenWrt and systemd: the interface's private key, the \
     peers' public keys and pre-shared keys";

/// The most peers read from one file.
const MAX_PEERS: usize = 20_000;

fn x25519() -> AlgorithmSpec {
    AlgorithmSpec::new(Family::Xdh).on(Curve::Curve25519)
}

/// A WireGuard key: 32 bytes written as 44 base64 characters.
///
/// A private or a pre-shared key of zeros is none: with this value the tools
/// take a key away, and the protocol puts it where there is no pre-shared key.
fn key_bytes(value: &str) -> Option<Zeroizing<Vec<u8>>> {
    let value = value.trim();
    if value.len() != 44 || !value.ends_with('=') {
        return None;
    }
    decode_base64(value).filter(|bytes| bytes.len() == 32)
}

/// What stands in a place for a key.
struct Key {
    line: u32,
    symbol: String,
    /// `None` where no key stands, as in a template. The words that stand
    /// there are not kept: they can be a key with a typing error.
    bytes: Option<Zeroizing<Vec<u8>>>,
}

impl Key {
    fn public(line: u32, symbol: String, value: &str) -> Self {
        Self {
            line,
            symbol,
            bytes: key_bytes(value),
        }
    }

    fn secret(line: u32, symbol: String, value: &str) -> Self {
        let mut key = Self::public(line, symbol, value);
        key.bytes = key
            .bytes
            .filter(|bytes| bytes.iter().any(|byte| *byte != 0));
        key
    }
}

/// How a peer comes to its pre-shared key.
#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum Mixing {
    /// The key that stands in the file is used.
    #[default]
    FromFile,
    /// The file asks for one that is kept elsewhere.
    FromElsewhere,
    /// The program does not use the key that stands in the file.
    Unused,
}

#[derive(Default)]
struct Peer {
    public: Option<Key>,
    preshared: Option<Key>,
    mixing: Mixing,
    /// The pre-shared key is a credential of systemd, given by its name
    by_name: bool,
    /// Switched off: its pre-shared key is a secret in the file, and nothing
    /// else of it counts.
    off: bool,
}

/// The keys of one tunnel. Of two lines for one key in one section the last
/// one counts.
#[derive(Default)]
struct Tunnel {
    /// The line that begins it, where a section does
    line: u32,
    private: Vec<Key>,
    peers: Vec<Peer>,
    /// The file says that it is for WireGuard, also where it holds no key.
    known: bool,
    off: bool,
}

/// Read one file.
pub fn read(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    if !looks_like_text(view.head()) {
        return Ok(());
    }
    let rel = view.rel().to_string();
    let name = view.written_name().to_string();
    let manager = view.ext().eq_ignore_ascii_case("nmconnection");
    if manager || view.name().eq_ignore_ascii_case("network") {
        let Some(text) = network::text(view, cx, &["wireguard"], out)? else {
            return Ok(());
        };
        let tunnels = if manager {
            network_manager(text)
        } else {
            openwrt(text, out)
        };
        for tunnel in &tunnels {
            emit(tunnel, &rel, &name, false, out);
        }
        return Ok(());
    }
    let Some(data) = view.full(cx.limits.max_file_bytes)? else {
        return Ok(());
    };
    // The text may hold private keys: this copy is wiped when dropped.
    let text = crate::parse::text(data);
    if !network::mentions(
        &text,
        &[
            "interface]",
            "interface ]",
            "[interface",
            "peer]",
            "peer ]",
            "[peer",
            "[wireguard",
        ],
    ) {
        return Ok(());
    }
    if text.lines().any(|line| of_systemd(line.trim())) {
        if let Some(text) = network::text(view, cx, &["[wireguard"], out)? {
            emit(&systemd(text), &rel, &name, false, out);
        }
        return Ok(());
    }
    let (lines, cut) = conftext::lines(&text, cx.limits);
    let tunnel = wg(&lines);
    // The lines hold the keys as text: wipe them before they are dropped.
    for mut line in lines {
        line.value.zeroize();
        line.raw.zeroize();
    }
    if !emit(&tunnel, &rel, &name, cut, out) {
        // Asked of the text as a whole: no copy is made of a line with a key.
        out.partly_read |= cut && (text.contains("PublicKey") || text.contains("PrivateKey"));
        return Ok(());
    }
    out.partly_read |= cut;
    Ok(())
}

/// The files of `wg` and `wg-quick`. Everything behind a `#` is a comment, and
/// blanks and the case of the letters do not count (`config.c` of the tools).
fn wg(lines: &[conftext::Line]) -> Tunnel {
    let mut tunnel = Tunnel::default();
    let mut section = String::new();
    let mut own_private: Option<Key> = None;
    for line in lines {
        let raw = line.raw.split('#').next().unwrap_or_default().trim_end();
        if raw.starts_with('[') && raw.ends_with(']') {
            section = raw.to_ascii_lowercase();
            section.retain(|sign| !sign.is_whitespace());
            tunnel.private.extend(own_private.take());
            if section == "[peer]" {
                tunnel.peers.push(Peer::default());
            }
            continue;
        }
        if line.sep != Sep::Assign {
            continue;
        }
        let key = line.key_lower();
        // Settings that only WireGuard knows (wg(8)).
        tunnel.known |= matches!(
            key.as_str(),
            "allowedips" | "listenport" | "endpoint" | "persistentkeepalive"
        );
        let value = line.value.split('#').next().unwrap_or_default();
        let symbol = format!("{} {}", section, line.key);
        let peer = tunnel.peers.last_mut().filter(|_| section == "[peer]");
        match (section.as_str(), key.as_str(), peer) {
            ("[interface]", "privatekey", _) => {
                own_private = Some(Key::secret(line.number, symbol, value));
            }
            (_, "publickey", Some(peer)) => {
                peer.public = Some(Key::public(line.number, symbol, value));
            }
            (_, "presharedkey", Some(peer)) => {
                peer.preshared = Some(Key::secret(line.number, symbol, value));
            }
            _ => continue,
        }
        // A key of zeros has the form of one, and nothing else has it.
        tunnel.known |= key_bytes(value).is_some();
    }
    tunnel.private.extend(own_private);
    tunnel
}

/// A profile of NetworkManager: `private-key` in `[wireguard]`, and a section
/// `[wireguard-peer.KEY]` for each peer, named by its public key.
///
/// The key in `preshared-key` is used only with a line `preshared-key-flags`
/// without the flag 4, "not required": that flag is the default, and with it
/// the program sets no key (`link_config()` in `nm-device-wireguard.c`).
fn network_manager(text: &str) -> Vec<Tunnel> {
    let mut tunnel = Tunnel::default();
    let mut peers: BTreeMap<&str, Peer> = BTreeMap::new();
    let mut order: Vec<&str> = Vec::new();
    let mut section = "";
    for (number, raw) in (1u32..).zip(text.lines()) {
        let body = raw.trim();
        if body.starts_with('#') {
            continue;
        }
        if let Some(name) = body.strip_prefix('[').and_then(|b| b.strip_suffix(']')) {
            section = name;
            if name == "wireguard" && !tunnel.known {
                tunnel.known = true;
                tunnel.line = number;
            }
            if let Some(key) = name.strip_prefix("wireguard-peer.") {
                // Two sections of one name are one.
                peers.entry(key).or_insert_with(|| {
                    order.push(key);
                    let symbol = "[wireguard-peer]".to_string();
                    Peer {
                        public: Some(Key::public(number, symbol, key)),
                        mixing: Mixing::Unused,
                        ..Peer::default()
                    }
                });
            }
            continue;
        }
        let Some((key, value)) = body.split_once('=') else {
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        if section == "wireguard" && key == "private-key" {
            let symbol = "[wireguard] private-key".to_string();
            tunnel.private = vec![Key::secret(number, symbol, value)];
        }
        let peer = section
            .strip_prefix("wireguard-peer.")
            .and_then(|name| peers.get_mut(name));
        let Some(peer) = peer else {
            continue;
        };
        match key {
            "preshared-key" => {
                let symbol = "[wireguard-peer] preshared-key".to_string();
                peer.preshared = Some(Key::secret(number, symbol, value));
            }
            "preshared-key-flags" => {
                peer.mixing = match value.parse::<u8>() {
                    Ok(0) => Mixing::FromFile,
                    // 1: kept by an agent, 2: asked for each time
                    Ok(1..=3) => Mixing::FromElsewhere,
                    _ => Mixing::Unused,
                };
            }
            _ => {}
        }
    }
    tunnel.peers = order.iter().filter_map(|key| peers.remove(key)).collect();
    if tunnel.known {
        vec![tunnel]
    } else {
        Vec::new()
    }
}

/// Whether a line begins a section that only systemd has.
fn of_systemd(line: &str) -> bool {
    matches!(line, "[WireGuard]" | "[WireGuardPeer]")
}

/// A `.netdev` file of systemd, or a part of one in a folder `.netdev.d`:
/// `[WireGuard]`, and a section `[WireGuardPeer]` for each peer
/// (systemd.netdev(5)).
///
/// A value that is no key is passed over, and an empty one takes the key away.
/// The file in `PresharedKeyFile` goes before the key that stands here
/// (`wireguard.c` of systemd).
fn systemd(text: &str) -> Tunnel {
    let mut tunnel = Tunnel {
        known: true,
        ..Tunnel::default()
    };
    let mut section = "";
    for (number, raw) in (1u32..).zip(text.lines()) {
        let line = raw.trim();
        if line.starts_with(['#', ';']) {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line;
            if of_systemd(line) && tunnel.line == 0 {
                tunnel.line = number;
            }
            if line == "[WireGuardPeer]" {
                tunnel.peers.push(Peer {
                    // One without a public key counts as a place for it.
                    public: Some(Key::public(number, line.to_string(), "")),
                    ..Peer::default()
                });
            }
            continue;
        }
        let Some((name, value)) = line.split_once('=') else {
            continue;
        };
        let (name, value) = (name.trim(), value.trim());
        let symbol = || format!("{section} {name}");
        // Behind an `@` stands the name of a credential.
        let elsewhere = value.starts_with('@');
        let counts = value.is_empty() || elsewhere || key_bytes(value).is_some();
        let peer = tunnel.peers.last_mut();
        match (section, name, peer) {
            // Another kind of device does not read these sections, and a key
            // in them is a key in the clear all the same.
            ("[NetDev]", "Kind", _) => tunnel.off = value != "wireguard",
            ("[WireGuard]", "PrivateKey", _) if counts || tunnel.private.is_empty() => {
                tunnel.private = if value.is_empty() {
                    Vec::new()
                } else {
                    vec![Key::secret(number, symbol(), value)]
                };
            }
            ("[WireGuardPeer]", "PublicKey", Some(peer)) => {
                let empty = peer.public.as_ref().is_none_or(|key| key.bytes.is_none());
                if counts || empty {
                    peer.public = Some(Key::public(number, symbol(), value));
                }
            }
            ("[WireGuardPeer]", "PresharedKey", Some(peer)) => {
                if counts || peer.preshared.is_none() {
                    peer.preshared =
                        (!value.is_empty()).then(|| Key::secret(number, symbol(), value));
                    peer.by_name = elsewhere;
                }
            }
            ("[WireGuardPeer]", "PresharedKeyFile", Some(peer)) => {
                peer.mixing = if value.is_empty() {
                    Mixing::FromFile
                } else {
                    Mixing::FromElsewhere
                };
            }
            _ => {}
        }
    }
    for peer in &mut tunnel.peers {
        if peer.by_name {
            peer.mixing = Mixing::FromElsewhere;
        }
    }
    tunnel
}

/// The options of WireGuard in `/etc/config/network` of OpenWrt.
const OPTIONS: [&str; 5] = [
    "disabled",
    "preshared_key",
    "private_key",
    "proto",
    "public_key",
];

/// The file `/etc/config/network` of OpenWrt: `config interface 'wg0'` with
/// `option proto 'wireguard'`, and a section `config wireguard_wg0` for each
/// peer.
fn openwrt(text: &str, out: &mut Found) -> Vec<Tunnel> {
    let (mut sections, cut) = wifi::sections(text, &OPTIONS);
    out.partly_read |= cut && network::mentions(text, &["wireguard"]);
    let key = |section: &wifi::Section, option: &str, secret: bool| {
        let (line, value) = section.options.get(option)?;
        let symbol = format!("option {option}");
        Some(if secret {
            Key::secret(*line, symbol, value)
        } else {
            Key::public(*line, symbol, value)
        })
    };
    let mut peers: BTreeMap<&str, Vec<Peer>> = BTreeMap::new();
    for section in &sections {
        let Some(interface) = section.kind.strip_prefix("wireguard_") else {
            continue;
        };
        let peer = Peer {
            public: key(section, "public_key", false),
            preshared: key(section, "preshared_key", true),
            mixing: Mixing::FromFile,
            by_name: false,
            // `config_get_bool` of its shell knows more words than UCI.
            off: matches!(
                section.says("disabled"),
                "1" | "on" | "true" | "yes" | "enabled"
            ),
        };
        peers.entry(interface).or_default().push(peer);
    }
    let mut tunnels = Vec::new();
    for section in &sections {
        let proto = section.options.get("proto");
        let Some((line, _)) = proto.filter(|(_, word)| word == "wireguard") else {
            continue;
        };
        if section.kind != "interface" {
            continue;
        }
        tunnels.push(Tunnel {
            line: *line,
            private: key(section, "private_key", true).into_iter().collect(),
            peers: peers.remove(section.name.as_str()).unwrap_or_default(),
            known: true,
            off: section.is_off(),
        });
    }
    // The words of the file hold the keys: they are wiped.
    for (_, value) in sections.iter_mut().flat_map(|s| s.options.values_mut()) {
        value.zeroize();
    }
    tunnels
}

/// A pre-shared key as an entry.
fn emit_preshared(out: &mut Found, bytes: &[u8], occurrence: Occurrence) -> String {
    let mut material = MaterialAsset::new(MaterialType::SecretKey);
    material.format = Some("WireGuard".to_string());
    material.size_bits = Some(256);
    material.secured_by = Some(Protection {
        mechanism: "None".to_string(),
        algorithm: None,
    });
    let (place, mark) = keys::secret_ref(out, "secret-key", &occurrence, bytes);
    out.add(
        Asset::new(
            place,
            "256-bit secret key".to_string(),
            AssetKind::Material(Box::new(material)),
            Basis::Read,
            occurrence,
        )
        .holding_secret(mark)
        .with("kind", "secret-key")
        .with("protection", "none")
        .with("wireguard.role", "pre-shared key"),
    )
}

/// The keys of a tunnel and the tunnel itself. False when nothing in the file
/// is of WireGuard.
fn emit(tunnel: &Tunnel, rel: &str, name: &str, cut: bool, out: &mut Found) -> bool {
    let at = |key: &Key| {
        Occurrence::at(rel)
            .line(key.line)
            .symbol(key.symbol.clone())
    };
    // Every place for a key, whether one stands there or not.
    let of_peers = tunnel.peers.iter().filter(|peer| !peer.off);
    let of_peers = of_peers.flat_map(|peer| [peer.public.as_ref(), peer.preshared.as_ref()]);
    let places: Vec<&Key> = tunnel.private.iter().chain(of_peers.flatten()).collect();
    let open = places.iter().filter(|key| key.bytes.is_none()).count();
    let in_a_section = tunnel.line != 0;
    if open == places.len() && !(tunnel.known && (open > 0 || in_a_section)) {
        return false;
    }

    let mut references: Vec<(String, &str)> = Vec::new();
    let confidential = || ("key.usedForConfidentiality".to_string(), "true".to_string());
    for key in &tunnel.private {
        let Some(bytes) = &key.bytes else {
            continue;
        };
        let mut facts = keys::bare_facts(x25519(), Basis::Read);
        facts.notes.push(confidential());
        let reference = keys::emit_private_key(
            out,
            &facts,
            "WireGuard",
            KeyProtection::Clear,
            bytes,
            &at(key),
        );
        references.push((reference, "privateKey"));
    }
    let mut peers = 0usize;
    let mut preshared = 0usize;
    let mut left_out = cut;
    // Whether each peer mixes a key in. Two sections for one public key are
    // one peer, and only a section that names a pre-shared key changes it.
    let mut mixes: BTreeMap<(usize, &[u8]), bool> = BTreeMap::new();
    for (index, peer) in tunnel.peers.iter().enumerate() {
        if peers >= MAX_PEERS || preshared >= MAX_PEERS {
            left_out = true;
            out.partly_read = true;
            break;
        }
        let in_use = !peer.off && !tunnel.off;
        if let Some(key) = peer.public.as_ref().filter(|_| in_use) {
            if let Some(bytes) = &key.bytes {
                let mut facts = keys::raw_public_key(x25519(), "1.3.101.110", bytes);
                facts.notes.push(confidential());
                let reference = keys::emit_public_key(out, &facts, "WireGuard", &at(key));
                references.push((reference, "publicKey"));
                peers += 1;
            }
        }
        let own = peer
            .preshared
            .as_ref()
            .and_then(|key| Some((key, key.bytes.as_ref()?)));
        // A secret in the file is one, whether it is used or not.
        if let Some((key, bytes)) = own {
            let reference = emit_preshared(out, bytes, at(key));
            if in_use && peer.mixing == Mixing::FromFile {
                references.push((reference, "presharedKey"));
            }
        }
        let Some(public) = peer.public.as_ref().filter(|_| in_use) else {
            continue;
        };
        let mixed = match peer.mixing {
            Mixing::FromFile => own.is_some(),
            Mixing::FromElsewhere => true,
            Mixing::Unused => false,
        };
        preshared += usize::from(mixed);
        let who = match &public.bytes {
            Some(bytes) => (0, bytes.as_slice()),
            None => (index + 1, [].as_slice()),
        };
        let held = mixes.entry(who).or_insert(mixed);
        if peer.preshared.is_some() {
            *held = mixed;
        }
    }
    if tunnel.off {
        return true;
    }
    let first_line = match tunnel.line {
        0 => places.iter().map(|key| key.line).min().unwrap_or(1),
        line => line,
    };

    // The tunnel these keys are for, with the algorithms the protocol fixes.
    let occurrence = Occurrence::at(rel)
        .line(first_line)
        .symbol("WireGuard".to_string());
    let mut protocol = ProtocolAsset::new(ProtocolType::Other, None);
    let exchange = keys::emit_algorithm(out, &x25519(), Basis::Read, &occurrence, &[], None);
    let cipher = keys::emit_algorithm(
        out,
        &AlgorithmSpec::new(Family::ChaCha20).set("ChaCha20-Poly1305"),
        Basis::Read,
        &occurrence,
        &[],
        None,
    );
    let hash = keys::emit_algorithm(
        out,
        // The hash as the model knows it, with its size, so that it is
        // judged like the same hash found anywhere else.
        &crate::model::HashAlg::Blake2s256.spec(),
        Basis::Read,
        &occurrence,
        &[],
        None,
    );
    protocol
        .related
        .push(Related::new("keyExchange", &exchange));
    protocol.related.push(Related::new("encryption", &cipher));
    protocol.related.push(Related::new("hash", &hash));
    for (reference, role) in &references {
        let related = Related::new(role, reference);
        if !protocol.related.contains(&related) {
            protocol.related.push(related);
        }
    }
    let bom_ref = format!(
        "crypto/protocol/wireguard/{}",
        // Of several tunnels in one file each has an identifier of its own.
        keys::public_id(
            match tunnel.line {
                0 => format!("wireguard settings\0{rel}"),
                line => format!("wireguard settings\0{rel}\0{line}"),
            }
            .as_bytes()
        )
    );
    let mut asset = Asset::new(
        bom_ref.clone(),
        format!("WireGuard settings: {name}"),
        AssetKind::Protocol(Box::new(protocol)),
        Basis::Read,
        occurrence,
    )
    .with("kind", "protocol-settings")
    .with("protocol.name", "WireGuard")
    .with("wireguard.peers", peers.to_string())
    .with("wireguard.presharedKeys", preshared.to_string())
    .with(
        "protocol.algorithms.basis",
        "fixed by the WireGuard protocol, not chosen in the file",
    )
    .described(
        "A WireGuard tunnel. The protocol fixes its algorithms; the file holds the keys. A \
         pre-shared key, when every peer has one, is mixed into the key exchange.",
    );
    // With a pre-shared key for every peer, a recording of the tunnel is not
    // opened by breaking Curve25519 alone.
    if peers > 0 && !left_out && mixes.values().all(|mixed| *mixed) {
        asset = asset.with("protocol.presharedKeyMix", "true");
    }
    if open > 0 {
        asset = asset.with(
            "wireguard.withoutKey",
            format!("{open} (places for a key where no key stands, as in a template)"),
        );
    }
    out.add(asset);
    out.uses(&bom_ref, &exchange);
    out.uses(&bom_ref, &cipher);
    out.uses(&bom_ref, &hash);
    for (reference, _) in &references {
        out.uses(&bom_ref, reference);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::Limits;
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;

    fn scan(name: &str, text: &str) -> Found {
        let limits = Limits::default();
        let mut view = FileView::from_bytes(name, text.as_bytes().to_vec(), &limits);
        let cx = Ctx {
            limits: &limits,
            now_unix: 1_700_000_000,
        };
        let mut out = Found::new();
        read(&mut view, &cx, &mut out).unwrap();
        out
    }

    fn key(fill: u8) -> String {
        STANDARD.encode([fill; 32])
    }

    /// A template has no keys yet, and the algorithms are fixed all the same.
    #[test]
    fn a_key_in_a_line_that_is_too_long_is_said_to_be_left_out() {
        let long = "x".repeat(70_000);
        assert!(scan("wg0.conf", &format!("[Peer]\nPublicKey = {long}\n")).partly_read);
        assert!(!scan("wg0.conf", &format!("[Peer]\nwords = {long}\n")).partly_read);
    }

    #[test]
    fn a_template_without_keys_is_a_tunnel_with_known_algorithms() {
        let text = "[Interface]\nPrivateKey = <SERVER_KEY>\nListenPort = 51820\n\n[Peer]\nPublicKey = {{ peer_key }}\nAllowedIPs = 10.0.0.2/32\n";
        let found = scan("wg0.conf", text);
        let names: Vec<&str> = found.assets.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(names.len(), 4, "{names:?}");
        assert!(names.contains(&"ChaCha20-Poly1305"), "{names:?}");
        let settings = &found.assets[3];
        assert_eq!(settings.name, "WireGuard settings: wg0.conf");
        assert!(settings.properties["wireguard.withoutKey"].starts_with("2 "));
        assert_eq!(settings.properties["wireguard.peers"], "0");
        let shown = format!("{found:?}");
        assert!(!shown.contains("SERVER_KEY") && !shown.contains("peer_key"));
        assert!(rules(found).contains(&"quantum/harvest-now-decrypt-later"));
        // The same words of something else, and a file without any key line.
        for other in [
            "[Interface]\nPrivateKey = none\nColour = blue\n",
            "[Interface]\nListenPort = 51820\n",
        ] {
            assert!(scan("wg0.conf", other).is_empty(), "{other}");
        }
    }

    fn rules(found: Found) -> Vec<&'static str> {
        let mut inv = crate::model::Inventory::new(100);
        inv.absorb(found);
        inv.finish();
        crate::assess::assess(&mut inv);
        inv.findings.iter().map(|f| f.rule).collect()
    }

    fn config(preshared: bool) -> String {
        let mut text = format!(
            "[Interface]\nAddress = 10.0.0.1/24\nPrivateKey = {}\nListenPort = 51820\n\n[Peer]\nPublicKey = {}\nAllowedIPs = 10.0.0.2/32\n",
            key(0x11),
            key(0x22)
        );
        if preshared {
            text.push_str(&format!("PresharedKey = {}\n", key(0x33)));
        }
        text
    }

    #[test]
    fn keys_and_the_fixed_algorithms_are_reported() {
        let found = scan("wg0.conf", &config(false));
        let names: Vec<&str> = found.assets.iter().map(|a| a.name.as_str()).collect();
        assert!(names.contains(&"x25519 private key"));
        assert!(names.contains(&"x25519 public key"));
        assert!(names.contains(&"ChaCha20-Poly1305"));
        assert!(names.contains(&"BLAKE2s-256"));
        let tunnel = found
            .assets
            .iter()
            .find(|a| a.name == "WireGuard settings: wg0.conf")
            .unwrap();
        assert_eq!(tunnel.properties["wireguard.peers"], "1");
        assert_eq!(tunnel.properties["wireguard.presharedKeys"], "0");
        assert!(!tunnel.properties.contains_key("protocol.presharedKeyMix"));
        let private = found
            .assets
            .iter()
            .find(|a| a.name == "x25519 private key")
            .unwrap();
        assert_eq!(private.properties["protection"], "none");
        assert_eq!(private.occurrences[0].line, Some(3));
        // No key is in the result.
        let dump = format!("{:?}", found.assets);
        for fill in [0x11u8, 0x22, 0x33] {
            assert!(!dump.contains(&key(fill)));
        }
        let r = rules(found);
        assert!(r.contains(&"protection/unencrypted-private-key"));
        assert!(r.contains(&"quantum/harvest-now-decrypt-later"));
    }

    #[test]
    fn a_pre_shared_key_for_every_peer_changes_the_quantum_finding() {
        let found = scan("wg0.conf", &config(true));
        let tunnel = found
            .assets
            .iter()
            .find(|a| a.name.starts_with("WireGuard settings"))
            .unwrap();
        assert_eq!(tunnel.properties["protocol.presharedKeyMix"], "true");
        assert!(found.assets.iter().any(|a| a.name == "256-bit secret key"));
        let r = rules(found);
        assert!(r.contains(&"quantum/pre-shared-key"), "{r:?}");
        assert!(r.contains(&"protection/unencrypted-secret-key"));
    }

    #[test]
    fn peers_past_the_last_one_that_is_read_are_said() {
        let peers = |count: usize| {
            format!("[Interface]\nPrivateKey = {}\n", key(1))
                + &format!("[Peer]\nPublicKey = {}\n", key(2)).repeat(count)
        };
        let found = scan("wg0.conf", &peers(5_000));
        assert!(!found.partly_read);
        let tunnel = |found: &Found| {
            let name = "WireGuard settings: wg0.conf";
            let asset = found.assets.iter().find(|a| a.name == name).unwrap();
            asset.properties["wireguard.peers"].clone()
        };
        assert_eq!(tunnel(&found), "5000");
        let found = scan("wg0.conf", &peers(MAX_PEERS + 1));
        assert!(found.partly_read);
        assert_eq!(tunnel(&found), MAX_PEERS.to_string());
    }

    #[test]
    fn other_files_and_malformed_keys_give_nothing() {
        assert!(scan("a.ini", "[Interface]\nPrivateKey = short\n").is_empty());
        assert!(scan("a.ini", "[Other]\nPrivateKey = x\n").is_empty());
        assert!(scan("a.conf", &format!("PrivateKey = {}\n", key(1))).is_empty());
    }

    fn tunnels(found: &Found) -> Vec<&Asset> {
        let named = |a: &&Asset| a.name.starts_with("WireGuard settings: ");
        found.assets.iter().filter(named).collect()
    }

    /// The numbers of peers and of pre-shared keys, whether one is mixed into
    /// all of them, and the places without a key.
    fn says(found: &Found) -> [String; 4] {
        let tunnels = tunnels(found);
        assert_eq!(tunnels.len(), 1);
        [
            "wireguard.peers",
            "wireguard.presharedKeys",
            "protocol.presharedKeyMix",
            "wireguard.withoutKey",
        ]
        .map(|name| {
            let value = tunnels[0].properties.get(name);
            let first = value.and_then(|v| v.split(' ').next());
            first.unwrap_or("").to_string()
        })
    }

    fn lines_of(found: &Found, name: &str) -> Vec<u32> {
        let own = found.assets.iter().filter(|a| a.name == name);
        own.flat_map(|a| a.occurrences.iter().filter_map(|o| o.line))
            .collect()
    }

    #[test]
    fn every_peer_needs_a_pre_shared_key_of_its_own() {
        let [a, b, c, d] = [1, 2, 3, 4].map(key);
        let zero = key(0);
        for (text, expected) in [
            // The line twice in the second peer, and none in the first
            (
                format!("[Peer]\nPublicKey={a}\n[Peer]\nPublicKey={b}\nPresharedKey={c}\nPresharedKey={d}\n"),
                ["2", "1", "", ""],
            ),
            (
                format!("[Peer]\nPresharedKey={d}\nPublicKey={a}\n[Peer]\nPublicKey={b}\nPresharedKey={c}\n"),
                ["2", "2", "true", ""],
            ),
            // Zeros stand for no key, also where they replace one.
            (
                format!("[Peer]\nPublicKey={a}\nPresharedKey={zero}\n"),
                ["1", "0", "", "1"],
            ),
            (
                format!("[Peer]\nPublicKey={a}\nPresharedKey={c}\nPresharedKey={zero}\n"),
                ["1", "0", "", "1"],
            ),
            (
                format!("[Peer]\nPublicKey={a}\nPresharedKey={zero}\nPresharedKey={c}\n"),
                ["1", "1", "true", ""],
            ),
            // A second section for one peer without the line changes nothing.
            (
                format!("[Peer]\nPublicKey={a}\nPresharedKey={c}\n[Peer]\nPublicKey={a}\n"),
                ["2", "1", "true", ""],
            ),
            (
                format!("[Peer]\nPublicKey={a}\n#PresharedKey={c}\n"),
                ["1", "0", "", ""],
            ),
            // As `wg` reads it: any case, blanks, and a comment at once
            (
                format!("[ peer ]# office\npublickey\t=  {a}# x\nPRESHAREDKEY={c}#y\n"),
                ["1", "1", "true", ""],
            ),
        ] {
            let found = scan("wg0.conf", &text);
            assert_eq!(says(&found), expected, "{text}");
            let low = rules(found).contains(&"quantum/pre-shared-key");
            assert_eq!(low, expected[2] == "true", "{text}");
        }
        let text = format!("[Peer]\nPublicKey={b}\nPresharedKey={c}\nPresharedKey={d}\n");
        let found = scan("wg0.conf", &text);
        assert_eq!(lines_of(&found, "256-bit secret key"), [4]);
    }

    #[test]
    fn a_private_key_of_zeros_is_none() {
        let zero = key(0);
        let found = scan("wg0.conf", &format!("[Interface]\nPrivateKey = {zero}\n"));
        assert_eq!(says(&found), ["0", "0", "", "1"]);
        assert!(!rules(found).contains(&"protection/unencrypted-private-key"));
        // Of two lines the last one counts.
        for (first, last, lines) in [(1, 0, vec![]), (0, 1, vec![3]), (1, 2, vec![3])] {
            let text = format!(
                "[Interface]\nPrivateKey={}\nPrivateKey={}\n",
                key(first),
                key(last)
            );
            let found = scan("wg0.conf", &text);
            assert_eq!(lines_of(&found, "x25519 private key"), lines);
        }
    }

    #[test]
    fn a_profile_of_network_manager_is_a_tunnel() {
        let [a, b, c, d] = [1, 2, 3, 4].map(key);
        let head = format!("[connection]\ntype=wireguard\n\n[wireguard]\nprivate-key={a}\n\n");
        let peer = |key: &str, more: &str| format!("[wireguard-peer.{key}]\n{more}\n");
        for (peers, expected) in [
            (peer(&b, ""), ["1", "0", "", ""]),
            (
                peer(&b, &format!("preshared-key={c}\npreshared-key-flags=0")),
                ["1", "1", "true", ""],
            ),
            // Without the flags NetworkManager does not use the key.
            (peer(&b, &format!("preshared-key={c}")), ["1", "0", "", ""]),
            (
                peer(&b, &format!("preshared-key={c}\npreshared-key-flags=4")),
                ["1", "0", "", ""],
            ),
            // An agent keeps it.
            (peer(&b, "preshared-key-flags=1"), ["1", "1", "true", ""]),
            (peer(&b, "#preshared-key-flags=1"), ["1", "0", "", ""]),
            (
                peer(&b, &format!("preshared-key={c}\npreshared-key-flags=0")) + &peer(&d, ""),
                ["2", "1", "", ""],
            ),
            // Two sections of one name are one.
            (
                peer(&b, &format!("preshared-key={c}")) + &peer(&b, "preshared-key-flags=0"),
                ["1", "1", "true", ""],
            ),
        ] {
            let found = scan("office.nmconnection", &(head.clone() + &peers));
            assert_eq!(says(&found), expected, "{peers}");
            assert_eq!(lines_of(&found, "x25519 private key"), [5]);
            assert_eq!(tunnels(&found)[0].occurrences[0].line, Some(4));
            let dump = format!("{found:?}");
            assert!(![&a, &b, &c].iter().any(|key| dump.contains(*key)));
        }
        // A key that an agent keeps leaves a tunnel all the same.
        let found = scan("a.nmconnection", "[wireguard]\nprivate-key-flags=1\n");
        assert_eq!(says(&found), ["0", "0", "", ""]);
        for other in [
            format!("#[wireguard]\n#private-key={a}\n"),
            format!("[vpn]\nprivate-key={a}\n"),
            "[wifi]\nssid=x\n".to_string(),
        ] {
            assert!(scan("a.nmconnection", &other).is_empty(), "{other}");
        }
    }

    #[test]
    fn the_interfaces_of_openwrt_are_tunnels() {
        let [a, b, c, d] = [1, 2, 3, 4].map(key);
        let interface = |name: &str, more: &str| {
            format!("config interface '{name}'\n\toption proto 'wireguard'\n\toption private_key '{a}'\n{more}")
        };
        let peer = |of: &str, key: &str, more: &str| {
            format!("config wireguard_{of}\n\toption public_key '{key}'\n{more}")
        };
        let shared = format!("\toption preshared_key '{c}'\n");
        let off = "\toption disabled '1'\n";
        for (text, expected) in [
            (
                interface("wg0", "") + &peer("wg0", &b, ""),
                ["1", "0", "", ""],
            ),
            (
                peer("wg0", &b, &shared) + &interface("wg0", ""),
                ["1", "1", "true", ""],
            ),
            // A peer that is switched off, and one of another interface
            (
                interface("wg0", "") + &peer("wg0", &b, &shared) + &peer("wg0", &d, off),
                ["1", "1", "true", ""],
            ),
            (
                interface("wg0", "") + &peer("wg0", &b, &shared) + &peer("wg1", &d, ""),
                ["1", "1", "true", ""],
            ),
            // The last line counts.
            (
                interface("wg0", "") + &peer("wg0", &b, &shared) + "\toption preshared_key ''\n",
                ["1", "0", "", ""],
            ),
            (
                "config interface wg0\n option proto wireguard\n option private_key generate\n"
                    .to_string(),
                ["0", "0", "", "1"],
            ),
        ] {
            assert_eq!(says(&scan("etc/config/network", &text)), expected, "{text}");
        }
        // Each interface is a tunnel of its own.
        let two =
            interface("a", "") + &peer("a", &b, &shared) + &interface("b", "") + &peer("b", &d, "");
        let found = scan("network", &two);
        let mixed: Vec<bool> = tunnels(&found)
            .iter()
            .map(|a| a.properties.contains_key("protocol.presharedKeyMix"))
            .collect();
        assert_eq!(mixed, [true, false]);
        assert_ne!(tunnels(&found)[0].bom_ref, tunnels(&found)[1].bom_ref);
        // An interface that is switched off is no tunnel, and its key is a
        // key in the clear.
        let found = scan("network", &(interface("a", off) + &peer("a", &b, "")));
        assert!(tunnels(&found).is_empty());
        assert_eq!(lines_of(&found, "x25519 private key"), [3]);
        assert!(lines_of(&found, "x25519 public key").is_empty());
        // Cut off inside of a value, and files of another kind
        let cut = interface("a", "") + "config wireguard_a\n\toption public_key 'AA";
        assert!(scan("network", &cut).partly_read);
        for other in [
            "config interface 'lan'\n\toption proto 'static'\n".to_string(),
            interface("a", "")
                .replace("\t", "\t#")
                .replace("config", "#config"),
            "NETWORKING=yes\nHOSTNAME=a\n".to_string(),
        ] {
            assert!(scan("network", &other).is_empty(), "{other}");
        }
    }

    #[test]
    fn a_device_of_systemd_is_a_tunnel() {
        let [a, b, c, d] = [1, 2, 3, 4].map(key);
        let zero = key(0);
        let head = format!(
            "[NetDev]\nName=wg0\nKind=wireguard\n\n[WireGuard]\nPrivateKey={}\n",
            key(9)
        );
        let found = scan(
            "50-wg0.netdev",
            &format!("{head}\n[WireGuardPeer]\nPublicKey={a}\n"),
        );
        assert_eq!(says(&found), ["1", "0", "", ""]);
        assert_eq!(lines_of(&found, "WireGuard settings: 50-wg0.netdev"), [5]);
        assert_eq!(lines_of(&found, "x25519 private key"), [6]);
        assert_eq!(lines_of(&found, "x25519 public key"), [9]);
        assert!(!format!("{found:?}").contains(&key(9)));
        let r = rules(found);
        assert!(r.contains(&"protection/unencrypted-private-key"), "{r:?}");
        assert!(r.contains(&"quantum/harvest-now-decrypt-later"), "{r:?}");

        for (peers, expected) in [
            (
                format!("[WireGuardPeer]\nPublicKey={a}\n[WireGuardPeer]\nPublicKey={b}\nPresharedKey={c}\nPresharedKey={d}\n"),
                ["2", "1", "", ""],
            ),
            (
                format!("[WireGuardPeer]\nPresharedKey = {c}\nPublicKey = {a}\n"),
                ["1", "1", "true", ""],
            ),
            // A comment, an empty value and zeros give no key, and a value
            // that is none leaves the one before it.
            (
                format!("[WireGuardPeer]\nPublicKey={a}\n;PresharedKey={c}\n#PresharedKey={c}\n"),
                ["1", "0", "", ""],
            ),
            (
                format!("[WireGuardPeer]\nPublicKey={a}\nPresharedKey={c}\nPresharedKey=\n"),
                ["1", "0", "", ""],
            ),
            (
                format!("[WireGuardPeer]\nPublicKey={a}\nPresharedKey={zero}\n"),
                ["1", "0", "", "1"],
            ),
            (
                format!("[WireGuardPeer]\nPublicKey={a}\nPresharedKey={c}\nPresharedKey=short\n"),
                ["1", "1", "true", ""],
            ),
            // Kept in a file, or as a credential
            (
                format!("[WireGuardPeer]\nPublicKey={a}\nPresharedKeyFile=/etc/a.psk\n"),
                ["1", "1", "true", ""],
            ),
            (
                format!("[WireGuardPeer]\nPublicKey={a}\nPresharedKeyFile=/etc/a.psk\nPresharedKeyFile=\n"),
                ["1", "0", "", ""],
            ),
            (
                format!("[WireGuardPeer]\nPublicKey={a}\nPresharedKey=@wg.psk\n"),
                ["1", "1", "true", "1"],
            ),
            // Cut off inside of the key of the peer
            (
                format!("[WireGuardPeer]\nPublicKey={}", &a[..20]),
                ["0", "0", "", "1"],
            ),
        ] {
            let text = format!("{head}{peers}");
            assert_eq!(says(&scan("wg0.netdev", &text)), expected, "{peers}");
        }

        // The last private key counts, and one in a file is not here.
        let found = scan("wg0.netdev", &format!("{head}PrivateKey={b}\n"));
        assert_eq!(lines_of(&found, "x25519 private key"), [7]);
        let found = scan(
            "wg0.netdev",
            "[NetDev]\nKind=wireguard\n[WireGuard]\nPrivateKeyFile=/etc/a.key\n",
        );
        assert_eq!(says(&found), ["0", "0", "", ""]);
        assert!(lines_of(&found, "x25519 private key").is_empty());
        // A part in a folder `wg0.netdev.d`
        let found = scan(
            "wg0.netdev.d/a.conf",
            &format!("[WireGuard]\nPrivateKey={a}\n"),
        );
        assert_eq!(lines_of(&found, "x25519 private key"), [2]);
        // The device is of another kind: no tunnel, and a key in the clear
        let found = scan("a.netdev", &head.replace("Kind=wireguard", "Kind=dummy"));
        assert!(tunnels(&found).is_empty());
        assert_eq!(lines_of(&found, "x25519 private key"), [6]);
        for other in [
            "[NetDev]\nName=br0\nKind=bridge\n".to_string(),
            format!("#{}", head.replace('\n', "\n#")),
        ] {
            assert!(scan("a.netdev", &other).is_empty(), "{other}");
        }
    }
}
