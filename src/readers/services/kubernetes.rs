//! How Kubernetes encrypts what it stores: `EncryptionConfiguration`, the
//! file that the API server takes with `--encryption-provider-config`.
//!
//! Each kind of data has a list of providers. The first one encrypts what is
//! written, and the others only read what was written before. What each of
//! them is, the page "Encrypting Confidential Data at Rest" of kubernetes.io
//! says ("Available providers", 22 December 2026). The names and the values
//! of the keys in the file are not looked at.

use super::{lines, Found, Setting};
use crate::model::{AlgorithmSpec, Family, Mode, ProtocolType};

const LABEL: &str = "Kubernetes stored data";
/// The most lists and providers of one file that are read.
const MOST: usize = 256;

/// What a provider does, in words.
fn words(provider: &str) -> Option<&'static str> {
    Some(match provider {
        "identity" => "none, the data is stored in the clear",
        "aescbc" => "AES-CBC",
        "aesgcm" => "AES-GCM",
        "secretbox" => "XSalsa20-Poly1305",
        "kms" => "a key service, whose algorithm the file does not name",
        _ => return None,
    })
}

/// The providers of one list, with their lines.
fn emit(line: u32, providers: &[(u32, &str)], rel: &str, out: &mut Found) {
    let mut s = Setting::new(LABEL, ProtocolType::Other, line);
    for (line, provider) in providers {
        let spec = match *provider {
            "aescbc" => AlgorithmSpec::new(Family::Aes).mode(Mode::Cbc),
            "aesgcm" => AlgorithmSpec::new(Family::Aes).mode(Mode::Gcm),
            "secretbox" => AlgorithmSpec::unknown("XSalsa20-Poly1305"),
            _ => continue,
        };
        s.algorithm(*line, "encryption", spec);
    }
    if providers.iter().any(|(_, name)| words(name).is_none()) || providers.is_empty() {
        s.unknown("algorithm.notRecognised");
    }
    let first = providers.first().and_then(|(_, name)| words(name));
    let mut text = first.unwrap_or("not known").to_string();
    let mut older: Vec<&str> = providers
        .iter()
        .skip(1)
        .filter_map(|(_, name)| words(name))
        .collect();
    older.dedup();
    if !older.is_empty() {
        text.push_str(&format!(" (older data is also read: {})", older.join("; ")));
    }
    s.note("encryption", text);
    s.emit(rel, out);
}

/// A list of providers whose end is not reached.
struct List<'a> {
    line: u32,
    /// How far its name is indented, and how far its items are
    by: usize,
    of_items: Option<usize>,
    /// The providers with their lines
    providers: Vec<(u32, &'a str)>,
}

/// Read one document of YAML. `offset` is the number of lines before it.
pub(super) fn read(data: &str, offset: u32, rel: &str, out: &mut Found) {
    let is_kind = |line: &str| {
        line.strip_prefix("kind:").is_some_and(|kind| {
            let kind = super::trim(kind.split('#').next().unwrap_or(kind));
            // The second one is the name of the first versions.
            matches!(kind, "EncryptionConfiguration" | "EncryptionConfig")
        })
    };
    if !lines(data).any(|(_, line)| is_kind(line)) {
        return;
    }
    let mut open: Option<List<'_>> = None;
    let mut lists = 0;
    for ((number, text), raw) in lines(data).zip(data.lines()) {
        if text.is_empty() || text.starts_with('#') {
            continue;
        }
        let number = offset.saturating_add(number);
        let indent = raw.len() - raw.trim_start().len();
        let item = text.strip_prefix("- ").map(str::trim_start);
        if let Some(list) = &mut open {
            let is_item = list.of_items.is_none_or(|by| by == indent) && indent >= list.by;
            if let Some(item) = item.filter(|_| is_item) {
                list.of_items = Some(indent);
                if list.providers.len() < MOST {
                    let name = item.split(':').next().unwrap_or("");
                    list.providers.push((number, super::trim(name)));
                } else {
                    out.partly_read = true;
                }
                continue;
            }
            if indent > list.of_items.unwrap_or(list.by) {
                continue;
            }
            emit(list.line, &list.providers, rel, out);
            open = None;
        }
        let name = item.unwrap_or(text);
        if let Some(rest) = name.strip_prefix("providers:") {
            lists += 1;
            if lists > MOST {
                out.partly_read = true;
                return;
            }
            let by = indent + text.len() - name.len();
            if rest.trim_start().is_empty() || rest.trim_start().starts_with('#') {
                open = Some(List {
                    line: number,
                    by,
                    of_items: None,
                    providers: Vec::new(),
                });
            } else {
                // A list in one line: said, and not taken apart.
                emit(number, &[], rel, out);
            }
        }
    }
    if let Some(list) = open {
        emit(list.line, &list.providers, rel, out);
    }
}

#[cfg(test)]
mod tests {
    use crate::model::Found;
    use crate::readers::tests::scan;

    fn read(text: &str) -> Found {
        let text = format!("apiVersion: apiserver.config.k8s.io/v1\n{text}");
        scan("enc/encryption.yaml", text.into_bytes())
    }

    /// The settings of a file, each with its line and what it says.
    fn settings(found: &Found) -> Vec<(u32, String)> {
        let list = found.assets.iter().filter(|a| a.name == super::LABEL);
        list.map(|a| {
            let line = a.occurrences[0].line.unwrap();
            (line, a.properties["encryption"].clone())
        })
        .collect()
    }

    const FILLER: &str = "AAAAAAAAAAAAAAAAAAAAAA==";

    #[test]
    fn the_first_provider_writes_and_the_others_read() {
        let text = format!(
            "kind: EncryptionConfiguration\nresources:\n  - resources:\n      - secrets\n    \
             providers:\n      # A comment\n      - aescbc:\n          keys:\n            - \
             name: key1\n              secret: {FILLER}\n      - secretbox:\n          keys: []\n      \
             - identity: {{}} # reads older data\n  - resources:\n      - events\n    providers:\n\
             \x20     - identity: {{}}\n"
        );
        let found = read(&text);
        assert_eq!(
            settings(&found),
            [
                (
                    6,
                    "AES-CBC (older data is also read: XSalsa20-Poly1305; none, the data is \
                     stored in the clear)"
                        .to_string()
                ),
                (17, "none, the data is stored in the clear".to_string()),
            ]
        );
        // On the second one this tool has no judgement.
        for name in ["AES-CBC", "Unknown (XSalsa20-Poly1305)"] {
            assert!(found.assets.iter().any(|a| a.name == name), "{name}");
        }
        // Neither the key nor its name reaches the result.
        let all = format!("{:?}", found.assets);
        assert!(!all.contains(FILLER) && !all.contains("key1"));
    }

    #[test]
    fn lists_as_far_left_as_their_name_and_the_other_kinds_are_read() {
        let found = read(
            "kind: EncryptionConfig\nresources:\n- resources: [secrets]\n  providers:\n  - kms:\n      \
             apiVersion: v2\n      name: a\n  - aesgcm:\n      keys: []\n",
        );
        let kms = "a key service, whose algorithm the file does not name";
        let expected = format!("{kms} (older data is also read: AES-GCM)");
        assert_eq!(settings(&found), [(5, expected)]);
    }

    #[test]
    fn what_is_not_known_is_said_and_other_files_are_none() {
        for providers in ["providers: [{aescbc: {}}]\n", "providers:\n  - other: {}\n"] {
            let found = read(&format!(
                "kind: EncryptionConfiguration\nresources:\n- resources: [a]\n  {providers}"
            ));
            let asset = found
                .assets
                .iter()
                .find(|a| a.name == super::LABEL)
                .unwrap();
            assert!(
                asset.properties.contains_key("algorithm.notRecognised"),
                "{providers}"
            );
        }
        for other in [
            "kind: ConfigMap\ndata:\n  providers:\n  - aescbc:\n",
            "kind: EncryptionConfiguration\nresources: []\n",
        ] {
            assert_eq!(settings(&read(other)), [], "{other}");
        }
    }

    #[test]
    fn a_long_file_is_read_in_a_short_time() {
        let start = crate::worktime::used();
        let text =
            "kind: EncryptionConfiguration\n".to_string() + &"  providers:\n".repeat(150_000);
        let found = read(&text);
        assert!(found.partly_read);
        assert!((crate::worktime::used() - start).as_secs() < 10);
    }
}
