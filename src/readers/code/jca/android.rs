//! Android 15 (android-15.0.0_r1) KeyGenParameterSpec.Builder and KeyProperties.
//! A builder describes the key policy. Neither the alias nor its purpose
//! bits identify the key algorithm.
use super::*;
impl Code<'_> {
    /// The cipher that the file names for its keys, when it names one only: a
    /// key with a mode for blocks belongs to `KeyProperties.KEY_ALGORITHM_AES`
    /// or to its neighbour for Triple DES.
    fn cipher_of_android(&self) -> Option<Family> {
        let mut found = None;
        for at in 0..self.tokens.len() {
            let family = match self.word(at) {
                Some("KEY_ALGORITHM_AES") => Family::Aes,
                Some("KEY_ALGORITHM_3DES") => Family::TripleDes,
                Some(word) if word.starts_with("KEY_ALGORITHM_") => return None,
                _ => continue,
            };
            if found.is_some_and(|before| before != family) {
                return None;
            }
            found = Some(family);
        }
        found
    }

    pub(super) fn android_key(&mut self, at: usize) {
        if !self.is_word(at, "Builder")
            || self.own.contains("KeyGenParameterSpec")
            || self.own.contains("KeyProperties")
        {
            return;
        }
        let (p, start) = self.path(at);
        if !matches!(
            p.as_slice(),
            ["KeyGenParameterSpec", "Builder"]
                | [
                    "android",
                    "security",
                    "keystore",
                    "KeyGenParameterSpec",
                    "Builder"
                ]
        ) {
            return;
        }
        // Kotlin makes an object without a word for it.
        let made = self.before(start).is_some_and(|i| {
            self.is_word(i, "new")
                || self.is_word(i, "return")
                || (self.kind(i) == Some(Kind::Sign)
                    && matches!(self.text(i), "=" | "(" | "," | ":" | "{" | "}" | ";" | ">"))
        });
        if !made {
            return;
        }
        let Some(mut end) = self.closes(at + 1) else {
            return;
        };
        let mut size = None;
        let mut modes = Vec::new();
        let mut hashes = Vec::new();
        for _ in 0..24 {
            let dot = self.next(end + 1);
            if !self.is_sign(dot, ".") {
                break;
            }
            let method = self.next(dot + 1);
            let Some(close) = self.closes(method + 1) else {
                break;
            };
            end = close;
            let args = self.arguments(method);
            let dest = match self.word(method) {
                Some("setKeySize") => {
                    size = args.first().and_then(|p| match self.value(p.clone(), 0) {
                        Value::Number(n @ 1..=16384) => Some(n),
                        _ => None,
                    });
                    continue;
                }
                Some("setBlockModes") => &mut modes,
                Some("setDigests") => &mut hashes,
                Some("build") => break,
                Some(n) if n.starts_with("set") => continue,
                _ => break,
            };
            dest.clear();
            for p in args.into_iter().take(16) {
                if p.is_empty() {
                    continue;
                }
                let (path, from) = self.path(p.end - 1);
                if from == p.start
                    && matches!(
                        path.as_slice(),
                        ["KeyProperties", _]
                            | ["android", "security", "keystore", "KeyProperties", _]
                    )
                {
                    if let Some(&word) = path.last() {
                        dest.push((method, word));
                    }
                }
            }
        }
        let named = self.cipher_of_android();
        let key_of = |mode: &str| {
            let mut key = named.map(AlgorithmSpec::new).unwrap_or_else(|| {
                AlgorithmSpec::unknown(if mode.is_empty() {
                    "Android keystore key".to_string()
                } else {
                    format!("Android keystore key, {mode}")
                })
            });
            key.key_bits = size;
            key
        };
        if modes.is_empty() && size.is_some() {
            self.add(
                at,
                key_of(""),
                Some(Function::Keygen),
                "KeyGenParameterSpec.Builder".into(),
                false,
            );
        }
        for (i, constant) in modes {
            if let Some(value @ ("CBC" | "CTR" | "ECB" | "GCM")) =
                constant.strip_prefix("BLOCK_MODE_")
            {
                let Some(mode) = names::mode(value) else {
                    continue;
                };
                let key = key_of(value);
                self.add(
                    i,
                    key.mode(mode),
                    Some(Function::Keygen),
                    "KeyGenParameterSpec.Builder.setBlockModes".into(),
                    false,
                );
            }
        }
        for (i, constant) in hashes {
            if let Some(spec) = constant
                .strip_prefix("DIGEST_")
                .filter(|n| {
                    matches!(
                        *n,
                        "MD5" | "SHA1" | "SHA224" | "SHA256" | "SHA384" | "SHA512"
                    )
                })
                .and_then(names::parse)
                .filter(|s| s.class() == crate::model::Class::Hash)
            {
                self.add(
                    i,
                    spec,
                    Some(Function::Digest),
                    "KeyGenParameterSpec.Builder.setDigests".into(),
                    false,
                );
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::super::super::tests::{found, scanned, NOW};
    use crate::{model::Mode, scan::ScanOptions};
    /// The way in which nearly every app does it, in both languages.
    #[test]
    fn the_algorithm_that_the_file_names_goes_with_its_mode() {
        let kotlin = r#"import android.security.keystore.*
val maker = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
maker.init(KeyGenParameterSpec.Builder("a", KeyProperties.PURPOSE_ENCRYPT)
    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
    .setKeySize(256)
    .build())
"#;
        let all = found("A.kt", kotlin);
        assert!(all.contains(&"AES-256-GCM@4".to_string()), "{all:?}");
        assert!(!all.iter().any(|one| one.contains("keystore")), "{all:?}");
        // Two kinds of keys in one file: which one it is stays open.
        let two = format!("{kotlin}val b = KeyProperties.KEY_ALGORITHM_RSA\n");
        let all = found("A.kt", &two);
        assert!(
            all.iter()
                .any(|one| one.contains("keystore") && one.ends_with("@4")),
            "{all:?}"
        );
    }

    #[test]
    fn android_policy_does_not_supply_the_algorithm_of_the_key() {
        let input = r#"import android.security.keystore.*;
class A { void f() {
new KeyGenParameterSpec.Builder(alias, flags)
.setBlockModes(KeyProperties.BLOCK_MODE_ECB)
.setDigests(KeyProperties.DIGEST_MD5, KeyProperties.DIGEST_SHA256)
.setKeySize(1024).build();
} }"#;
        let inv = scanned(&[("A.java", input)], &ScanOptions::at(NOW));
        assert!(inv
            .assets()
            .filter_map(|a| a.spec())
            .any(|s| s.mode == Some(Mode::Ecb) && s.key_bits == Some(1024)));
        for n in ["MD5", "SHA-256"] {
            assert!(inv.assets().any(|a| a.name == n));
        }
        assert!(inv
            .assets()
            .all(|a| !a.name.contains("AES") && !a.name.contains("RSA")));
        assert!(found(
            "A.java",
            &input.replace("android.security.keystore", "other")
        )
        .is_empty());
        assert!(found(
            "A.java",
            "import android.security.keystore.*; new KeyGenParameterSpec.Builder(a,f).setDigests("
        )
        .is_empty());
    }
}
