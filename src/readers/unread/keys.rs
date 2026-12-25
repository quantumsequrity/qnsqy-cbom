//! Saved lists of keys in a form that the reader of such lists does not take:
//! `yaml`, `text` and `table` of `aws kms` (AWS CLI User Guide, "Setting the
//! output format"), and the table and the `yaml` of `gcloud kms keys list`.
//! The same lists in JSON are read. These are said to be not read, with the
//! first line that names the algorithm of a key.

use super::{sentence, words, MAX_PIECE};
use crate::readers::keylists::service_spec;

/// Words of such a list: one of them stands in each form.
const MARKS: [&str; 6] = [
    "KeyMetadata",
    "KEYMETADATA",
    "KeySpec",
    "arn:aws:kms:",
    "cryptoKeys/",
    "PROTECTION_LEVEL",
];

/// The endings that people give to what a command printed.
pub(super) fn may_be_one(ext: &str) -> bool {
    matches!(
        ext,
        "" | "txt" | "text" | "yaml" | "yml" | "out" | "tsv" | "table"
    )
}

/// The first line of a list of keys that names an algorithm as the services
/// write it: `RSA_2048`, `RSA_SIGN_PKCS1_2048_SHA256`, `SYMMETRIC_DEFAULT`.
pub(super) fn line_of(text: &str) -> Option<u64> {
    let start = text.trim_start();
    if start.starts_with(['{', '[', '<']) || !MARKS.iter().any(|mark| text.contains(mark)) {
        return None;
    }
    text.lines().zip(1..).find_map(|(line, number)| {
        let line = super::front(line, MAX_PIECE);
        // Each of these names has this sign in it, which is found quickly.
        let named = line.contains('_')
            && !sentence(line)
            && words(line).iter().any(|word| {
                word.text.contains('_')
                    && !word.text.contains(|c: char| c.is_ascii_lowercase())
                    && service_spec(word.text).is_some()
            });
        named.then_some(number)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Unread;
    use crate::readers::tests::scan;

    #[test]
    fn a_list_of_keys_in_another_form_is_said_to_be_not_read() {
        let table = "NAME      PURPOSE          ALGORITHM                   PROTECTION_LEVEL\n\
                     projects/p/locations/global/keyRings/r/cryptoKeys/k  ASYMMETRIC_SIGN  \
                     RSA_SIGN_PKCS1_2048_SHA256  SOFTWARE\n";
        for (name, text, line) in [
            (
                "key.yaml",
                "KeyMetadata:\n  KeyId: x\n  KeySpec: RSA_2048\n",
                3,
            ),
            (
                "key.txt",
                "KEYMETADATA\t1\tarn:aws:kms:us-east-1:1:key/x\tECC_NIST_P256\tSIGN_VERIFY\n",
                1,
            ),
            ("keys.txt", table, 2),
            (
                "key.txt",
                "|| KeyMetadata ||\n|  KeyId    |  x   |\n|  KeySpec  |  SYMMETRIC_DEFAULT  |\n",
                3,
            ),
        ] {
            let found = scan(name, text.as_bytes().to_vec());
            let Some(Unread::Names { line: at, .. }) = found.not_understood else {
                panic!("{name}: {:?}", found.not_understood);
            };
            assert_eq!(at, line, "{name}");
        }
    }

    #[test]
    fn a_text_about_such_a_list_is_none() {
        for text in [
            "KeySpec: the type of the key.\n",
            "RSA_2048 is the name of a kind of key.\n",
            "KeyMetadata: KEY_STATE\n",
            "With KeySpec you can say RSA_2048 or another kind of key.\n",
            "{\"KeyMetadata\": {\"KeySpec\": \"RSA_2048\"}}",
            "",
        ] {
            assert_eq!(line_of(text), None, "{text}");
        }
    }
}
