//! More policies of Sequoia: every way to write a table, times with an offset,
//! a rule for a part beside the one for the whole, and what Sequoia refuses.

use super::*;
use crate::readers::network::scan;

fn names(found: &Found) -> Vec<String> {
    let named = found.assets.iter().filter(|a| a.spec().is_some());
    named.map(|a| a.name.clone()).collect()
}

/// What the entry for the policy says under a name.
fn says<'a>(found: &'a Found, name: &str) -> Option<&'a str> {
    let policy = found.assets.last()?;
    policy.properties.get(name).map(String::as_str)
}

/// `scan` looks at a file at 08:00:00 UTC on 15 January 2027.
#[test]
fn a_time_with_an_offset_is_compared_with_the_time_of_the_scan() {
    let found = scan(
        "sequoia.config",
        "[hash_algorithms]\n\
         sha224 = 2027-01-15T08:00:00Z\n\
         sha256 = 2027-01-15T21:30:00+14:00\n\
         sha384 = 2027-01-15T08:00:01Z # one second more\n\
         sha512 = \"2027-01-14T22:00:01-10:00\"\n\
         [asymmetric_algorithms]\n\
         rsa2048 = 2027-01-15 08:00:01z\n\
         rsa3072 = 2027-01-15\n\
         rsa4096 = 2027-01-16\n\
         [symmetric_algorithms]\n\
         aes128 = \"2027-01-16\"\n\
         aes256 = 2027-01-16T02:00:00+02:00\n",
    );
    assert_eq!(
        names(&found),
        ["RSA-2048", "RSA-4096", "SHA-384", "SHA-512", "AES-128", "AES-256"]
    );
    assert_eq!(
        says(&found, "openpgp.policy.rejected"),
        Some("RSA-3072, SHA-224, SHA-256")
    );
    assert_eq!(
        says(&found, "openpgp.policy.acceptedUntil"),
        Some(
            "RSA-2048 until 2027-01-15 08:00:01 UTC, RSA-4096 until 2027-01-16, \
             SHA-384 until 2027-01-15 08:00:01 UTC, SHA-512 until 2027-01-15 08:00:01 UTC, \
             AES-128 until 2027-01-16, AES-256 until 2027-01-16"
        )
    );
    assert_eq!(says(&found, "openpgp.policy.notRecognised"), None);
}

#[test]
fn a_policy_is_the_same_in_braces_with_dots_and_in_tables() {
    let plain = scan(
        "sequoia.config",
        "[hash_algorithms]\nmd5 = \"never\"\nsha1.collision_resistance = \"never\"\n\
         sha1.second_preimage_resistance = \"always\"\nsha512 = \"always\"\n\
         [symmetric_algorithms]\ncast5 = \"always\"\n",
    );
    assert_eq!(names(&plain), ["SHA-1", "SHA-512", "CAST5"]);
    for text in [
        "hash_algorithms = { md5 = \"never\", sha1 = { collision_resistance = \"never\", \
         second_preimage_resistance = \"always\" }, sha512 = 'always' }\n\
         symmetric_algorithms = { cast5 = \"always\" }\n",
        "hash_algorithms.md5 = \"never\"\nhash_algorithms.sha1.collision_resistance = \"never\"\n\
         hash_algorithms.sha1.second_preimage_resistance = \"always\"\n\
         hash_algorithms.sha512 = \"always\"\nsymmetric_algorithms.cast5 = \"always\"\n",
        "[ hash_algorithms ] # why\n\"md5\" = 'never'\n\
         sha1 = { second_preimage_resistance = \"always\", collision_resistance = \"never\" }\n\
         sha512.default_disposition = \"always\"\n\
         [\"symmetric_algorithms\"]\ncast5 = { default_disposition = \"always\" }\n",
        "[hash_algorithms.sha1]\ncollision_resistance = \"never\"\n\
         second_preimage_resistance = \"always\"\n[hash_algorithms]\nmd5 = \"never\"\n\
         sha512 = \"always\"\n[symmetric_algorithms.cast5]\ndefault_disposition = \"always\"\n",
    ] {
        let found = scan("sequoia.config", text);
        assert_eq!(names(&found), names(&plain), "{text}");
        let (Some(one), Some(other)) = (found.assets.last(), plain.assets.last()) else {
            panic!("{text}");
        };
        assert_eq!(one.properties, other.properties, "{text}");
        assert_eq!(one.occurrences[0].line, Some(1), "{text}");
        assert!(
            !found.partly_read && found.not_understood.is_none(),
            "{text}"
        );
    }
}

#[test]
fn a_part_follows_the_whole_and_a_document_needs_both_parts() {
    for (rules, rejected, not_for_documents) in [
        ("sha1 = \"always\"\n", None, None),
        ("sha1.collision_resistance = \"always\"\n", None, None),
        // The part counts, whatever the order.
        (
            "sha1.collision_resistance = \"never\"\nsha1.default_disposition = \"always\"\n",
            None,
            Some("SHA-1"),
        ),
        (
            "sha1.default_disposition = \"always\"\nsha1.collision_resistance = \"never\"\n",
            None,
            Some("SHA-1"),
        ),
        // What is not named is rejected with the section, or left to the
        // program.
        (
            "sha1.second_preimage_resistance = \"always\"\ndefault_disposition = \"never\"\n",
            None,
            Some("SHA-1"),
        ),
        (
            "sha1.collision_resistance = \"never\"\n",
            Some("SHA-1 for documents"),
            None,
        ),
        (
            "sha1.collision_resistance = \"always\"\ndefault_disposition = \"never\"\n",
            Some("SHA-1"),
            None,
        ),
        (
            "sha1.collision_resistance = \"always\"\nsha1.second_preimage_resistance = \"never\"\n",
            Some("SHA-1"),
            None,
        ),
    ] {
        let found = scan("sequoia.config", &format!("[hash_algorithms]\n{rules}"));
        assert_eq!(says(&found, "openpgp.policy.rejected"), rejected, "{rules}");
        assert_eq!(
            says(&found, "openpgp.policy.notForDocuments"),
            not_for_documents,
            "{rules}"
        );
        let everywhere = rejected.is_none() && not_for_documents.is_none();
        assert_eq!(
            says(&found, SHA1_SIGNATURES).is_some(),
            everywhere,
            "{rules}"
        );
        assert_eq!(names(&found).is_empty(), rejected.is_some(), "{rules}");
    }
    let found = scan(
        "sequoia.config",
        "[hash_algorithms]\nsha1.second_preimage_resistance = 2030-01-01\n\
         sha1.collision_resistance = 2028-01-01\nsha224.collision_resistance = 2030-01-01\n\
         sha224.second_preimage_resistance = 2028-01-01\n",
    );
    assert_eq!(
        says(&found, "openpgp.policy.acceptedUntil"),
        Some(
            "SHA-1 until 2030-01-01, SHA-1 for documents until 2028-01-01, \
             SHA-224 until 2028-01-01"
        )
    );
}

#[test]
fn what_sequoia_would_refuse_is_said_beside_what_was_read() {
    for text in [
        "sha1 = \"never\"\n",
        "sha1.collision_resistance = \"never\"\n",
        "default_disposition = \"always\"\n",
        "SHA512 = \"always\"\n",
        "md5 = 2030-01-01T00:00:00\n",
        "md5 = always\n",
        "md5 = [ \"always\" ]\n",
        "md5.strength = \"always\"\n",
        "[aead_algorithms]\nocb = \"always\"\n[hash_algorithms]\n",
        "[aead_algorithms]\ngcm = {}\ngcm.default_disposition = \"always\"\n",
        "sha512 = { collision_resistance = \"always\" }\nsha512.second_preimage_resistance = \"never\"\n",
        "[symmetric_algorithms]\naes128.collision_resistance = \"always\"\n",
        "[symetric_algorithms]\nidea = \"always\"\n",
    ] {
        let text = format!("[hash_algorithms]\nsha1 = \"always\"\n{text}");
        let found = scan("sequoia.config", &text);
        assert!(
            says(&found, "openpgp.policy.notRecognised").is_some(),
            "{text}"
        );
        assert!(!found.partly_read, "{text}");
    }
    // A table in braces takes no more names. They are listed all the same.
    let text = "hash_algorithms = { sha1 = \"always\" }\nhash_algorithms.sha512 = \"always\"\n";
    let found = scan("sequoia.config", text);
    assert_eq!(names(&found), ["SHA-1", "SHA-512"]);
    assert!(says(&found, "openpgp.policy.notRecognised").is_some());
    // The kinds of packets are no algorithms, and a name for a later
    // Sequoia sets nothing.
    let text = "[hash_algorithms]\nsha1 = \"always\"\nignore_invalid = \"sha4\"\n\
                [packets]\nsignature.v3 = 2017-01-01\n";
    let found = scan("sequoia.config", text);
    assert_eq!(says(&found, "openpgp.policy.notRecognised"), None);
}

#[test]
fn a_policy_that_breaks_off_is_said_to_be_read_in_part() {
    for text in [
        "[hash_algorithms]\nsha1 = \"always\"\nmd5 = \"alw",
        "[hash_algorithms]\nsha1 = \"always\"\nmd5 \"always\"\nsha512 = \"always\"\n",
        "[hash_algorithms]\nsha1 = \"always\"\n[symmetric_alg",
    ] {
        let found = scan("sequoia.config", text);
        assert_eq!(names(&found), ["SHA-1"], "{text}");
        assert!(found.partly_read, "{text}");
    }
    let found = scan(
        "sequoia.config",
        "# [hash_algorithms]\n# md5 = \"always\"\n",
    );
    assert!(found.assets.is_empty() && !found.partly_read);
    // A section that is no table is none of Sequoia, and that is said too.
    let found = scan("sequoia.config", "hash_algorithms = 1\n");
    assert!(found.assets.is_empty());
    assert!(found.partly_read || found.not_understood.is_some());
}

#[test]
fn a_time_needs_its_offset_and_a_sign_that_can_stand_before_it() {
    for value in [
        "2030-01-01T00:00Z",
        "2030-01-01X00:00:00Z",
        "2030-01-01T24:00:00Z",
        "2030-01-01T00:00:00+24:00",
    ] {
        assert_eq!(until(value), None, "{value}");
        assert_eq!(time_of(value), None, "{value}");
    }
    // A time that is behind the last year of this tool in UTC is still one.
    let found = scan(
        "sequoia.config",
        "[hash_algorithms]\nsha256 = 9999-12-31T23:59:59-10:00\n",
    );
    assert_eq!(names(&found), ["SHA-256"]);
    assert_eq!(
        says(&found, "openpgp.policy.acceptedUntil"),
        Some("SHA-256 until a time that is not shown")
    );
    // Sequoia takes one that ends in the year 10000 of UTC (`parse_time`).
    let last = "9999-12-31T23:59:59-10:00";
    assert_eq!(until(last), Some(Until::Day(253_402_336_799)));
}
