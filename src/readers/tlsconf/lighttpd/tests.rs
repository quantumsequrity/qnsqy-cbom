use crate::fsio::FileView;
use crate::limits::Limits;
use crate::model::{Asset, AssetKind};
use crate::readers::{Ctx, Found};

const KEY: &str = "ssl.openssl.ssl-conf-cmd";

fn scan(name: &str, text: &str) -> Found {
    let limits = Limits::default();
    let mut view = FileView::from_bytes(name, text.as_bytes().to_vec(), &limits);
    let cx = Ctx {
        limits: &limits,
        now_unix: 1_700_000_000,
    };
    let mut out = Found::new();
    super::super::read(&mut view, &cx, &mut out).unwrap();
    out
}

fn line_of(asset: &Asset) -> u32 {
    asset.occurrences.first().and_then(|o| o.line).unwrap_or(0)
}

/// The versions with the line of their entry, the algorithms with theirs, and
/// whether the file is said to be read in part.
fn told(text: &str) -> (Vec<String>, Vec<String>, bool) {
    let found = scan("lighttpd.conf", text);
    let (mut versions, mut algorithms) = (Vec::new(), Vec::new());
    for asset in &found.assets {
        match &asset.kind {
            AssetKind::Protocol(p) => {
                assert_eq!(asset.properties["tls.product"], "lighttpd");
                let version = p.version.as_deref().unwrap_or("not set");
                versions.push(format!("{version}@{}", line_of(asset)));
            }
            AssetKind::Algorithm(_) => {
                for place in &asset.occurrences {
                    algorithms.push(format!("{}@{}", asset.name, place.line.unwrap_or(0)));
                }
            }
            _ => {}
        }
    }
    versions.sort();
    algorithms.sort();
    algorithms.dedup();
    (versions, algorithms, found.partly_read)
}

fn versions(text: &str) -> Vec<String> {
    told(text).0
}

/// What the entry says about settings that do not count.
fn not_in_effect(text: &str) -> String {
    let found = scan("lighttpd.conf", text);
    let mut said: Vec<String> = found
        .assets
        .iter()
        .filter_map(|a| a.properties.get("tls.setting.notInEffect").cloned())
        .collect();
    said.dedup();
    said.join(" || ")
}

fn rules(text: &str) -> Vec<&'static str> {
    let mut inventory = crate::model::Inventory::default();
    inventory.absorb(scan("lighttpd.conf", text));
    inventory.finish();
    crate::assess::assess(&mut inventory);
    inventory.findings.iter().map(|f| f.rule).collect()
}

#[test]
fn a_list_reads_the_same_on_one_line_and_on_several() {
    let one =
        format!("{KEY} = (\"MinProtocol\" => \"TLSv1.1\", \"CipherString\" => \"DES-CBC3-SHA\")\n");
    let (found, algorithms, part) = told(&one);
    assert_eq!(found, ["1.1@1", "1.2@1", "1.3@1"]);
    assert!(
        algorithms.contains(&"3DES-168-CBC@1".to_string()),
        "{algorithms:?}"
    );
    assert!(!part);
    for (text, version, cipher) in [
        // The bracket alone on the first line.
        (
            format!("ssl.engine = \"enable\"\n{KEY} = (\n  \"MinProtocol\" => \"TLSv1.1\",\n  \"CipherString\" => \"DES-CBC3-SHA\"\n)\n"),
            3,
            4,
        ),
        // As the page of lighttpd writes it, with comments and a comma at
        // the end.
        (
            format!("{KEY} = (\"MinProtocol\" => \"TLSv1.1\", # not (1.0)\n\t# \"CipherString\" => \"RC4-SHA\",\n\t\"CipherString\" => \"DES-CBC3-SHA\", #)\n)\nserver.port = 443\n"),
            1,
            3,
        ),
        // Name and value apart, capital letters, no blanks, a text in two
        // parts, and Windows line ends.
        (
            "SSL.openssl.ssl-conf-cmd=(\"minprotocol\"\r\n=>\r\n\"TLSv1.1\",\"CIPHERSTRING\"=>\"DES-CBC3\"\r\n+\"-SHA\")\r\n".to_string(),
            1,
            3,
        ),
        // Two lists put together.
        (
            format!("{KEY} = (\"MinProtocol\" => \"TLSv1.1\") + (\n\"CipherString\" => \"DES-CBC3-SHA\")\n"),
            1,
            2,
        ),
    ] {
        let (found, algorithms, part) = told(&text);
        let want = ["1.1", "1.2", "1.3"].map(|v| format!("{v}@{version}"));
        assert_eq!(found, want, "{text}");
        assert!(algorithms.contains(&format!("3DES-168-CBC@{cipher}")), "{algorithms:?} {text}");
        assert!(!algorithms.iter().any(|a| a.starts_with("RC4")), "{text}");
        assert!(!part, "{text}");
    }
}

#[test]
fn the_findings_of_a_list_over_several_lines() {
    let one = format!("{KEY} = (\"MinProtocol\" => \"TLSv1.0\")\n");
    let more = format!("{KEY} = (\n\"MinProtocol\" => \"TLSv1.0\"\n)\n");
    assert_eq!(versions(&more), ["1.0@2", "1.1@2", "1.2@2", "1.3@2"]);
    let want = [
        "weak/protocol-version",
        "weak/protocol-version",
        "quantum/no-post-quantum-in-protocol-version",
        "quantum/no-post-quantum-in-protocol-version",
        "quantum/no-post-quantum-in-protocol-version",
        "review/key-exchange-by-default",
    ];
    assert_eq!(rules(&one), want);
    assert_eq!(rules(&more), want);
}

#[test]
fn a_hash_and_a_bracket_in_quotes_belong_to_the_value() {
    let (found, algorithms, part) = told(&format!(
        "{KEY} = (\n\"Options\" => \"a ) # b\", \"MinProtocol\" => \"TLSv1.2\",\n\"Groups\" => \"X25519\")\n"
    ));
    assert_eq!(found, ["1.2@2", "1.3@2"]);
    assert_eq!(algorithms, ["x25519@3"]);
    assert!(!part);
}

#[test]
fn what_is_commented_out_is_not_in_use() {
    let text =
        format!("ssl.engine = \"enable\"\n#{KEY} = (\n#  \"MinProtocol\" => \"TLSv1.0\"\n#)\n");
    assert_eq!(told(&text), (vec![], vec![], false));
    // One pair of it.
    let text = format!(
        "{KEY} = (\n# \"MinProtocol\" => \"TLSv1.0\",\n\"MinProtocol\" => \"TLSv1.3\"\n)\n"
    );
    assert_eq!(told(&text), (vec!["1.3@3".to_string()], vec![], false));
}

#[test]
fn a_second_list_with_a_colon_replaces_the_first() {
    let text = format!(
        "{KEY} = (\"MinProtocol\" => \"TLSv1.2\", \"Groups\" => \"X448\")\n{KEY} := (\n\"MinProtocol\" => \"TLSv1.1\")\n"
    );
    assert_eq!(
        told(&text),
        (
            vec!["1.1@1".into(), "1.2@1".into(), "1.3@1".into()],
            vec![],
            false
        )
    );
    assert_eq!(
        not_in_effect(&text),
        format!("line 1 ({KEY}): line 3 replaces it with \":=\"")
    );
    // Alone it sets the list.
    assert_eq!(
        versions(&format!("{KEY} := (\"MinProtocol\" => \"TLSv1.3\")\n")),
        ["1.3@1"]
    );
    // An empty list takes everything back.
    let text = format!("{KEY} = (\"MinProtocol\" => \"TLSv1.0\")\n{KEY} := ()\n");
    assert_eq!(versions(&text), ["not set@1"]);
}

#[test]
fn a_list_with_a_plus_is_added() {
    assert_eq!(
        versions(&format!("{KEY} += (\"MinProtocol\" => \"TLSv1.2\")\n")),
        ["1.2@1", "1.3@1"]
    );
    let text = format!(
        "{KEY} = (\"MinProtocol\" => \"TLSv1.3\")\n{KEY} += (\n\"Groups\" => \"X25519\",\n)\n"
    );
    assert_eq!(
        told(&text),
        (vec!["1.3@1".into()], vec!["x25519@3".into()], false)
    );
    assert_eq!(not_in_effect(&text), "");
}

#[test]
fn a_block_adds_to_the_list_around_it_and_sets_its_own_with_an_equal_sign() {
    let block = |operator: &str| {
        format!(
            "{KEY} = (\"MinProtocol\" => \"TLSv1.3\")\n$SERVER[\"socket\"] == \":443\" {{\n  {KEY} {operator} (\"Groups\" => \"X25519\")\n}}\n"
        )
    };
    assert_eq!(versions(&block("+=")), ["1.3@1", "1.3@3"]);
    assert_eq!(versions(&block("=")), ["1.3@1", "not set@3"]);
    assert_eq!(versions(&block(":=")), ["1.3@1", "not set@3"]);
    // From `global { }` too, and not from a block beside it.
    let text = format!(
        "global {{\n{KEY} = (\"MinProtocol\" => \"TLSv1.3\")\n}}\n$SERVER[\"socket\"] == \":1\" {{\n{KEY} = (\"MaxProtocol\" => \"TLSv1.2\", \"MinProtocol\" => \"TLSv1.2\")\n}}\n$SERVER[\"socket\"] == \":2\" {{\n{KEY} += (\"Groups\" => \"X25519\")\n}}\n"
    );
    assert_eq!(versions(&text), ["1.2@5", "1.3@2", "1.3@8"]);
}

/// A list is taken over from a block far outside. With more blocks around than
/// are looked at, the file is said to be read in part.
#[test]
fn a_list_far_outside_is_taken_over_or_said_not_to_be_read() {
    let nested = |outer: &str, depth: usize| {
        format!(
            "{outer}{}{KEY} += (\"Groups\" => \"X25519\")\n{}",
            "$HTTP[\"host\"] == \"a\" {\n".repeat(depth),
            "}\n".repeat(depth)
        )
    };
    let outer = format!("{KEY} = (\"MinProtocol\" => \"TLSv1.3\")\n");
    for depth in [1, 20, 199] {
        let (versions, _, in_part) = told(&nested(&outer, depth));
        let inner = format!("1.3@{}", depth + 2);
        assert_eq!(versions, ["1.3@1", inner.as_str()], "{depth}");
        assert!(!in_part, "{depth}");
    }
    let (versions, _, in_part) = told(&nested(&outer, 500));
    assert_eq!(versions, ["1.3@1", "not set@502"]);
    assert!(in_part);
    // Without a list outside there is none to miss.
    let (versions, _, in_part) = told(&nested("", 500));
    assert_eq!(versions, ["not set@501"]);
    assert!(!in_part);
}

#[test]
fn what_lighttpd_refuses_is_said() {
    let text =
        format!("{KEY} = (\"MinProtocol\" => \"TLSv1.2\",\n\"minprotocol\" => \"TLSv1.3\")\n");
    assert_eq!(versions(&text), ["1.3@1"]);
    assert_eq!(
        not_in_effect(&text),
        "line 2 (minprotocol): line 1 gives it another value, and lighttpd does not start when a \
         list names a command twice"
    );
    let text =
        format!("{KEY} = (\"MinProtocol\" => \"TLSv1.3\")\n{KEY} = (\"Groups\" => \"X25519\")\n");
    assert_eq!(versions(&text), ["1.3@1"]);
    assert_eq!(
        not_in_effect(&text),
        format!("line 2 ({KEY}): line 1 sets it already, and lighttpd does not start when it is set twice with \"=\"")
    );
    // The same value once more is passed over.
    let text = format!(
        "{KEY} = (\"MinProtocol\" => \"TLSv1.3\")\n{KEY} += (\"MinProtocol\" => \"TLSv1.3\")\n"
    );
    assert_eq!(
        (versions(&text), not_in_effect(&text)),
        (vec!["1.3@1".into()], String::new())
    );
}

#[test]
fn the_last_of_curves_and_groups_counts() {
    let text = format!("{KEY} = (\"MinProtocol\" => \"TLSv1.3\", \"Curves\" => \"X448\",\n\"Groups\" => \"X25519\")\n");
    assert_eq!(
        told(&text),
        (vec!["1.3@1".into()], vec!["x25519@2".into()], false)
    );
    assert_eq!(
        not_in_effect(&text),
        "line 1 (Curves): line 2 sets the groups again as Groups, and the last one counts"
    );
}

#[test]
fn a_list_without_its_end_is_said_and_swallows_nothing() {
    for (text, want) in [
        (
            format!("{KEY} = (\n\"MinProtocol\" => \"TLSv1.3\"\n"),
            vec!["1.3@2"],
        ),
        (
            format!("{KEY} = (\n\"MinProtocol\" => \"TLSv1.3\",\n\"MaxPro"),
            vec!["1.3@2"],
        ),
        (format!("{KEY} = (\n"), vec![]),
        // Settings behind it are read.
        (
            format!("{KEY} = (\n\"MinProtocol\" => \"TLSv1.3\"\nssl.use-sslv3 = \"enable\"\n"),
            vec!["1.3@2", "3.0@2"],
        ),
        // A value that is a variable is not known.
        (
            format!("{KEY} = (\"MinProtocol\" => \"TLSv1.3\", \"CipherString\" => var.list)\n"),
            vec!["1.3@1"],
        ),
    ] {
        let (found, _, part) = told(&text);
        assert_eq!(found, want, "{text}");
        assert!(part, "{text}");
    }
}

#[test]
fn the_other_settings_can_be_replaced_too() {
    let text = "ssl.cipher-list = \"DES-CBC3-SHA\"\nssl.cipher-list := \"AES256-SHA\"\nssl.use-sslv3 = \"enable\"\nssl.use-sslv3 := \"disable\"\n";
    let (found, algorithms, part) = told(text);
    assert_eq!(found, ["not set@1"]);
    assert!(
        !algorithms.iter().any(|a| a.ends_with("@1")),
        "{algorithms:?}"
    );
    assert!(
        algorithms.iter().any(|a| a.ends_with("@2")),
        "{algorithms:?}"
    );
    assert!(!part);
    let off = format!("ssl.engine = \"enable\"\nssl.engine := \"disable\"\n{KEY} = (\n\"MinProtocol\" => \"TLSv1.0\")\n");
    assert!(
        !versions(&off).iter().any(|v| v.starts_with("1.0")),
        "{off}"
    );
}

/// A version that is turned on leaves the others as they are. What it cannot
/// use is for one of them, and is not left out.
#[test]
fn what_the_added_version_cannot_use_has_an_entry_without_a_version() {
    let with = |setting: &str| told(&format!("ssl.use-sslv3 = \"enable\"\n{setting}\n"));
    let both = ["3.0@1", "not set@1"];
    let (found, algorithms, _) =
        with("ssl.cipher-list = \"ECDHE-RSA-AES256-GCM-SHA384:AES128-SHA\"");
    assert_eq!(found, both);
    assert!(
        algorithms.contains(&"AES-256-GCM@2".to_string()),
        "{algorithms:?}"
    );
    let groups = format!("{KEY} = (\"Groups\" => \"X25519MLKEM768:P-256\")");
    let (found, algorithms, _) = with(&groups);
    assert_eq!(found, both);
    assert!(
        algorithms.iter().any(|a| a.contains("MLKEM768")),
        "{algorithms:?}"
    );
    // SSL 3.0 can use all of it, so one entry says all.
    assert_eq!(with("ssl.cipher-list = \"AES128-SHA\"").0, ["3.0@1"]);
    assert_eq!(with("").0, ["3.0@1"]);
    // Of what a file lists from a lowest version on, nothing is open.
    let least = format!("{KEY} = (\"MinProtocol\" => \"TLSv1.3\")");
    assert_eq!(with(&least).0, ["1.3@1", "3.0@1"]);
}

/// `configparser_get_data_config` finds the block that a condition has already.
#[test]
fn two_blocks_with_one_condition_are_one_block() {
    let twice = |second: &str, operator: &str| {
        format!(
            "$SERVER[\"socket\"] == \":443\" {{\n{KEY} = (\"MinProtocol\" => \"TLSv1.2\")\n}}\n{second} {{ # more\n{KEY} {operator}\n}}\n"
        )
    };
    let same = "$SERVER[ \"socket\" ]==\":443\"";
    let replaced = twice(same, ":= (\"MinProtocol\" => \"TLSv1.3\")");
    assert_eq!(versions(&replaced), ["1.3@2"]);
    assert_eq!(
        not_in_effect(&replaced),
        format!("line 2 ({KEY}): line 5 replaces it with \":=\"")
    );
    let added = twice(same, "+= (\"Groups\" => \"X25519\")");
    assert_eq!(
        told(&added),
        (
            vec!["1.2@2".into(), "1.3@2".into()],
            vec!["x25519@5".into()],
            false
        )
    );
    // Another address, and the same one inside of another block.
    let other = "$SERVER[\"socket\"] == \": 443\"";
    let other = twice(other, ":= (\"MinProtocol\" => \"TLSv1.3\")");
    assert_eq!(versions(&other), ["1.2@2", "1.3@2", "1.3@5"]);
    let inner = format!(
        "$HTTP[\"host\"] == \"a\" {{\n{}}}\n",
        twice(same, ":= (\"MinProtocol\" => \"TLSv1.3\")").replacen(
            "}\n",
            "}\n}\n$HTTP[\"host\"] == \"b\" {\n",
            1
        )
    );
    assert_eq!(versions(&inner), ["1.2@3", "1.3@3", "1.3@8"]);
}

/// A block on one line and a variable for the list are legal, and not read.
#[test]
fn a_list_in_a_form_that_is_not_read_is_said() {
    let first = format!("{KEY} = (\"MinProtocol\" => \"TLSv1.3\")\n");
    for (more, part) in [
        (
            format!("$HTTP[\"host\"] == \"a\" {{ {KEY} := (\"MinProtocol\" => \"TLSv1.0\") }}\n"),
            true,
        ),
        (
            format!("$HTTP[\"host\"] == \"a\" {{ {KEY} := (\n\"MinProtocol\" => \"TLSv1.0\") }}\n"),
            true,
        ),
        (
            format!("ssl.engine = \"enable\" {KEY} := (\"MinProtocol\" => \"TLSv1.0\")\n"),
            true,
        ),
        (format!("{KEY} := var.tls\n"), true),
        (
            format!("{KEY} := {KEY} + (\"MaxProtocol\" => \"TLSv1.3\")\n"),
            true,
        ),
        (format!("# x = \"a\" {KEY} := var.tls\n"), false),
        (format!("var.a = \"{KEY} = x\"\n"), false),
        (format!("var.a = 1 # {KEY} = x\n"), false),
    ] {
        let (versions, _, said) = told(&format!("{first}{more}"));
        assert_eq!(
            (versions, said),
            (vec!["1.3@1".to_string()], part),
            "{more}"
        );
    }
}
