use super::super::{properties, properties_with_lists};
use super::PRODUCT;
use crate::model::Family;
use crate::readers::network::{at, scan};

/// What the entries of a file say, in the order of their lines.
fn told(name: &str, text: &str) -> Vec<String> {
    let found = scan(name, text);
    let mut all = Vec::new();
    for asset in &found.assets {
        if asset.properties.get("tls.product").map(String::as_str) != Some(PRODUCT) {
            continue;
        }
        let line = asset.occurrences[0].line.unwrap();
        let mut parts = Vec::new();
        for (key, word) in [
            ("tls.versions", ""),
            ("tls.cipherList", "ciphers "),
            ("tls.switchedOff", "off by "),
            ("tls.context", "in "),
            ("tls.setting.notInEffect", "without "),
            ("tls.switch.notSet", "switch: "),
        ] {
            if let Some(value) = asset.properties.get(key) {
                parts.push(format!("{word}{value}"));
            }
        }
        for (key, word) in [
            ("tls.versions.notRecognised", "not recognised"),
            ("protocol.weakVersion", "weak"),
            ("protocol.noEncryption", "no encryption"),
            ("tls.switchedOff.server", "this computer only"),
        ] {
            if asset.properties.contains_key(key) {
                parts.push(word.to_string());
            }
        }
        all.push((line, parts.join(" | ")));
    }
    all.sort();
    let all = all.into_iter();
    all.map(|(line, text)| format!("{line}: {text}")).collect()
}

const YAML: &str = "application.yml";
const PROPERTIES: &str = "application.properties";

/// "Working With Multi-Document Files" and "Activation Properties".
#[test]
fn each_document_of_yaml_is_judged_by_itself() {
    // TLS is off, and one profile switches it on with a list of its own.
    let text = "server:\n  ssl:\n    enabled: false\n    enabled-protocols: [TLSv1]\n---\nspring:\n  config:\n    activate:\n      on-profile: prod\nserver:\n  ssl:\n    enabled: true\n    enabled-protocols: [TLSv1.2]\n";
    assert_eq!(
        told(YAML, text),
        [
            "3: off by server.ssl.enabled is false, line 3 | in document, line 1 | without line 4: line 3 switches TLS off",
            "13: TLS 1.2 | ciphers left to the default | in document, line 5, only under the condition in line 9",
        ]
    );
    // The same without a list: the one above is in use with that profile.
    let text = "server:\n  ssl:\n    enabled: false\n    enabled-protocols: [TLSv1]\n---\nspring.config.activate.on-profile: prod\nserver.ssl.enabled: true\n";
    assert_eq!(
        told(YAML, text),
        [
            "3: off by server.ssl.enabled is false, line 3 | in document, line 1",
            "4: TLS 1.0 | ciphers left to the default | in document, line 1 | weak",
        ]
    );
    // TLS is on, and one profile switches it off.
    let text = "server:\n  ssl:\n    enabled: true\n    enabled-protocols: TLSv1,TLSv1.2\n    ciphers: TLS_RSA_WITH_RC4_128_SHA\n---\nspring:\n  config:\n    activate:\n      on-profile: dev\nserver:\n  ssl:\n    enabled: false\n";
    assert_eq!(
        told(YAML, text),
        [
            "4: TLS 1.0, TLS 1.2 | in document, line 1 | weak",
            "5: ciphers configured | in document, line 1",
            "13: off by server.ssl.enabled is false, line 13 | in document, line 6, only under the condition in line 10",
        ]
    );
    assert!(at(&scan(YAML, text), 5, Family::Rc4));
}

/// A later document counts for the whole program when no condition stands in
/// it.
#[test]
fn a_later_document_replaces_what_stands_above_it() {
    let text = "server.ssl.enabled-protocols: TLSv1\nserver.ssl.ciphers: TLS_RSA_WITH_RC4_128_SHA\n--- # the next one\nserver.ssl.enabled-protocols: TLSv1.3\n";
    assert_eq!(
        told(YAML, text),
        [
            "2: ciphers configured | in document, line 1",
            "4: TLS 1.3 | in document, line 3 | without line 1: line 4 sets it again, and the last one counts",
        ]
    );
    let on = "server.ssl.enabled=true\nserver.ssl.enabled-protocols=TLSv1.1\n";
    let off = "server.ssl.enabled=false\n";
    assert_eq!(
        told(PROPERTIES, &format!("{on}#---\n{off}")),
        ["4: off by server.ssl.enabled is false, line 4 | in document, line 3 | without line 2: line 4 switches TLS off | no encryption"]
    );
    assert_eq!(
        told(PROPERTIES, &format!("{off}!---\n{on}")),
        ["4: TLS 1.1 | ciphers left to the default | in document, line 2 | weak"]
    );
    // One profile switches TLS on, and a document below it switches it off
    // for all.
    let prod = "#---\nspring.config.activate.on-profile=prod\n";
    assert_eq!(
        told(PROPERTIES, &format!("{prod}{on}#---\n{off}")),
        ["6: off by server.ssl.enabled is false, line 6 | in document, line 5 | without line 4: line 6 switches TLS off | no encryption"]
    );
}

#[test]
fn each_document_of_properties_is_judged_by_itself() {
    for mark in ["#---", "!---", "#---  "] {
        let text = format!("server.ssl.enabled-protocols=TLSv1.1\nserver.ssl.enabled=true\n{mark}\nspring.config.activate.on-profile=dev\nserver.ssl.enabled=false\n");
        assert_eq!(
            told(PROPERTIES, &text),
            [
                "1: TLS 1.1 | ciphers left to the default | in document, line 1 | weak",
                "5: off by server.ssl.enabled is false, line 5 | in document, line 3, only under the condition in line 4",
            ],
            "{mark}"
        );
        // The other way round.
        let text = format!("server.ssl.enabled=false\n{mark}\nspring.config.activate.on-cloud-platform=kubernetes\nserver.ssl.enabled=true\nserver.ssl.enabled-protocols=TLSv1.1\n");
        assert_eq!(
            told(PROPERTIES, &text),
            [
                "1: off by server.ssl.enabled is false, line 1 | in document, line 1",
                "5: TLS 1.1 | ciphers left to the default | in document, line 2, only under the condition in line 3 | weak",
            ],
            "{mark}"
        );
    }
    // None of these lines begins a document: `OriginTrackedPropertiesLoader`.
    for no_mark in [
        "# ---",
        "#----",
        " #---",
        "#--- old",
        "# old\n#---",
        "#---\n# old",
        "server.port=1\\\n#---",
    ] {
        let text = format!("server.ssl.enabled=true\nserver.ssl.enabled-protocols=TLSv1.1\n{no_mark}\nserver.ssl.enabled=false\n");
        let line = text.lines().count();
        assert_eq!(
            told(PROPERTIES, &text),
            [format!("{line}: off by server.ssl.enabled is false, line {line} | without line 2: line {line} switches TLS off | no encryption")],
            "{no_mark}"
        );
    }
    // A comment with the other sign, or a line between them, does no harm.
    for mark in ["! old\n#---", "# old\n\n#---", "#---\n\n#---"] {
        let text = format!("server.ssl.enabled=false\n{mark}\nspring.config.activate.on-profile=dev\nserver.ssl.enabled=true\n");
        assert_eq!(told(PROPERTIES, &text).len(), 1, "{mark}");
        assert!(
            told(PROPERTIES, &text)[0].contains("in document, line 1"),
            "{mark}"
        );
    }
}

#[test]
fn a_file_with_one_document_says_what_it_said() {
    assert_eq!(
        told(YAML, "server:\n  ssl:\n    enabled-protocols:\n      - TLSv1.3\n      - TLSv1.1 # old\n    ciphers: TLS_RSA_WITH_3DES_EDE_CBC_SHA\n"),
        ["5: TLS 1.3, TLS 1.1 | weak", "6: ciphers configured"]
    );
    // Commented out, and switched on again further down.
    assert_eq!(
        told(PROPERTIES, "#server.ssl.enabled=false\n! server.ssl.enabled-protocols=TLSv1 \\\nserver.ssl.enabled=false\nserver.ssl.enabled-protocols=TLSv1.3\nserver.ssl.enabled=true\n"),
        ["4: TLS 1.3 | ciphers left to the default"]
    );
    // The name of the line stands there once.
    let text = "server.ssl.enabled=false\n";
    assert_eq!(
        told(PROPERTIES, text),
        ["1: off by server.ssl.enabled is false, line 1 | no encryption"]
    );
    let found = scan(PROPERTIES, text);
    assert_eq!(
        found.assets[0].properties["protocol.noEncryption"],
        "line 1 (server.ssl.enabled is false) switches TLS off, and nothing in this file switches it on"
    );
    // Only this computer reaches it, in one document and in every one.
    let here = "server.address=127.0.0.1\nserver.ssl.enabled=false\n";
    assert_eq!(
        told(PROPERTIES, here),
        ["2: off by server.ssl.enabled is false, line 2 | this computer only"]
    );
    let text =
        format!("{here}#---\nspring.config.activate.on-profile=prod\nserver.address=0.0.0.0\n");
    assert_eq!(
        told(PROPERTIES, &text),
        ["2: off by server.ssl.enabled is false, line 2 | in document, line 1 | no encryption"]
    );
}

/// `load` of `java.util.Properties`: "the key contains all of the characters
/// up to, but not including, the first unescaped '=', ':', or white space", and
/// a backslash at the end of a line joins it with the next one.
#[test]
fn a_properties_file_is_read_in_every_form() {
    for text in [
        "server.ssl.enabled-protocols=TLSv1.3,\\\n    TLSv1.1\n",
        "server.ssl.enabled-protocols = TLSv1.3,\\\r\n\tTLSv1.1\r\n",
        "server.ssl.enabled-protocols: TLSv1.3,TLSv1.1\n\n",
        "server.ssl.enabled-protocols TLSv1.3,TLSv1.1\n\n",
        "server.ssl.\\\n  enabledProtocols=TLSv1.3,TLSv1.1\n",
        "server.ssl.enabled_protocols[0]=TLSv1.3\nserver.ssl.enabled_protocols[1]=TLSv1.1\n",
        "server.ssl.enabled-protocols=TLSv1.3\\u002cTLSv1.1\n\n",
        "server.ssl.enabled-protocols=TLSv1.3\\,TLSv1.1\n\n",
    ] {
        let all = told(PROPERTIES, text);
        let line = if text.contains("[1]") { 2 } else { 1 };
        assert_eq!(
            all,
            [format!(
                "{line}: TLS 1.3, TLS 1.1 | ciphers left to the default | weak"
            )],
            "{text}"
        );
    }
    let text = "server.ssl.ciphers=TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,\\\n    TLS_RSA_WITH_RC4_128_SHA\nserver.ssl.enabled: false\n";
    assert_eq!(
        told(PROPERTIES, text),
        ["3: off by server.ssl.enabled is false, line 3 | without line 1: line 3 switches TLS off | no encryption"]
    );
    assert!(at(
        &scan(PROPERTIES, &text.replace("false", "true")),
        1,
        Family::Rc4
    ));
    // Two backslashes are one sign, and the next line is a setting.
    let text = "server.port=1\\\\\nserver.ssl.enabled-protocols=TLSv1.1\n";
    assert_eq!(
        told(PROPERTIES, text),
        ["2: TLS 1.1 | ciphers left to the default | weak"]
    );
    // The file ends behind the backslash.
    let text = "server.ssl.enabled-protocols=TLSv1.1,\\";
    assert_eq!(
        told(PROPERTIES, text),
        ["1: TLS 1.1 | ciphers left to the default | weak"]
    );
}

/// A `#` starts no comment behind a line that goes on: `load` of
/// `java.util.Properties` takes the sign into the value, and Tomcat passes
/// over the item that is no name (`getEnabled` of `SSLUtilBase.java`).
#[test]
fn a_line_that_is_commented_out_inside_a_value_does_not_end_it() {
    let started = "server.ssl.enabled-protocols=TLSv1.3,\\\n";
    let left = "ciphers left to the default";
    for (text, wanted) in [
        (
            format!("{started}  #TLSv1.2,\\\n  TLSv1.1\n"),
            format!("1: TLS 1.3, TLS 1.1 | {left} | not recognised | weak"),
        ),
        // The words of a remark name no version that is in use.
        (
            format!("{started}  # TLSv1.2 is off, TLSv1.1 is off\n"),
            format!("1: TLS 1.3 | {left} | not recognised"),
        ),
        // Every line behind the first is "commented out".
        (
            format!("{started}#TLSv1.2,\\\n#TLSv1.1\n"),
            format!("1: TLS 1.3 | {left} | not recognised"),
        ),
        // This is a comment, which a backslash does not make longer.
        (
            "#server.ssl.enabled-protocols=TLSv1.3,\\\nserver.ssl.enabled-protocols=TLSv1.2\n".into(),
            format!("2: TLS 1.2 | {left}"),
        ),
        // The value of a switch is no list.
        (
            "server.ssl.enabled=false # not here, but in the proxy\nserver.ssl.enabled-protocols=TLSv1.1\n".into(),
            "1: off by server.ssl.enabled is false, line 1 | without line 2: line 1 switches TLS off | no encryption".into(),
        ),
    ] {
        assert_eq!(told(PROPERTIES, &text), [wanted], "{text}");
    }
    let text = "server.ssl.ciphers=TLS_AES_128_GCM_SHA256,\\\n#TLS_AES_256_GCM_SHA384,\\\nTLS_RSA_WITH_RC4_128_SHA\n";
    let found = scan(PROPERTIES, text);
    assert!(at(&found, 1, Family::Rc4));
    let shown = &found
        .assets
        .iter()
        .find(|a| a.properties.contains_key("tls.product"));
    assert!(shown.is_some_and(|a| a.properties.contains_key("tls.cipherSuites.notRecognised")));
    assert_eq!(
        properties_with_lists(
            "a.protocols=b#c,d, e f ,#\ng=h#i,j\nciphers=k#l,!m\nb.protocol=n,! o\nc#d.protocol=p\n"
        ),
        "a.protocols=?,d,?,?\ng=h#i,j\nciphers=?,!m\nb.protocol=n,?\nc#d.protocol=p\n"
    );
}

/// The same for ciphers, and for a list of which nothing is left.
#[test]
fn a_name_with_a_remark_behind_it_is_not_in_use() {
    let answer = |file: &str, text: &str| {
        let found = scan(file, text);
        let mut names: Vec<String> = found
            .assets
            .iter()
            .filter(|asset| matches!(asset.kind, crate::model::AssetKind::Algorithm(_)))
            .map(|asset| asset.name.clone())
            .collect();
        names.sort();
        let settings = found
            .assets
            .iter()
            .find(|asset| asset.properties.contains_key("tls.product"))
            .unwrap();
        let of = |name: &str| settings.properties.get(name).cloned();
        (names, of("tls.versions"), of("protocol.weakVersion"))
    };
    let ciphers = "server.ssl.ciphers=TLS_AES_128_GCM_SHA256,SSL_RSA_WITH_3DES_EDE_CBC_SHA";
    let with_3des = |text: &str| {
        let (names, _, _) = answer(PROPERTIES, text);
        assert!(names.contains(&"AES-128-GCM".to_string()), "{names:?}");
        names.iter().any(|name| name.starts_with("3DES"))
    };
    assert!(with_3des(&format!("{ciphers}\n")));
    assert!(!with_3des(&format!("{ciphers} # old\n")));
    assert!(!with_3des(&format!(
        "{} # old\n",
        ciphers.replace(',', ":")
    )));

    let (_, versions, weak) = answer(PROPERTIES, "server.ssl.enabled-protocols=TLSv1.1 # old\n");
    assert_eq!((versions, weak), (None, None));
    let kafka = "listeners=SSL://:9093\nssl.enabled.protocols=TLSv1.3,TLSv1.1";
    let (_, versions, weak) = answer("server.properties", &format!("{kafka} # old\n"));
    assert_eq!((versions.as_deref(), weak), (Some("TLS 1.3"), None));
    let (_, versions, weak) = answer("server.properties", &format!("{kafka}\n# old\n"));
    assert_eq!(versions.as_deref(), Some("TLS 1.3, TLS 1.1"));
    assert!(weak.is_some());
}

/// What `load` of Java 21 gives for each of these files, and the loader of
/// Spring Boot (`OriginTrackedPropertiesLoader.java`) too: behind a backslash
/// `#` and `!` begin no comment. An item with such a sign is no name of a
/// version, and Tomcat passes over it.
#[test]
fn a_line_that_goes_on_can_begin_with_the_sign_of_a_comment() {
    let versions = |text: &str| {
        let found = scan(
            PROPERTIES,
            &format!("server.ssl.enabled-protocols={text}\n"),
        );
        let of = |name: &str| found.assets[0].properties.get(name).cloned();
        let known = of("tls.versions.notRecognised").is_none();
        (of("tls.versions").unwrap(), known)
    };
    let answer = |versions: &str, known: bool| (versions.to_string(), known);
    for sign in ['#', '!'] {
        assert_eq!(
            versions(&format!("TLSv1.2,\\\n  {sign} TLSv1.1\n  TLSv1.3")),
            answer("TLS 1.2", false)
        );
        // Without the backslash it is a comment.
        assert_eq!(
            versions(&format!("TLSv1.2\n  {sign} TLSv1.1")),
            answer("TLS 1.2", true)
        );
    }
    // Behind a value `#` begins no comment either: `TLSv1.1 # old` is one name
    // that no program knows, and TLS 1.1 is not on.
    assert_eq!(versions("TLSv1.3,TLSv1.1 # old"), answer("TLS 1.3", false));
    assert_eq!(versions("TLSv1.3+TLSv1.1 # old"), answer("TLS 1.3", false));
    assert_eq!(versions("TLSv1.1 # old,TLSv1.3"), answer("TLS 1.3", false));
    assert_eq!(
        versions("TLSv1.3,TLSv1.1"),
        answer("TLS 1.3, TLS 1.1", true)
    );
    // Three backslashes are one sign and a line that goes on: Java has
    // `TLSv1.2,\TLSv1.1`, whose second word is no version.
    assert_eq!(
        versions("TLSv1.2,\\\\\\\n  TLSv1.1"),
        answer("TLS 1.2", false)
    );
}

#[test]
fn the_lines_of_a_properties_file_keep_their_numbers() {
    for (text, wanted) in [
        ("a=1\n# b\\\nc : 2\n", "a=1\n\nc=2\n"),
        ("a = 1\\\n\\\n  2\nb\n", "a=12\n\n\nb=\n"),
        ("a\\ b\\=c=d\\\\\ne=f", "a\\ b\\=c=d\\\ne=f\n"),
        ("a=\\u0041\\t\\u00e9\\ud800", "a=A \u{e9}ud800\n"),
        ("a=b\\", "a=b\n\n"),
        // A backslash before a sign of a name that needs none.
        ("a\\-b\\:c\\\\d\\u0065 = f", "a-b\\:c\\\\de=f\n"),
        ("", ""),
    ] {
        assert_eq!(properties(text), wanted, "{text:?}");
    }
}

/// `WebServerSslBundle.get` takes the bundle and nothing beside it.
#[test]
fn a_bundle_decides_over_what_stands_beside_its_name() {
    let text = "spring:\n  ssl:\n    bundle:\n      jks:\n        web:\n          options:\n            enabled-protocols: TLSv1\n            ciphers: TLS_RSA_WITH_RC4_128_SHA\nserver:\n  ssl:\n    bundle: web\n    enabled-protocols: TLSv1.3\n";
    assert_eq!(
        told(YAML, text),
        [
            "7: TLS 1.0 | in spring.ssl.bundle.jks | weak",
            "8: ciphers configured | in spring.ssl.bundle.jks",
            "11: those of the bundle | ciphers those of the bundle | without line 12: line 11 names a bundle, and its settings count",
        ]
    );
    // A profile that switches TLS on with a bundle does not use the list.
    let text = "server.ssl.enabled=false\nserver.ssl.enabled-protocols=TLSv1\n#---\nspring.config.activate.on-profile=prod\nserver.ssl.enabled=true\nserver.ssl.bundle=web\n";
    assert_eq!(
        told(PROPERTIES, text),
        ["1: off by server.ssl.enabled is false, line 1 | in document, line 1 | without line 2: line 1 switches TLS off"]
    );
}

/// "Management-specific SSL" needs a port of its own.
#[test]
fn the_server_for_the_management_has_settings_of_its_own() {
    let list = "management.server.ssl.enabled-protocols=TLSv1\n";
    assert_eq!(
        told(PROPERTIES, &format!("management.server.port=9443\n{list}")),
        ["2: TLS 1.0 | ciphers left to the default | in management.server.ssl | weak"]
    );
    assert_eq!(
        told(PROPERTIES, list),
        ["1: TLS 1.0 | ciphers left to the default | in management.server.ssl | switch: management.server.port is not set here, and without it the settings of the server count. Another file of the same program can set it | weak"]
    );
    // Each of the two servers has its own switch.
    let text = "server.ssl.enabled-protocols=TLSv1.1\nmanagement.server.port=9443\nmanagement.server.ssl.enabled=false\n";
    assert_eq!(
        told(PROPERTIES, text),
        [
            "1: TLS 1.1 | ciphers left to the default | weak",
            "3: off by management.server.ssl.enabled is false, line 3 | in management.server.ssl | no encryption",
        ]
    );
}

#[test]
fn a_switch_that_is_a_variable_is_said() {
    let text = "server:\n  ssl:\n    enabled: ${TLS_ON:false}\n    enabled-protocols: TLSv1.1\n";
    assert_eq!(
        told(YAML, text),
        ["4: TLS 1.1 | ciphers left to the default | switch: server.ssl.enabled in line 3 is a variable. With the value false TLS is not used | weak"]
    );
}

/// The kind of context says something where no list decides.
#[test]
fn the_kind_of_context_counts_only_without_a_list() {
    let context = "server.ssl.protocol=TLSv1.1\n";
    let rest = "ciphers left to the default";
    assert_eq!(
        told(PROPERTIES, context),
        [format!("1: TLS 1.1 | {rest} | weak")]
    );
    assert!(told(PROPERTIES, "server.ssl.protocol=TLS\n").is_empty());
    let list = "server.ssl.enabled-protocols=TLSv1.3\n";
    assert_eq!(
        told(PROPERTIES, &format!("{context}{list}")),
        [format!("2: TLS 1.3 | {rest}")]
    );
    // The list of a profile leaves the context to the others.
    let prod = "#---\nspring.config.activate.on-profile=prod\n";
    assert_eq!(
        told(PROPERTIES, &format!("{context}{prod}{list}")),
        [
            format!("1: TLS 1.1 | {rest} | in document, line 1 | weak"),
            format!(
                "4: TLS 1.3 | {rest} | in document, line 2, only under the condition in line 3"
            ),
        ]
    );
    // A later one that names no version leaves none.
    assert!(told(
        PROPERTIES,
        &format!("{context}#---\nserver.ssl.protocol=TLS\n")
    )
    .is_empty());
}
