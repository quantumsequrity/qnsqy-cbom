//! Which lines are refused, by `parse_std_line()` and `parse_line()` in
//! `prof_parse.c` of MIT Kerberos and `heim_config_parse_debug()` in
//! `config_file.c` of Heimdal.

use super::{lines, Refused};
use crate::model::{Found, Unread};
use crate::readers::device_checks::{has, rule};
use crate::readers::network::scan;

const BOTH: &str = "MIT Kerberos and Heimdal";
const MIT: &str = "MIT Kerberos";
const SPACE: &str = "white space inside the name";
const NO_SIGN: &str = "no equals sign";
const NO_BRACE: &str = "nothing behind the equals sign, and no brace at the start of the next line";

/// The lines of a `krb5.conf` that are refused.
fn refused(text: &str) -> Vec<(u32, &'static str, &'static str)> {
    let all = lines(text, "krb5.conf").into_iter();
    all.map(|Refused { line, why, by, .. }| (line, why, by))
        .collect()
}

/// A property of the entry for the settings.
fn said(found: &Found, name: &str) -> String {
    let mut own = found.assets.iter().filter_map(|a| a.properties.get(name));
    own.next().cloned().unwrap_or_default()
}

/// The line that is said to be not understood.
fn not_understood(found: &Found) -> Option<u64> {
    match found.not_understood {
        Some(Unread::Names { line, .. }) => Some(line),
        _ => None,
    }
}

#[test]
fn a_star_marks_a_name_only_where_it_touches_it() {
    let words = "line 2: white space inside the name: refused by MIT Kerberos and Heimdal";
    for own in [
        "permitted_enctypes * =",
        "permitted_enctypes *=",
        "\tpermitted_enctypes\t*\t=",
        "permitted_enctypes foo =",
    ] {
        for end in ["\n", "\r\n"] {
            let text =
                format!("[libdefaults]\n {own} aes256-cts\n permitted_enctypes = des-cbc-crc\n");
            let found = scan("krb5.conf", &text.replace('\n', end));
            assert!(found.partly_read, "{own}");
            assert_eq!(said(&found, "kerberos.linesRefused"), words, "{own}");
            // The line is not taken for one that marks its value as final.
            assert_eq!(said(&found, "kerberos.enctypes"), "des-cbc-crc", "{own}");
            assert!(has(&found, "DES-CBC", 3) && !has(&found, "AES-256-CTS", 2));
            assert_eq!(not_understood(&found), None);
            assert!(rule(found, "weak/des"));

            let text =
                format!("[libdefaults]\n permitted_enctypes = aes256-cts\n {own} des-cbc-crc\n");
            let found = scan("krb5.conf", &text.replace('\n', end));
            assert!(found.partly_read);
            assert_eq!(
                said(&found, "kerberos.linesRefused"),
                words.replace("line 2", "line 3")
            );
            assert!(has(&found, "AES-256-CTS", 2) && !has(&found, "DES-CBC", 3));

            // Alone it gives no entry, and the line is said all the same.
            let text = format!("# of the host\n[libdefaults]\n {own} aes256-cts\n");
            let found = scan("krb5.conf", &text.replace('\n', end));
            assert!(found.assets.is_empty());
            assert_eq!(not_understood(&found), Some(3), "{own}");
        }
    }
}

#[test]
fn a_star_at_the_name_or_at_the_value_is_not_refused() {
    for own in [
        "permitted_enctypes* =",
        "permitted_enctypes*=",
        "permitted_enctypes*\t=",
    ] {
        let text = format!("[libdefaults]\n {own} aes256-cts\n permitted_enctypes = des-cbc-crc\n");
        let found = scan("krb5.conf", &text);
        assert!(!found.partly_read && has(&found, "AES-256-CTS", 2), "{own}");
        assert_eq!(said(&found, "kerberos.linesRefused"), "");
    }
    // The star is a part of the value, and so of a name that nobody knows.
    let text =
        "[libdefaults]\n permitted_enctypes = aes256-cts*\n permitted_enctypes = des-cbc-crc\n";
    let found = scan("krb5.conf", text);
    assert!(!found.partly_read);
    assert_eq!(said(&found, "kerberos.linesRefused"), "");
    assert_eq!(said(&found, "kerberos.enctypes"), "");
    assert_eq!(
        said(&found, "kerberos.enctypes.notRecognised"),
        "aes256-cts*"
    );
    assert_eq!(
        said(&found, "kerberos.setting.permitted_enctypes.notInEffect"),
        "line 3: des-cbc-crc: line 2 comes first"
    );
}

#[test]
fn what_is_commented_out_is_not_refused() {
    for sign in ["#", ";", "  #", "\t;"] {
        let text = format!("[libdefaults]\n{sign} permitted_enctypes * = aes256-cts\n");
        let found = scan("krb5.conf", &text);
        assert!(found.assets.is_empty() && !found.partly_read, "{sign}");
        assert_eq!(not_understood(&found), None, "{sign}");
        let found = scan(
            "krb5.conf",
            &format!("{text} permitted_enctypes = des-cbc-crc\n"),
        );
        assert!(!found.partly_read && has(&found, "DES-CBC", 3), "{sign}");
    }
    // This sign begins no comment in a file of Kerberos.
    let text = "[libdefaults]\n// a remark\n permitted_enctypes = aes256-cts\n";
    assert_eq!(refused(text), [(2, NO_SIGN, BOTH)]);
}

#[test]
fn a_file_that_is_cut_off() {
    let whole = "[libdefaults]\n permitted_enctypes = aes256-cts\n permitted_enctypes";
    let found = scan("krb5.conf", whole);
    assert!(found.partly_read && has(&found, "AES-256-CTS", 2));
    assert_eq!(
        said(&found, "kerberos.linesRefused"),
        "line 3: no equals sign: refused by MIT Kerberos and Heimdal"
    );
    let found = scan("krb5.conf", "[libdefaults]\n permitted_enctypes *");
    assert_eq!(not_understood(&found), Some(2));
    // Cut in the value, or behind the sign, a file is still a legal one.
    assert_eq!(refused("[libdefaults]\n permitted_enctypes = aes256"), []);
    assert_eq!(refused("[libdefaults]\n permitted_enctypes = "), []);
    assert_eq!(
        refused("[libdefaults]\n a = b\n[realms"),
        [(3, "no closing bracket behind the name of the section", BOTH)]
    );
}

#[test]
fn every_line_that_the_library_refuses() {
    let behind = "text behind the name of the section";
    let extra = "a closing brace that closes nothing";
    let inside = "a section begins before the brace above it is closed";
    for (text, wanted) in [
        (
            "[a]\n b = c\n = d\n",
            vec![(3, "no name in front of the equals sign", MIT)],
        ),
        ("[a] # remark\n b = c\n", vec![(1, behind, MIT)]),
        ("[a] *\n b = c\n", vec![(1, behind, MIT)]),
        ("[a]**\n b = c\n", vec![(1, behind, MIT)]),
        ("[a]\n b = {\n c = d\n }\n }\n", vec![(5, extra, BOTH)]),
        ("[a]\n b = { c\n }\n", vec![(3, extra, MIT)]),
        (
            "[a]\n b = {\n c = d\n[e]\n f = g\n",
            vec![(4, inside, BOTH)],
        ),
        ("[a]\n b =\n c = d\n", vec![(2, NO_BRACE, MIT)]),
        ("[a]\n b =\n\n c = d\n", vec![(2, NO_BRACE, MIT)]),
        ("[a]\n b {\n c = d\n }\n", vec![(2, NO_SIGN, BOTH)]),
        ("[a]\n b c = {\n d = e\n }\n", vec![(2, SPACE, BOTH)]),
        ("[a]\n b = c \\\n d\n", vec![(3, NO_SIGN, BOTH)]),
        ("[a]\n module b:c\n", vec![(2, NO_SIGN, BOTH)]),
        // Two of them, and the rest is still read as it stands.
        (
            "[a]\n b\n c d = e\n f = g\n",
            vec![(2, NO_SIGN, BOTH), (3, SPACE, BOTH)],
        ),
        // MIT Kerberos passes over a file whose sections are not at the start
        // of a line.
        (" [a]\n b c = d\n", vec![(2, SPACE, "Heimdal")]),
        (" [a] b\n c = d\n", vec![]),
    ] {
        assert_eq!(refused(text), wanted, "{text}");
        assert_eq!(refused(&text.replace('\n', "\r\n")), wanted, "{text}");
        assert_eq!(refused(&text.replace("\n ", "\n\t")), wanted, "{text}");
        assert_eq!(refused(&format!("\u{feff}{text}")), wanted, "{text}");
    }
}

#[test]
fn legal_lines_are_not_refused() {
    let text = "\
What stands before the first section is passed over.
include /etc/krb5.conf.d/a
includedir /etc/krb5.conf.d/
module /usr/lib/a.so:b

[libdefaults]*
\u{b}\tdefault_realm\t=\tEXAMPLE.TEST
  permitted_enctypes=aes256-cts   ; aes128-cts
  pkinit_anchors = FILE:/etc/a = b.pem
  quoted = \"a = { \\\" b\"
include /etc/a

  # a remark { without an end
  ;[no section
[realms]  \t
  EXAMPLE.TEST = {
    kdc = kdc.example.test:88
    supported_enctypes = aes256-cts:normal
    auth_to_local = RULE:[1:$1@$0](.*@A)s/@.*//
    inner* =
    {
      a = b
    }*
  } # behind a brace everything is passed over
  OTHER.TEST* = {  \n  }
[domain_realm]
  .example.test = EXAMPLE.TEST
";
    assert_eq!(refused(text), []);
    let found = scan("krb5.conf", text);
    assert_eq!(said(&found, "kerberos.linesRefused"), "");
    assert_eq!(refused(""), []);
    assert_eq!(refused("[libdefaults]"), []);
}

#[test]
fn a_file_of_heimdal_is_judged_by_heimdal() {
    let legal = "[libdefaults] # remark\n default_etypes = aes256-cts\n realm =\n b = { c\n }\n";
    assert_eq!(refused(legal), []);
    let found = scan("krb5.conf", legal);
    assert!(!found.partly_read && has(&found, "AES-256-CTS", 2));
    let text = "[libdefaults] # remark\n default_etypes = aes256-cts\n default_etypes * = rc4\n";
    assert_eq!(refused(text), [(3, SPACE, BOTH)]);
    assert!(scan("krb5.conf", text).partly_read);
}

#[test]
fn only_files_of_kerberos_are_judged() {
    let text = "[libdefaults]\n permitted_enctypes = aes256-cts\n a b = c\n";
    for name in [
        "krb5.conf",
        "KDC.CONF",
        "crypto-policies",
        "krb5.conf.rpmnew",
    ] {
        assert_eq!(lines(text, name).len(), 1, "{name}");
        assert!(scan(name, text).partly_read, "{name}");
    }
    // Settings of Kerberos inside something else.
    for before in [
        "[global]\n",
        "cat > /etc/krb5.conf <<EOF\n",
        "[sssd]\n x = y\n",
    ] {
        let text = format!("{before}{text}");
        assert_eq!(lines(&text, "a.conf"), []);
        assert!(!scan("a.conf", &text).partly_read, "{before}");
    }
    // A text about settings, and a template.
    let found = scan("notes.txt", text);
    assert!(!found.partly_read && has(&found, "AES-256-CTS", 2));
    for line in ["{% if a %}", "{{ realm }} = b", "<% if a %>", "{# a #}"] {
        let text = format!("[libdefaults]\n{line}\n permitted_enctypes = aes256-cts\n");
        assert!(!scan("krb5.conf", &text).partly_read, "{line}");
    }
}

#[test]
fn a_refused_line_that_names_no_setting_of_the_list() {
    // The file sets nothing that this tool reads.
    let text = "[libdefaults]\n default_realm A\n# permitted_enctypes = aes256-cts\n";
    let found = scan("krb5.conf", text);
    assert!(found.assets.is_empty() && !found.partly_read);
    assert_eq!(not_understood(&found), None);
    // Many of them do not fill the report.
    let text = format!(
        "[libdefaults]\n permitted_enctypes = aes\n{}",
        " a\n".repeat(50_000)
    );
    let found = scan("krb5.conf", &text);
    let said = said(&found, "kerberos.linesRefused");
    assert!(found.partly_read && said.starts_with("line 3: no equals sign"));
    assert!(said.len() < 1100, "{}", said.len());
}
