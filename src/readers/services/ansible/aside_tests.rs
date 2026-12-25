//! What is said of a playbook from which nothing was taken: nothing where all
//! of it was read and left out, and the first line that was not read else.
use crate::model::{Found, Unread};
use crate::readers::network::scan;

const KEY: &str = "a TLS, cipher or key setting";
const ALGORITHM: &str = "an algorithm";
const VERSION: &str = "a version of SSL or TLS";
const USE: &str = "a setting that turns TLS on, or a certificate or key";

fn read(text: &str) -> Found {
    let found = scan("site.yml", text);
    assert!(found.assets.is_empty(), "{text}");
    found
}

/// The first line that is said to be not understood.
fn unread(text: &str) -> Option<(u64, &'static str)> {
    let found = read(text);
    assert!(!found.partly_read, "{text}");
    match found.not_understood {
        Some(Unread::Names { line, what }) => Some((line, what)),
        None => None,
        other => panic!("{other:?}: {text}"),
    }
}

/// The same of tasks that begin on line 3.
fn tasks(text: &str) -> Option<(u64, &'static str)> {
    unread(&format!("- hosts: all\n  tasks:\n{text}"))
}

/// A key of 1024 bits, with its size on line 6 of a file, and one more line.
fn key(more: &str) -> String {
    format!("  - name: filler\n    community.crypto.openssl_privatekey:\n      path: /a.pem\n      size: 1024\n{more}")
}

/// A certificate, with the settings from line 5 on.
fn certificate(settings: &[&str]) -> String {
    let settings: String = settings.iter().map(|s| format!("      {s}\n")).collect();
    format!("  - name: filler\n    community.crypto.x509_certificate:\n{settings}")
}

/// A module that is not read, and its setting one line further down.
const OTHER: &str = "  - community.crypto.luks_device:\n      cipher: aes-xts-plain64\n";

#[test]
fn a_task_that_takes_something_away_is_understood() {
    for text in [
        key("      state: absent\n"),
        key("      state: 'absent'\n"),
        key("      state: present\n      state: absent\n"),
        key("    args:\n      state: absent\n"),
        // What the module would do with a key means nothing when it goes.
        key("      cipher: aes-256-cbc\n      state: absent\n"),
        key("      # size: 512\n      state: absent\n    register: filler\n"),
        "  - openssl_privatekey: path=/a.pem size=1024 state=absent\n".into(),
        "  - openssl_privatekey: >\n      path=/a.pem\n      key_size=1024\n      state=absent\n".into(),
        "  - {name: a, openssl_privatekey: {path: /a.pem, size: 1024, state: absent}}\n".into(),
        "  - action:\n      module: openssl_privatekey\n      size: 1024\n      state: absent\n".into(),
        "  - block:\n    - x509_certificate:\n        selfsigned_digest: md5\n        state: absent\n".into(),
        key("      state: absent\n") + &key("      state: absent\n"),
    ] {
        assert_eq!(tasks(&text), None, "{text}");
    }
}

#[test]
fn a_task_that_never_runs_is_understood() {
    for never in [
        "when: false",
        "when: 'False'",
        "when: no",
        "when: [a, false]",
        "when: >-\n      false",
        "when: true\n    when: false",
        "check_mode: true",
    ] {
        assert_eq!(tasks(&key(&format!("    {never}\n"))), None, "{never}");
        let block =
            format!("  - block:\n    - openssl_privatekey:\n        size: 1024\n    {never}\n");
        assert_eq!(tasks(&block), None, "{never}");
    }
    // No module runs without its condition, whether it is known or not.
    let text = key("    when: false\n") + OTHER + "    when: false\n";
    assert_eq!(tasks(&text), None);
    // Check mode is another thing: a module that only looks does its work.
    let text = key("    check_mode: true\n") + OTHER + "    check_mode: true\n";
    assert_eq!(tasks(&text), Some((9, KEY)));
}

#[test]
fn a_certificate_that_nobody_signs_here_is_understood() {
    for provider in ["assertonly", "acme", "entrust"] {
        let provider = format!("provider: {provider}");
        for text in [
            certificate(&["path: /a.crt", &provider, "selfsigned_digest: md5"]),
            certificate(&[&provider, "ownca_digest: md5", "ownca_digest: sha1"]),
            certificate(&["provider: selfsigned", &provider, "selfsigned_digest: md5"]),
            certificate(&["selfsigned_digest: md5"]) + &format!("    args: {{{provider}}}\n"),
            format!("  - x509_certificate: {{path: /a.crt, {provider}, selfsigned_digest: md5}}\n"),
            format!("  - action:\n      module: openssl_certificate\n      args:\n        {provider}\n        selfsigned_digest: md5\n"),
        ] {
            assert_eq!(tasks(&text), None, "{text}");
        }
    }
    // What it wants to see in the certificate, and the key of it, are settings
    // that are not read.
    let checks = ["provider: assertonly", "selfsigned_digest: md5"];
    let text =
        certificate(&checks) + "      signature_algorithms:\n      - sha1WithRSAEncryption\n";
    assert_eq!(tasks(&text), Some((8, ALGORITHM)));
    let text = certificate(&checks) + "      privatekey_path: /a.key\n";
    assert_eq!(tasks(&text), Some((7, USE)));
    let flow = "  - x509_certificate: {provider: assertonly, selfsigned_digest: md5, signature_algorithms: sha1WithRSAEncryption}\n";
    assert_eq!(tasks(flow), Some((3, ALGORITHM)));
}

#[test]
fn the_defaults_of_tasks_that_make_nothing_are_understood() {
    let play = |more: &str| {
        format!("- hosts: all\n  module_defaults:\n    community.crypto.x509_certificate:\n      provider: assertonly\n      selfsigned_digest: md5\n  tasks:\n  - community.crypto.x509_certificate:\n      path: /a.crt\n{more}")
    };
    assert_eq!(unread(&play("")), None);
    // They hold for tasks that are not in this file.
    let not_read = Some((5, ALGORITHM));
    for more in [
        "  roles: [filler]\n",
        "  - include_role: {name: filler}\n",
        "  - ansible.builtin.import_tasks: filler.yml\n",
    ] {
        assert_eq!(unread(&play(more)), not_read, "{more}");
    }
    // No task has them.
    let text = play("").replace("- community.crypto.x509_certificate:\n", "- filler:\n");
    assert_eq!(unread(&text), not_read);
}

/// A task that writes a text to a file. The text begins on line 7.
fn writes(sign: &str, text: &str) -> String {
    let text: String = text.lines().map(|l| format!("        {l}\n")).collect();
    format!("  - name: write docs\n    ansible.builtin.copy:\n      dest: /tmp/doc.yml\n      content: {sign}\n{text}")
}

#[test]
fn a_task_that_is_only_written_down_is_understood() {
    let shown = "community.crypto.openssl_privatekey:\n  path: /a.pem\n  size: 1024\n";
    let play = "---\n- hosts: all\n  tasks:\n  - name: filler\n    openssl_privatekey:\n      size: 1024 # and not 512\n  - x509_certificate: provider=selfsigned selfsigned_digest=md5\n";
    for sign in ["|", "|-", "|2-", ">-"] {
        for text in [shown, play] {
            assert_eq!(tasks(&writes(sign, text)), None, "{sign} {text}");
        }
    }
    let block = writes("|", shown)
        .replace("copy", "blockinfile")
        .replace("content", "block");
    assert_eq!(tasks(&block), None);
    for said in [
        "  - debug:\n      msg: >-\n        openssl_dhparam and\n        key_size: 1024\n",
        "  - debug:\n      msg: \"write\n        openssl_dhparam:\n        key_size: 1024\"\n",
        "  - ansible.builtin.fail:\n      msg:\n      - openssl_dhparam\n      - \"key_size: 1024\"\n",
        "  - debug: msg='openssl_dhparam key_size=1024'\n",
    ] {
        assert_eq!(tasks(said), None, "{said}");
    }
}

#[test]
fn the_settings_of_a_program_in_a_text_are_not_understood() {
    let shown = "openssl_privatekey:\n  size: 1024\n";
    // What else stands in the text of a file may be in force there.
    for (more, wanted) in [
        ("ssl_min_version: TLSv1\n", (9, VERSION)),
        ("  cipher: aes-256-cbc\n", (9, ALGORITHM)),
        ("luks_device:\n  cipher: aes-xts-plain64\n", (10, KEY)),
    ] {
        assert_eq!(
            tasks(&writes("|", &format!("{shown}{more}"))),
            Some(wanted),
            "{more}"
        );
    }
    // A text that is no YAML is no playbook, and is looked at line by line.
    let sshd = "# openssl_privatekey\nPort 22\nCiphers aes128-cbc,3des-cbc\n";
    assert_eq!(tasks(&writes("|", sshd)), Some((9, ALGORITHM)));
    let nginx = "ssl_protocols TLSv1;\n# openssl_privatekey\n";
    // Those of nginx are read as what they are.
    let playbook = format!("- hosts: all\n  tasks:\n{}", writes(">-", nginx));
    let found = scan("site.yml", &playbook);
    let of_nginx = found.assets.iter().filter(|a| a.name.contains("nginx"));
    let read: Vec<_> = of_nginx
        .map(|a| (&*a.name, a.occurrences[0].line))
        .collect();
    assert_eq!(read, [("TLS 1.0 settings: nginx, site.yml", Some(7))]);
    let mixed = format!("{shown}ssl_protocols TLSv1;\n");
    assert_eq!(tasks(&writes("|", &mixed)), Some((8, KEY)));
    // The text of a command, and of a module that is not known, is not read.
    for module in ["shell", "filler.filler.copy"] {
        let text = writes("|", shown).replace("ansible.builtin.copy", module);
        assert_eq!(tasks(&text), Some((8, KEY)), "{module}");
    }
    // An alias has the text elsewhere too.
    let text = writes("&text |", shown) + "  - shell: {stdin: *text}\n";
    assert_eq!(tasks(&text), Some((8, KEY)));
    // The filter does its work before the text is printed.
    let text = "  - debug:\n      msg: \"openssl_csr {{ filler | password_hash('md5') }}\"\n";
    assert_eq!(tasks(text), Some((4, ALGORITHM)));
}

#[test]
fn what_stands_beside_a_task_that_makes_nothing_is_still_looked_at() {
    for off in [
        "      state: absent\n",
        "    when: false\n",
        "    check_mode: true\n",
    ] {
        // A module that is not read, behind it and in front of it.
        assert_eq!(tasks(&(key(off) + OTHER)), Some((9, KEY)), "{off}");
        assert_eq!(
            tasks(&(OTHER.to_string() + &key(off))),
            Some((4, KEY)),
            "{off}"
        );
        // A variable of the play, also one with the name of a module
        for (vars, wanted) in [
            ("ssl_min_version: TLSv1", (3, VERSION)),
            ("openssl_privatekey: {key_size: 1024}", (3, KEY)),
        ] {
            let text = format!("- hosts: all\n  vars:\n    {vars}\n  tasks:\n{}", key(off));
            assert_eq!(unread(&text), Some(wanted), "{off} {vars}");
        }
    }
    // A variable of a task that takes something away
    let text = key("      state: absent\n    vars:\n      ssl_min_version: TLSv1\n");
    assert_eq!(tasks(&text), Some((9, VERSION)));
    // A condition of a play is an error for Ansible. Its variables are looked
    // at all the same.
    let text = "- hosts: all\n  when: false\n  vars:\n    ssl_min_version: TLSv1\n  tasks:\n";
    assert_eq!(unread(&format!("{text}{}", key(""))), Some((4, VERSION)));
    // The settings of a task that is off, brought in by one that runs
    let text = "  - openssl_privatekey: &all\n      key_size: 1024\n    when: false\n  - filler.filler.keys:\n      <<: *all\n";
    assert_eq!(tasks(text), Some((4, KEY)));
}

#[test]
fn a_task_that_is_on_is_read_beside_one_that_is_off() {
    let on = key("      state: absent\n      state: present\n");
    let found = scan("site.yml", &format!("- hosts: all\n  tasks:\n{on}"));
    assert!(!found.assets.is_empty() && found.not_understood.is_none());
    let found = scan(
        "site.yml",
        &format!(
            "- hosts: all\n  tasks:\n{}{}",
            key("    when: false\n"),
            key("")
        ),
    );
    let lines: Vec<_> = found.assets.iter().map(|a| a.occurrences[0].line).collect();
    assert!(
        lines.contains(&Some(9)) && !lines.contains(&Some(4)),
        "{lines:?}"
    );
}

#[test]
fn a_file_that_is_cut_off_is_not_understood() {
    for off in ["      state: absent\n", "    when: false\n"] {
        for cut in ["  - \"a\n", "  - a: b: c\n", "  - copy: {content: a\n"] {
            let found = read(&format!("- hosts: all\n  tasks:\n{}{cut}", key(off)));
            assert!(found.partly_read, "{off}{cut}");
            let line = found.not_understood;
            assert_eq!(
                line,
                Some(Unread::Names { line: 6, what: KEY }),
                "{off}{cut}"
            );
        }
    }
}

#[test]
fn a_playbook_in_a_map_of_kubernetes_is_understood_too() {
    let text = "kind: ConfigMap\ndata:\n  site.yml: |\n    - openssl_privatekey:\n        size: 1024\n      when: false\n";
    assert_eq!(unread(text), None);
    let more = format!("{text}  nginx.conf: |\n    ssl_protocols TLSv1;\n");
    let found = scan("site.yml", &more);
    let line = found.not_understood;
    assert!(
        !found.assets.is_empty()
            || line
                == Some(Unread::Names {
                    line: 8,
                    what: VERSION
                })
    );
}

#[test]
fn names_that_an_alias_repeats_end() {
    let mut text = String::from("- block: &a0 [{openssl_dhparam: {size: 1024}, when: false}]\n");
    for i in 1..60 {
        let last = i - 1;
        text.push_str(&format!(
            "- block: &a{i}\n  - block: *a{last}\n  - block: *a{last}\n"
        ));
    }
    let begin = crate::worktime::used();
    assert!(scan("site.yml", &text).partly_read);
    let used = crate::worktime::used() - begin;
    assert!(used.as_secs() < 60, "{used:?}");
}

#[test]
fn a_long_map_that_many_tasks_name_is_looked_at_in_time() {
    let mut text = String::from("- copy: &big\n    content: openssl_dhparam\n");
    for i in 0..20_000 {
        text.push_str(&format!("    a{i}: 1\n"));
    }
    text.push_str("- block: &a0\n  - copy: *big\n");
    for i in 1..20 {
        let last = i - 1;
        text.push_str(&format!(
            "- block: &a{i}\n  - block: *a{last}\n  - block: *a{last}\n"
        ));
    }
    let begin = crate::worktime::used();
    assert!(scan("site.yml", &text).partly_read);
    let used = crate::worktime::used() - begin;
    assert!(used.as_secs() < 60, "{used:?}");
}

/// Settings of TLS in a task that never runs, or in a text that is only
/// printed, are not in use, whatever else the playbook holds.
#[test]
fn settings_of_tls_that_no_task_writes_are_not_reported() {
    let set = |text: &str| format!("- hosts: all\n  tasks:\n{text}");
    let nginx = "        ssl_protocols TLSv1;\n        ssl_ciphers DES-CBC3-SHA;\n";
    let copy = format!("  - copy:\n      dest: /filler\n      content: |\n{nginx}");
    let line = |text: &str| -> Vec<u32> {
        let found = scan("site.yml", &set(text));
        assert!(!found.partly_read, "{text}");
        let of_tls = found.assets.iter().filter(|a| a.name.contains("nginx"));
        of_tls.filter_map(|a| a.occurrences[0].line).collect()
    };
    for text in [
        format!("{copy}    when: false\n"),
        format!("{copy}    when:\n      - filler\n      - no\n"),
        format!(
            "  - when: false\n    block:\n{}",
            copy.replace("  - ", "    - ")
                .replace("\n      ", "\n        ")
        ),
        format!("  - debug:\n      msg: |\n{nginx}"),
        format!("  - ansible.builtin.fail:\n      msg: |\n{nginx}    when: filler\n"),
        "  - debug:\n      msg: \"ssl_ciphers DES-CBC3-SHA;\"\n".to_string(),
    ] {
        assert!(line(&text).is_empty(), "{text}");
        assert_eq!(tasks(&text), None, "{text}");
    }
    // What is written counts, also beside what is not.
    for (text, at) in [
        (copy.clone(), 6),
        (format!("{copy}    when: filler\n"), 6),
        (format!("{copy}    # when: false\n"), 6),
        (format!("{copy}    when: false\n    when: true\n"), 6),
        (format!("{copy}    mode: '0644'\n"), 6),
        (format!("  - debug:\n      msg: |\n{nginx}{copy}"), 10),
    ] {
        assert_eq!(line(&text), [at], "{text}");
    }
    // A file that is no playbook has no tasks.
    let other = format!("- copy:\n    content: |\n{nginx}  when: false\n");
    assert!(!scan("other.yml", &other).assets.is_empty());
    assert!(scan("roles/a/tasks/main.yml", &other).assets.is_empty());
}
