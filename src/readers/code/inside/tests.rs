use super::{scripts, Holder};
use crate::readers::code::tests::{found, NOW};
use crate::scan::{scan, ScanOptions};
use std::time::Duration;

/// The finds in one file, as `algorithm@line`, in whatever order.
fn check(name: &str, text: &str, expected: &[&str]) {
    let mut expected: Vec<&str> = expected.to_vec();
    expected.sort_unstable();
    assert_eq!(found(name, text), expected, "{name}: {text}");
}

const PAGE: &str =
    "<!DOCTYPE html>\n<html><body onload=\"CryptoJS.SHA1('x')\"><pre>CryptoJS.MD5('x')</pre>\n\
    <script>\nconst a = CryptoJS.MD5('x'); // CryptoJS.SHA1('y')\n</script>\n\
    <script type=\"application/json\">\nCryptoJS.SHA224('x')\n</script>\n\
    <script src=\"a.js\">\nCryptoJS.SHA384('x')\n</script>\n\
    <script defer type='Text/JavaScript; charset=utf-8'>\nCryptoJS.SHA256('x')\n</script>\n\
    <SCRIPT TYPE=module>\nimport { createHash } from 'crypto'\ncreateHash('sha512')\n</SCRIPT>\n\
    <script language=\"VBScript\">\nCryptoJS.SHA1('x')\n</script></body></html>\n";

const DOCKERFILE: &str = "FROM alpine\n# RUN openssl genrsa 512\nRUN apk add openssl \\\n\
    # a comment\n\n  && openssl req -x509 -newkey rsa:1024 -keyout k.pem \\\n  && echo \"x\" | md5sum\n\
    LABEL a=\"openssl md5 x\"\nENV B md5sum\nRUN [\"sh\", \"-c\", \"openssl sha1 a | cat\"]\n\
    CMD [\"openssl\", \"dgst\", \"-sha224\", \"a b\"]\nHEALTHCHECK --interval=5m \\\n  \
    CMD openssl dgst -sha384 a\nonbuild run --network=none sh -c 'sha512sum a | cat'\n";

const HERE_DOCUMENTS: &str = "FROM alpine\nRUN <<EOF\napk update\nopenssl md5 a\nEOF\n\
    RUN bash -e <<'EOT'\nsha1sum x\nEOT\nRUN python3 <<PY\nsha224sum a\nPY\n\
    COPY <<-A /etc/a\n\tsha224sum a\n\tA\nRUN cat <<B > /etc/b && sha384sum a\nsha224sum y\nB\n\
    RUN <<EOF\n#!/usr/bin/env python3\nsha224sum a\nEOF\nRUN sha512sum a\n";

const WINDOWS: &str = "# escape=`\nFROM windows\nSHELL [\"powershell\", \"-Command\"]\n\
    RUN Get-FileHash a `\n  -Algorithm MD5\n\
    RUN New-SelfSignedCertificate -KeyLength 1024 -HashAlgorithm SHA1\n";

const MAKEFILE: &str = "SUM := $(shell md5sum a | cut -c1-8)\nOUT != sha1sum b\nifeq ($(A),b)\n\
    endif\nall: a b ; openssl sha224 a\n\t@md5sum f > f.md5\n\t-openssl sha1 f \\\n\t  && sha256sum g\n\
    \t$(OPENSSL) dgst -md5 a\n\techo $$(sha384sum a) # openssl md5 a\n\t@echo \"openssl md5 $@\"\n\
    # openssl md5 a\ndefine run\n\tsha512sum a\nendef\nNOTE = openssl md5 a\nmd5sum: x\n";

const GITHUB: &str = "on: push\nenv:\n  NOTE: openssl md5 a\njobs:\n  a:\n    steps:\n      \
    - run: openssl dgst -md5 file\n      - name: keys\n        run: |\n          \
    ssh-keygen -t rsa -b 1024 -f k\n          # ssh-keygen -t dsa\n          cat <<EOF > note\n          \
    openssl sha1 it's\n          EOF\n          sha224sum a\n      - shell: pwsh\n        run: |\n          \
    Get-FileHash a -Algorithm SHA1\n      - run: |\n          import hashlib\n          \
    hashlib.sha384(b'x')\n        shell: python\n      - run: \"openssl dgst -sha512 \\\"${{ inputs.file }}\\\"\"\n      \
    - run: >\n          openssl dgst\n          -sha256 a\n      - name: note\n        note: |\n          \
    run: openssl md5 a\n";

const GITLAB: &str = "build:\n  before_script: md5sum a\n  script:\n    - openssl genrsa -out a.pem 1024\n    \
    - |\n      openssl dgst -sha1 a\n    - 'echo \"a: b\" | sha224sum'\n    - >-\n      openssl dgst\n      \
    -sha384 a\n    - !reference [.a, script]\n  after_script: [ \"sha512sum a\", sha256sum b ]\n  \
    variables:\n    NOTE: \"openssl md5 a\"\nother:\n  script:\n  - it's one\n  - openssl enc -des3 -in a\n  \
    image: a\n";

const JENKINSFILE: &str =
    "pipeline { agent any // sh 'openssl md5 a'\n  environment { NOTE = \"md5sum a\" }\n  \
    stages { stage('sh') { steps {\n    sh 'openssl enc -des3 -in a -out b'\n    sh \"\"\"\n      \
    sha1sum a\n      openssl dgst -sha224 \"${file}\"\n    \"\"\"\n    \
    sh(returnStdout: true, script: \"openssl dgst -sha384 \\\"a b\\\"\")\n    \
    powershell 'Get-FileHash a -Algorithm MD5'\n    echo 'sha512sum a'\n  } } } }\n";

const UNIT: &str = "[Service]\nEnvironment=A=md5sum\n# ExecStart=/usr/bin/md5sum a\n\
    ExecStartPre=-/usr/bin/md5sum a\nExecStart=/usr/bin/openssl enc \\\n  -des3 -in a -out b\n\
    ExecStop=/bin/sh -c 'sha1sum a | cut -c1-8'\n";

const CRONTAB: &str =
    "MAILTO=md5sum\n# 0 1 * * * md5sum a\n0 1 * * * root openssl enc -des3 -in /a -out /b\n\
    */5 2-4 * jan mon md5sum a > b%sha1sum c\n@daily sha224sum a\n1 2 3 md5sum a\n";

const VAGRANTFILE: &str = "Vagrant.configure(\"2\") do |c|\n  # inline: \"md5sum a\"\n  \
    c.vm.provision \"shell\", inline: \"openssl genrsa -out a.pem 1024\"\n  \
    c.vm.provision \"shell\", inline: <<-SHELL\n    apt-get update\n    sha1sum a\n  SHELL\n  \
    c.vm.provision \"shell\", :inline => 'sha224sum a'\n  c.vm.provision \"shell\", path: \"md5sum a\"\nend\n";

/// Each kind of file with its sample.
const ALL: [(Holder, &str, &str); 12] = [
    (Holder::Page, "a.html", PAGE),
    (Holder::Dockerfile, "Dockerfile", DOCKERFILE),
    (Holder::Dockerfile, "Dockerfile.here", HERE_DOCUMENTS),
    (Holder::Dockerfile, "a.dockerfile", WINDOWS),
    (Holder::Makefile, "Makefile", MAKEFILE),
    (Holder::Pipeline, "ci.yml", GITHUB),
    (Holder::Pipeline, ".gitlab-ci.yml", GITLAB),
    (Holder::Jenkinsfile, "Jenkinsfile", JENKINSFILE),
    (Holder::Unit, "a.service", UNIT),
    (Holder::Crontab, "crontab", CRONTAB),
    (Holder::Vagrantfile, "Vagrantfile", VAGRANTFILE),
    (Holder::Pipeline, "a.yaml", "run: 'md5sum\n  a'\n"),
];

#[test]
fn a_page_in_html_is_read_in_the_scripts_that_a_browser_runs() {
    check("a.html", PAGE, &["MD5@4", "SHA-256@13", "SHA-512@17"]);
}

#[test]
fn the_commands_of_a_dockerfile_are_read() {
    let finds = [
        "RSA-1024@6",
        "MD5@7",
        "SHA-1@10",
        "SHA-224@11",
        "SHA-384@13",
        "SHA-512@14",
    ];
    check("Dockerfile", DOCKERFILE, &finds);
    check("web.Containerfile", DOCKERFILE, &finds);
    let finds = ["MD5@4", "SHA-1@7", "SHA-384@15", "SHA-512@22"];
    check("Dockerfile.here", HERE_DOCUMENTS, &finds);
    check("Dockerfile", WINDOWS, &["MD5@4", "RSA-1024@6", "SHA-1@6"]);
    check(
        "Dockerfile",
        "FROM a\nRUN bash -ec \"openssl md5 \\\"a\\\" \\\n  && sha1sum b\"\nRUN sh -c '\n",
        &["MD5@2", "SHA-1@3"],
    );
}

#[test]
fn the_recipes_of_a_makefile_are_read() {
    let finds = [
        "MD5@1",
        "SHA-1@2",
        "SHA-224@5",
        "MD5@6",
        "SHA-1@7",
        "SHA-256@8",
        "SHA-384@10",
        "SHA-512@14",
    ];
    check("Makefile", MAKEFILE, &finds);
    check("rules.mk", MAKEFILE, &finds);
    check(
        "GNUmakefile",
        ".RECIPEPREFIX = >\na:\n> md5sum b\nb: ; @sha1sum c\n",
        &["MD5@3", "SHA-1@4"],
    );
    check(
        "a.mk",
        "define sum =\nmd5sum $(1)\nendef\na:\n\nifdef B\n\tsha1sum a\nendif\nB = 1\n\tsha224sum a\n",
        &["MD5@2", "SHA-1@7"],
    );
}

#[test]
fn the_variables_of_a_makefile_are_followed() {
    let at = |n: u32| format!("Unknown (chosen at run time)@{n}");
    for (text, finds) in [
        ("A = md5\nk:\n\topenssl dgst -$(A) f\n", "MD5@3".to_string()),
        (
            "O := openssl\nk:\n\t$(O) genrsa 1024\n",
            "RSA-1024@3".to_string(),
        ),
        (
            "B::=1024 # x\nk:\n\topenssl genrsa ${B}\n",
            "RSA-1024@3".to_string(),
        ),
        (
            "k:\n\topenssl dgst -$(A) f\nexport A = $(C)\nC=md5\n",
            "MD5@2".to_string(),
        ),
        (
            "RUN = openssl dgst \\\n -md5\nk:\n\t$(RUN) f\n",
            "MD5@4".to_string(),
        ),
        // Set nowhere, two times, under a condition, for one target, by
        // default, or by a function
        ("k:\n\topenssl dgst -$(A) f\n", at(2)),
        ("A = md5\nA = sha1\nk:\n\topenssl dgst -$(A) f\n", at(4)),
        (
            "ifdef B\nA = md5\nendif\nk:\n\topenssl dgst -$(A) f\n",
            at(5),
        ),
        ("A = md5\nk: A = sha1\nk:\n\topenssl dgst -$(A) f\n", at(4)),
        ("A ?= md5\nk:\n\topenssl dgst -$(A) f\n", at(3)),
        ("A = md5\nA += -r\nk:\n\topenssl dgst -$(A) f\n", at(4)),
        ("A = $(shell cat a)\nk:\n\topenssl dgst -$(A) f\n", at(3)),
        ("A = $(A)\nk:\n\topenssl dgst -$(A) f\n", at(3)),
        ("#A = md5\nk:\n\topenssl dgst -$(A) f\n", at(3)),
    ] {
        check("Makefile", text, &[finds.as_str()]);
    }
    // A command that is not known, and files
    for text in [
        "k:\n\t$(O) dgst -md5 f\n",
        "k: a\n\topenssl version $@ $< $(@D)\n",
        "A = openssl md5 a\nk:\n\techo $(B)\n",
    ] {
        check("Makefile", text, &[]);
    }
}

#[test]
fn the_steps_of_a_pipeline_are_read() {
    check(
        "ci.yml",
        GITHUB,
        &[
            "MD5@7",
            "RSA-1024@10",
            "SHA-224@15",
            "SHA-1@18",
            "SHA-384@21",
            "SHA-512@23",
            "SHA-256@25",
        ],
    );
    check(
        ".gitlab-ci.yml",
        GITLAB,
        &[
            "MD5@2",
            "RSA-1024@4",
            "SHA-1@6",
            "SHA-224@7",
            "SHA-384@9",
            "SHA-512@12",
            "SHA-256@12",
            "3DES-CBC@18",
        ],
    );
}

#[test]
fn jenkins_systemd_cron_and_vagrant_give_the_commands_that_they_start() {
    check(
        "Jenkinsfile",
        JENKINSFILE,
        &["3DES-CBC@4", "SHA-1@6", "SHA-224@7", "SHA-384@9", "MD5@10"],
    );
    check("a.service", UNIT, &["MD5@4", "3DES-CBC@5", "SHA-1@7"]);
    check("crontab", CRONTAB, &["3DES-CBC@3", "MD5@4", "SHA-224@5"]);
    check(
        "Vagrantfile",
        VAGRANTFILE,
        &["RSA-1024@3", "SHA-1@6", "SHA-224@8"],
    );
    // The lines of a crontab of the system name a user, whoever that is.
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("cron.d")).unwrap();
    let text = "0 1 * * * somebody openssl md5 a\n";
    std::fs::write(dir.path().join("cron.d/job"), text).unwrap();
    let inv = scan(&[dir.path().to_path_buf()], &ScanOptions::at(NOW)).unwrap();
    let names: Vec<&str> = inv.assets().map(|asset| asset.name.as_str()).collect();
    assert_eq!(names, ["MD5"]);
}

#[test]
fn what_no_shell_gets_gives_nothing() {
    for (name, text) in [
        ("Dockerfile.md", DOCKERFILE),
        (
            "a.yml",
            "run:\n  a: openssl md5 a\nscript: *name\nnote: 'script: md5sum a'\n",
        ),
        (
            "a.yml",
            "defaults:\n  run:\n    shell: bash\n    working-directory: md5sum\n",
        ),
        (
            "b.yaml",
            "description: >\n  script: openssl md5 a\n\n  script: md5sum a\nscripts: md5sum a\n",
        ),
        (
            "Makefile",
            "md5sum: a\nopenssl = md5\nA = $(md5sum a) $(subst a,md5sum b,c)\n",
        ),
        (
            "page.html",
            "<script type=\"text/template\">CryptoJS.MD5('x')</script>\n<p>md5sum a</p>\n",
        ),
        (
            "Jenkinsfile",
            "def sh = 'md5sum a'\nsh = 'md5sum a'\nstash 'md5sum a'\n/* sh 'md5sum a' */\n",
        ),
        (
            "a.service",
            "[Unit]\nDescription=md5sum a\nDocumentation=ExecStart=md5sum a\n",
        ),
    ] {
        check(name, text, &[]);
    }
}

#[test]
fn a_file_that_ends_anywhere_and_a_large_one_are_read_soon() {
    let started = crate::worktime::used();
    for (holder, name, text) in ALL {
        for end in 0..=text.len() {
            for (_, script) in scripts(holder, name, text.get(..end).unwrap().as_bytes()) {
                let lines = |text: &[u8]| text.iter().filter(|c| **c == b'\n').count();
                assert!(
                    lines(&script) <= lines(text.as_bytes()),
                    "{name} up to {end}"
                );
            }
        }
        assert!(!scripts(holder, name, text.as_bytes()).is_empty(), "{name}");
    }
    let many = 40_000;
    for (holder, text) in [
        (Holder::Dockerfile, "RUN <<A <<B <<C\n".repeat(many)),
        (Holder::Dockerfile, "RUN --a=b \\\n".repeat(many)),
        (
            Holder::Dockerfile,
            format!("RUN [{}", "\"a\",".repeat(many)),
        ),
        (
            Holder::Makefile,
            format!("a:\n\t{}", "$(shell ".repeat(many)),
        ),
        (
            Holder::Makefile,
            format!("a:\n\t{}{}", "$(shell ".repeat(many), ")".repeat(many)),
        ),
        (
            Holder::Makefile,
            format!("A = {}{}", "$(a $(shell b ".repeat(many), "))".repeat(many)),
        ),
        (
            Holder::Makefile,
            format!("a:\n\t{}{}", "$(a ".repeat(many), ")".repeat(many)),
        ),
        (Holder::Makefile, "a: ; b $$ \\\n".repeat(many)),
        (
            Holder::Makefile,
            (0..many)
                .map(|n| format!("A{n} = $(A{0})$(A{0})\nk:\n\ta $(A0)\n", n + 1))
                .collect(),
        ),
        (Holder::Pipeline, "- run: |\n".repeat(many)),
        (Holder::Pipeline, "- run: \"a\n".repeat(many)),
        (Holder::Pipeline, "- run: 'a\n  shell: b\n".repeat(many)),
        (Holder::Pipeline, format!("script: [{}", "'a".repeat(many))),
        (Holder::Pipeline, format!("run: {}", "${{ ".repeat(many))),
        (Holder::Pipeline, format!("{}run: a\n", "- ".repeat(many))),
        (Holder::Pipeline, "script:\n- a: b\n - c\n".repeat(many)),
        (Holder::Jenkinsfile, "sh '''\n".repeat(many)),
        (Holder::Jenkinsfile, "sh \"\"\"a' ".repeat(many)),
        (Holder::Jenkinsfile, "/* sh 'a\n".repeat(many)),
        (Holder::Vagrantfile, "a <<-A\n".repeat(many)),
        (Holder::Vagrantfile, "inline: <<A\nA\n".repeat(many)),
        (Holder::Unit, "ExecStart=a \\\n".repeat(many)),
        (Holder::Crontab, "@daily a '\n".repeat(many)),
        (Holder::Page, "<script a='".repeat(many)),
        (Holder::Page, "<script type=a b c d></script>".repeat(many)),
    ] {
        scripts(holder, "a", text.as_bytes());
    }
    let spent = crate::worktime::used().saturating_sub(started);
    assert!(spent < Duration::from_secs(20), "{spent:?}");
}
