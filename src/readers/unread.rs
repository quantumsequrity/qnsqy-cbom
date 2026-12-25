//! Settings that name cryptography and that no reader knows.
//!
//! This reader runs after all others, and only on a text file from which no
//! reader took anything. It identifies nothing. When the file has the form of
//! settings and names cryptography (a version of SSL or TLS, a cipher suite,
//! an algorithm, a TLS or key setting), the file is counted and listed as one
//! that this tool does not read, with the first line that names it. A person
//! then has to look.
//!
//! A file of settings that names none is listed when its name, or its first
//! lines, say that it belongs to a program that uses cryptography by itself
//! (`named.conf`). Else the report on a folder with such a file would say that
//! there are no findings, and nothing more.
//!
//! It is no use to list what names cryptography and sets nothing. So program
//! code, documents, change logs, licences, manual pages and translations are
//! left out by their name and their form, and in a settings file a comment, a
//! sentence, a checksum and a list of what is possible do not count.
//!
//! Program code in a language that this tool does not read is looked at too,
//! and more narrowly ([`Look::code`]): only a cryptographic library that the
//! code takes in, a function of one or one with the name of an algorithm
//! ([`foreign`]), an algorithm, a cipher suite or a version of TLS as a whole
//! text in quotes, and the same as an argument of a command (`openssl enc
//! -des3` in a batch file) count.
//!
//! Only the path, the line and words of this module reach an output, never
//! the text of the file: it may hold a password.

use super::code::{is_one_word, Parts};
use super::tlsconf::Version;
use super::Ctx;
use crate::error::Result;
use crate::fsio::FileView;
use crate::knowledge::functions;
use crate::knowledge::names;
use crate::knowledge::tls_names::{self, SuiteName};
use crate::model::{Found, Unread};
use crate::parse::looks_like_text;
use regex::bytes::Regex;
use std::ops::Range;
use std::sync::LazyLock;
use zeroize::Zeroizing;

mod comments;
#[cfg(test)]
mod damaged_tests;
mod foreign;
mod keys;
mod places;

use comments::Clean;

/// What this reader looks for.
pub const ABOUT: &str = "Settings files that name cryptography (a version of SSL or TLS, a cipher \
     suite, an algorithm, a TLS or key setting) or belong to a known program that uses it, and \
     that no other reader knows: counted and listed as not read";

/// What a line names, as the outputs say it.
const PROTOCOL: &str = "a version of SSL or TLS";
const SUITE: &str = "a cipher suite";
const ALGORITHM: &str = "an algorithm";
pub(super) const SETTING: &str = "a TLS, cipher or key setting";
const FUNCTION: &str = "a function of a cryptographic library";
/// Weaker than the others: it says that cryptography is used, and not which.
pub(super) const USE: &str = "a setting that turns TLS on, or a certificate or key";

/// The longest line, attribute or value looked at.
const MAX_PIECE: usize = 8192;
/// The most words of one line looked at.
const MAX_WORDS: usize = 512;
/// The deepest nesting whose names are kept.
const MAX_DEPTH: usize = 64;

/// A text, a line or a value with none of these words in it names no
/// cryptography, unless the name it stands under says so ([`NAME_HINT`]).
static HINT: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        "(?i-u)ssl|tls|ciph|crypt|encr|digest|alg|md[245]|sha[-_]?[0-9]|[-_]sha|3des\
         |(?:^|[^a-z])(?:des|rsa|dsa|dss|ecdsa|idea|seed)(?:[^a-z]|$)|rc[245]|arcfour|aes|fish\
         |camellia|ripemd|whirlpool|gost|cast5|argon2|pbkdf|mppe|mschap|key.?(?:size|len|bits)\
         |[a-z_]bits|modulus|dh.?(?:param|group|grp)|modp|pfs|hmac|streamdrivermode",
    )
    .ok()
});

/// The names under which a value may be cryptography though it does not show
/// it: `size` under `key`, `1.0` under `min-version` of `tls`.
static NAME_HINT: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        "(?i-u)key|alg|ciph|digest|hash|crypt|enc|proposal|transform|validation|mac|sig|kex\
         |passw|integrity|auth|esp|ah|md|pfs|prf|kdf|eap|ssl|tls|dh|rsa|dsa|modulus|bits|mppe\
         |mschap",
    )
    .ok()
});

/// Whether a line or a value may name cryptography by itself.
fn hinted(text: &str) -> bool {
    HINT.as_ref()
        .is_some_and(|hint| hint.is_match(text.as_bytes()))
}

/// Whether the name of a setting, or a name that settings stand under, may
/// have to do with cryptography.
fn name_hinted(name: &str) -> bool {
    NAME_HINT
        .as_ref()
        .is_some_and(|hint| hint.is_match(name.as_bytes()))
}

/// The value of a hash, with the name of its algorithm in front: the checksum
/// of a download, not a setting.
static CHECKSUM: LazyLock<Option<regex::Regex>> = LazyLock::new(|| {
    regex::Regex::new(
        "(?i)(?:md5|sha-?[0-9]{1,3}|blake[0-9a-z]*)[\"']?\\s*[-:=]\\s*[\"']?[a-z0-9+/_-]{27,}",
    )
    .ok()
});

/// What a file is, as far as this reader has to know.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// Not known to be anything else: it may hold settings
    Settings,
    /// A script of a shell: only what it assigns is a setting
    Script,
    /// Program code, a document, a log, a translation
    Other,
}

/// Endings of a copy or a template. What the file is, the ending before it
/// says.
static COPIES: &str =
    "in dist default example sample bak backup orig old save saved new prev tmpl tpl template j2 \
         erb rpmnew rpmsave rpmorig dpkg-old dpkg-new dpkg-dist ucf-old ucf-dist pacnew pacsave \
         disabled";

/// Endings of scripts of a shell.
static SCRIPTS: &str = "sh bash zsh ksh csh bat cmd";

/// Endings of program code, of documents, of data and logs, and of
/// translations.
static OTHERS: &str =
    "c h cc cpp cxx c++ hpp hh hxx inc m mm java kt kts scala groovy gradle py pyi pyx pxd pyw js \
         mjs cjs jsx ts mts cts tsx vue svelte rb rbs rbi rake gemspec go rs cs vb bas cls frm cbl \
         cob cpy pl pm pmod plx t php phtml lua tcl sql swift dart r jl hs ml mli elm erl hrl ex exs \
         clj cljs el lisp scm asm s ld awk fish ps1 psm1 psd1 vbs wsf cmake mk mak am ac m4 stp stpm \
         nse nsi nsh vim aug qml frag vert glsl hlsl cl cu f f90 f95 for pas adb ads d di nim zig v \
         sv vhd vhdl y l g4 proto thrift wat ino css scss less jsp asp aspx ipynb gir map patch diff \
         md markdown mkd rst adoc asciidoc asc htm html xhtml shtml docbook page tex texi texinfo \
         info rtf ps eps pod rdoc man roff tmac svg xsl xslt xsd dtd rng rnc ent ics vcf eml csv tsv \
         log srt ldif asn asn1 nfo po pot xlf xliff strings msg vmsg catkeys dic aff nlf lang \
         notifyrc desktop directory resx tmlanguage modulemap def lst alias \
         softdep symbols";

/// Names of files that are program code whatever their ending, and of the
/// patterns by which the command `file` tells files apart.
static CODE_NAMES: &str =
    "makefile gnumakefile rakefile gemfile jenkinsfile dockerfile vagrantfile cmakelists.txt \
         configure kconfig magic";

/// Names of documents, with any ending (`README`, `CHANGES.xml`).
static DOCUMENT_NAMES: &str =
    "readme news changes changelog authors contributors copying copyright license licence \
         licenses notice notices relnotes";

/// Names of documents when they have no ending: with one, the file may hold
/// settings (`install.properties`).
static BARE_DOCUMENT_NAMES: &str = "change history contributing credits todo install thanks faq \
     hacking maintainers bugs security";

/// Names of files with the texts of a program in one language, or with
/// examples for its documents, when they end in `properties`, `xml` or `json`
/// (`messages_fr.properties`).
static TEXT_NAMES: &str = "messages bundle strings resources labels examples";

/// Folders of documents and of translations.
static OTHER_FOLDERS: &str =
    "doc docs documentation man help licenses licences locale locales i18n l10n translations \
         lc_messages nls";

/// Outer elements of documents, drawings, schemas, translations and
/// descriptions of programs written in XML.
static OTHER_ELEMENTS: &str =
    "html svg xsl:stylesheet xs:schema xsd:schema schema ts xliff book article chapter refentry \
         section sect1 appendix part reference glossary component components rss feed mime-info ldml \
         helpset page";

/// Settings that are written in a program language, or in a file whose ending
/// is that of one: the names, exactly.
static SETTINGS_AS_CODE: &str =
    "gitlab.rb prosody.cfg.lua conf.lua prefs.js user.js objects.C objects_5_0.C menu.lst";

/// Programs that use cryptography by themselves, whatever their settings say:
/// the names of their files, and the program. Where no reader took anything from
/// such a file, the program is named: either no reader knows its settings, or
/// the file leaves them to the program.
static PROGRAMS: &[(&str, &str)] = &[
    ("named.conf named.conf.options named.conf.local", "BIND"),
    ("nsd.conf", "NSD"),
    ("unbound.conf", "Unbound"),
    ("pdns.conf recursor.conf", "PowerDNS"),
    ("knot.conf", "Knot DNS"),
    ("slapd.conf", "OpenLDAP"),
    ("sssd.conf", "SSSD"),
    ("exim.conf exim4.conf", "Exim"),
    ("sendmail.cf sendmail.mc submit.cf submit.mc", "sendmail"),
    ("imapd.conf", "Cyrus IMAP"),
    ("imapd-ssl pop3d-ssl esmtpd-ssl", "Courier"),
    ("opendkim.conf", "OpenDKIM"),
    ("fetchmailrc .fetchmailrc", "fetchmail"),
    ("muttrc .muttrc neomuttrc .neomuttrc", "Mutt"),
    ("msmtprc .msmtprc", "msmtp"),
    ("squid.conf", "Squid"),
    ("hitch.conf", "Hitch"),
    ("pound.cfg", "Pound"),
    ("cupsd.conf", "CUPS"),
    ("proftpd.conf", "ProFTPD"),
    ("pure-ftpd.conf", "Pure-FTPd"),
    ("radiusd.conf eap.conf", "FreeRADIUS"),
    ("tac_plus.conf", "TACACS+"),
    ("sip.conf pjsip.conf", "Asterisk"),
    ("turnserver.conf", "coturn"),
    ("murmur.ini mumble-server.ini", "Mumble"),
    ("ejabberd.yml", "ejabberd"),
    ("prosody.cfg.lua", "Prosody"),
    ("unrealircd.conf", "UnrealIRCd"),
    ("inspircd.conf", "InspIRCd"),
    ("torrc", "Tor"),
    ("tinc.conf", "tinc"),
    ("vtund.conf", "VTun"),
    ("pptpd.conf options.pptpd options.pptp", "PPTP"),
    ("xl2tpd.conf options.xl2tpd", "xl2tpd"),
    ("nrpe.cfg", "NRPE"),
    ("gpg.conf", "GnuPG"),
    ("crypttab", "the encrypted disks of a Linux system"),
    ("winscp.ini", "WinSCP"),
    ("notes.ini", "HCL Domino (Lotus Notes)"),
    ("qm.ini mqclient.ini", "IBM MQ"),
    ("ssh-server-config.xml ssh-broker-config.xml", "Tectia SSH"),
];

/// The same by the ending of the name.
static PROGRAMS_BY_ENDING: &[(&str, &str)] = &[
    ("ica", "Citrix"),
    ("rdp", "Remote Desktop of Microsoft"),
    ("mqsc", "IBM MQ"),
    ("pfl", "SAP"),
];

/// The same by the first lines, where the name says nothing: every word has
/// to be there.
static PROGRAMS_BY_START: &[(&[&str], &str)] = &[
    (&["#config-version=", "build"], "FortiOS (Fortinet)"),
    (&["# ", " by RouterOS "], "RouterOS (MikroTik)"),
    (&["#TMSH-VERSION:"], "BIG-IP (F5)"),
    (
        &["<config ", "urldb=\"paloaltonetworks\""],
        "PAN-OS (Palo Alto Networks)",
    ),
    (&["<pfsense>"], "pfSense"),
    (&["<opnsense>"], "OPNsense"),
    (
        &[" Configuration Editor; Created on release "],
        "a switch of HP",
    ),
];

/// Folders whose files are named after the program they serve and are read by
/// another one.
static FOLDERS_OF_OTHERS: &str = "sysusers.d tmpfiles.d sysctl.d modules-load.d modprobe.d \
     logrotate.d limits.d ld.so.conf.d cron.d system.d session.d polkit-1 selinux default";

/// The program that uses cryptography and that a settings file belongs to, by
/// the name of the file (without the endings of a copy) or its first lines.
fn program_of(rel: &str, name: &str, text: &str) -> Option<&'static str> {
    let name = without_copy_endings(name);
    let folder = rel.rsplit('/').nth(1).unwrap_or("");
    if name.eq_ignore_ascii_case("eap") && folder.to_ascii_lowercase().starts_with("mods-") {
        return Some("FreeRADIUS");
    }
    if name == "config" && folder == ".vnc" {
        return Some("a VNC server");
    }
    // What other programs keep under the name of a program: the account it
    // runs with, the folders it needs.
    if holds(FOLDERS_OF_OTHERS, folder) {
        return None;
    }
    let start = front(text, 1024);
    PROGRAMS
        .iter()
        .find(|(names, _)| holds(names, name))
        .or_else(|| {
            let (_, ending) = name.rsplit_once('.')?;
            PROGRAMS_BY_ENDING
                .iter()
                .find(|(own, _)| own.eq_ignore_ascii_case(ending))
        })
        .map(|(_, program)| *program)
        .or_else(|| {
            PROGRAMS_BY_START
                .iter()
                .find(|(words, _)| words.iter().all(|word| start.contains(word)))
                .map(|(_, program)| *program)
        })
}

/// Whether a list of lower-case words holds a word, in any case.
fn holds(list: &str, word: &str) -> bool {
    list.split_ascii_whitespace()
        .any(|w| w.eq_ignore_ascii_case(word))
}

/// A name without the endings of a copy or a template.
fn without_copy_endings(name: &str) -> &str {
    let mut stem = name;
    while let Some((before, ending)) = stem.rsplit_once('.') {
        if before.is_empty() || !holds(COPIES, ending) {
            break;
        }
        stem = before;
    }
    stem
}

/// What a file is by its name and the folders it is in.
fn kind_by_name(rel: &str, name: &str) -> Kind {
    let stem = without_copy_endings(name);
    // The grammar of an editor is JSON, and is program code.
    let stem = stem
        .strip_suffix(".tmlanguage.json")
        .map_or(stem, |_| "x.tmlanguage");
    let ending = match stem.rsplit_once('.') {
        Some((before, ending)) if !before.is_empty() => ending,
        _ => "",
    };
    // The first word of the name: `messages` of `messages_fr.properties`,
    // `license` of `LICENSE-MIT`.
    let word = stem
        .split(|c: char| !c.is_ascii_alphanumeric())
        .next()
        .unwrap_or("");
    let release_notes = stem.get(..13).is_some_and(|start| {
        start.eq_ignore_ascii_case("release-notes") || start.eq_ignore_ascii_case("release_notes")
    });
    let in_code = settings_as_code(rel);
    // Definitions of policies that come with the system: the one in force is
    // read.
    if rel
        .to_ascii_lowercase()
        .contains(super::services::system::SHIPPED)
    {
        return Kind::Other;
    }
    if (holds(OTHERS, ending) && !in_code)
        || holds(CODE_NAMES, stem)
        || holds(DOCUMENT_NAMES, word)
        || release_notes
        || (ending.is_empty() && holds(BARE_DOCUMENT_NAMES, stem))
        || (holds("properties xml json", ending) && holds(TEXT_NAMES, word))
        || in_folder_of_others(rel)
    {
        return Kind::Other;
    }
    if holds(SCRIPTS, ending) {
        return Kind::Script;
    }
    Kind::Settings
}

/// Whether a file is a document or program code by its name or its folder: what
/// it shows is an example, and no setting.
pub(super) fn is_a_document_or_code(rel: &str, name: &str) -> bool {
    kind_by_name(rel, name) == Kind::Other
}

/// Whether a file is in a folder of documents or translations.
fn in_folder_of_others(rel: &str) -> bool {
    let folders = rel.rsplit_once('/').map_or("", |(folders, _)| folders);
    folders.split('/').any(|f| holds(OTHER_FOLDERS, f))
}

/// Whether a file with the ending of program code holds settings, by its
/// name as it is written.
fn settings_as_code(rel: &str) -> bool {
    let name = without_copy_endings(rel.rsplit('/').next().unwrap_or(rel));
    SETTINGS_AS_CODE
        .split_ascii_whitespace()
        .any(|own| own == name)
}

/// Endings of [`OTHERS`] that settings in force have as well: a part of the
/// settings of a web server, a directory as text, the saved answers of a
/// device.
static OR_SETTINGS: &str = "inc ldif log csv tsv";

/// The first words of a manual page and of the completions of a shell.
const FIRST_WORDS_OF_TEXTS: [&str; 6] = ["#compdef", "#autoload", ".\\\"", "'\\\"", ".TH ", ".Dd "];

/// Programs that run a script by its first line.
static INTERPRETERS: &str = "sh bash dash ash ksh mksh zsh csh tcsh fish awk gawk sed perl python \
     ruby node nodejs php lua tclsh wish rscript pwsh";

/// Whether the settings in a file are told of and not made there: the file is
/// a document, program code or a script, by its name, its folder or its first
/// line. Nothing in it says that they are in force anywhere.
pub(super) fn tells_of_settings(rel: &str, head: &[u8]) -> bool {
    // The settings of a system that is kept in a folder of documents are not
    // told of: what counts is what stands around the file in that system.
    let own = rel.rfind("/etc/").and_then(|at| rel.get(at + 5..));
    let own = own.or_else(|| rel.strip_prefix("etc/")).unwrap_or(rel);
    let name = own.rsplit(['/', '\\']).next().unwrap_or(own);
    let ending = without_copy_endings(name)
        .rsplit_once('.')
        .map_or("", |n| n.1);
    if !holds(OR_SETTINGS, ending) && kind_by_name(own, name) != Kind::Settings {
        return true;
    }
    let first = head.split(|b| *b == b'\n').next().unwrap_or(head);
    let first = String::from_utf8_lossy(first.get(..first.len().min(200)).unwrap_or(first));
    if let Some(program) = first.strip_prefix("#!") {
        return program
            .split(|c: char| c.is_whitespace() || c == '/')
            .map(|word| word.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.'))
            .any(|word| holds(INTERPRETERS, word));
    }
    FIRST_WORDS_OF_TEXTS.iter().any(|w| first.starts_with(w))
}

/// Whether a file is a script of a shell, by its name or by its first line,
/// and in no folder of documents.
pub(super) fn is_script_of_a_shell(rel: &str, head: &[u8]) -> bool {
    let name = rel.rsplit(['/', '\\']).next().unwrap_or(rel);
    match kind_by_name(rel, name) {
        Kind::Script => true,
        Kind::Other => false,
        Kind::Settings => {
            head.starts_with(b"#!")
                && kind_by_content(&String::from_utf8_lossy(
                    head.get(..head.len().min(200)).unwrap_or(head),
                )) == Kind::Script
        }
    }
}

/// Whether the name of a file says that it tells about a program: `README`,
/// `CHANGES`, `NEWS.md`.
pub(super) fn is_document_name(name: &str) -> bool {
    let word = name.split(|c: char| !c.is_ascii_alphanumeric()).next();
    word.is_some_and(|word| holds(DOCUMENT_NAMES, word))
}

/// What a file is by its first lines, when its name does not say it.
fn kind_by_content(head: &str) -> Kind {
    if let Some(rest) = head.strip_prefix("#!") {
        let line = rest.lines().next().unwrap_or("");
        let program = line
            .split(|c: char| c.is_whitespace() || c == '/')
            .find(|w| !w.is_empty() && !matches!(*w, "usr" | "bin" | "local" | "env" | "-S"))
            .unwrap_or("");
        return if program.ends_with("sh") {
            Kind::Script
        } else {
            Kind::Other
        };
    }
    if FIRST_WORDS_OF_TEXTS
        .iter()
        .any(|start| head.starts_with(start))
    {
        return Kind::Other;
    }
    // A definition in ASN.1 or of a grammar.
    if head.lines().take(400).any(|line| line.contains("::=")) {
        return Kind::Other;
    }
    let mut shell = 0;
    let mut code = 0;
    for line in head.lines().take(400) {
        let line = line.trim();
        if matches!(line, "fi" | "esac" | "done" | ";;" | "then" | "do")
            || line.ends_with("; then")
            || line.ends_with("; do")
            || line.ends_with("()")
            || line.ends_with("() {")
            || line.starts_with("local ")
        {
            shell += 1;
        }
        if [
            "#include ",
            "#define ",
            "def ",
            "function ",
            "public ",
            "private ",
            "return ",
            "const ",
            "func ",
            "use strict",
            "my $",
            "import java",
            "static ",
            "pkg ",
        ]
        .iter()
        .any(|start| line.starts_with(start))
        {
            code += 1;
        }
    }
    match (shell, code) {
        (2.., _) => Kind::Script,
        (_, 3..) => Kind::Other,
        _ => Kind::Settings,
    }
}

/// What a document that lists the parts of something says of itself at its
/// top, in JSON.
#[derive(serde::Deserialize)]
struct Top {
    /// CycloneDX: an SBOM or a CBOM
    #[serde(rename = "bomFormat")]
    bom: Option<String>,
    /// SPDX 2
    #[serde(rename = "spdxVersion")]
    spdx: Option<String>,
    /// SPDX 3
    #[serde(rename = "@context")]
    context: Option<serde_json::Value>,
    /// SARIF, the findings of a tool
    #[serde(rename = "$schema")]
    schema: Option<String>,
    /// The first line of our own lines in JSON
    record: Option<String>,
}

/// Whether a text is itself a list of software, of cryptography or of
/// findings: an SBOM or a CBOM in CycloneDX or SPDX, a file in SARIF, or an
/// output of this tool. It describes something and sets nothing, so what it
/// names is not used here because it stands there.
fn is_a_list(text: &str) -> bool {
    let text = text.trim_start();
    if !text.starts_with('{') {
        // CycloneDX in XML, and SPDX as text.
        let start = front(text, 2048);
        return start.starts_with('<') && start.contains("cyclonedx.org/schema/bom")
            || start.starts_with("SPDXVersion: SPDX-");
    }
    let first = text.lines().next().unwrap_or_default();
    let whole = serde_json::from_str::<Top>(text);
    let Ok(top) = whole.or_else(|_| serde_json::from_str::<Top>(first)) else {
        return false;
    };
    let says = |value: Option<String>, word: &str| value.is_some_and(|value| value.contains(word));
    says(top.bom, "CycloneDX")
        || says(top.spdx, "SPDX-")
        || top
            .context
            .is_some_and(|context| context.to_string().contains("spdx.org"))
        || says(top.schema, "sarif")
        || says(top.record, "scan")
}

/// What the reports say of the files that are lists themselves. `None` when
/// there is none.
#[must_use]
pub fn lists_statement(count: u64, first: &[String]) -> Option<String> {
    let (files, named) = match count {
        0 => return None,
        1 => ("1 file is itself a list".to_string(), String::new()),
        n => (
            format!("{n} files are themselves lists"),
            "the first of them ".to_string(),
        ),
    };
    let place = first
        .first()
        .map(|path| format!(" ({named}{path})"))
        .unwrap_or_default();
    Some(format!(
        "{files} of software, cryptography or findings{place}, such as an SBOM or a CBOM. What \
         such a file names is not counted as used here. `qnsqy-cbom assess` judges a CBOM."
    ))
}

/// Read one file. Does nothing when another reader found something in it.
pub fn read(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    // What another reader did not understand it says more exactly.
    if !out.assets.is_empty()
        || out.not_understood.is_some()
        || out.answers_read
        || view.size() == 0
        || !looks_like_text(view.head())
    {
        return Ok(());
    }
    let mut kind = kind_by_name(view.rel(), view.name());
    // Program code in a language that no reader knows, also one with the name
    // of a program or a document, and not in a folder of documents.
    // The same where only the calls of a few libraries are known, and none of
    // them stands in the file.
    let documents = in_folder_of_others(view.rel());
    let foreign = (out.code_not_read.is_some() || out.code_by_libraries) && !documents;
    if !documents && keys::may_be_one(view.ext()) {
        let data = view.full(cx.limits.max_file_bytes)?.unwrap_or(&[]);
        if let Some(line) = std::str::from_utf8(data).ok().and_then(keys::line_of) {
            let what = ALGORITHM;
            out.not_understood = Some(Unread::Names { line, what });
            return Ok(());
        }
    }
    if kind == Kind::Other && !foreign {
        return Ok(());
    }
    // Names, versions and checksums of packages: another reader takes them.
    let packages = super::packages::names_packages(view);
    if packages == Some(true) {
        return Ok(());
    }
    let (rel, name) = (view.rel().to_string(), view.name().to_string());
    let place = view.place().to_string();
    // Of a file over the limit, the first part is looked at.
    let whole = view.size() <= cx.limits.max_file_bytes;
    let data = if whole {
        view.full(cx.limits.max_file_bytes)?.unwrap_or(&[])
    } else {
        view.head()
    };
    if data.contains(&0) {
        return Ok(());
    }
    let start = String::from_utf8_lossy(data.get(..data.len().min(1024)).unwrap_or(data));
    let program = program_of(&place, &name, &start);
    let may_name = program.is_some()
        || HINT.as_ref().is_some_and(|hint| hint.is_match(data))
        || (foreign && foreign::may_name(data))
        || places::may_stand_in(data);
    if !may_name {
        return Ok(());
    }
    let mut decoded = Zeroizing::new(String::new());
    let text = match std::str::from_utf8(data) {
        Ok(text) => text,
        Err(_) => {
            // Reserved once, so that no copy is left behind.
            decoded.reserve(data.len().saturating_mul(3));
            for chunk in data.utf8_chunks() {
                decoded.push_str(chunk.valid());
                if !chunk.invalid().is_empty() {
                    decoded.push(char::REPLACEMENT_CHARACTER);
                }
            }
            decoded.as_str()
        }
    };
    // What another reader understood, and what is not in use. The places are
    // those of the text as it is, and taking their words out moves nothing.
    let masked = (!out.left_out.is_empty()).then(|| without_places(text, &out.left_out));
    let off = masked.is_some() || !out.off_lines.is_empty();
    let without = without_lines(text, &mut out.off_lines);
    let text = without.as_ref().map_or(text, |text| text.as_str());
    if kind == Kind::Settings && is_a_list(text) {
        out.is_a_list = true;
        return Ok(());
    }
    if foreign && !settings_as_code(&rel) {
        let mut look = Look::default();
        // A language that is read for the calls of a few libraries goes by the
        // ending of its files.
        let ending = name.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
        let language = out.code_not_read.unwrap_or(&ending);
        if language == foreign::NOTEBOOK {
            look.notebook(text);
        } else {
            look.code(text, language);
        }
        if kind == Kind::Script {
            look.script(text);
        }
        out.not_understood = look
            .result()
            .map(|(line, what)| Unread::Names { line, what });
        return Ok(());
    }
    if kind == Kind::Settings && program.is_none() && !settings_as_code(&rel) {
        let mut end = text.len().min(64 * 1024);
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        kind = kind_by_content(text.get(..end).unwrap_or(""));
        if kind == Kind::Other {
            return Ok(());
        }
    }
    // Program code that was read for its calls is no settings file. A script
    // may be one, by what it assigns, and its commands are all that was read.
    if out.code_read && kind != Kind::Script && !settings_as_code(&rel) {
        return Ok(());
    }
    let masked = masked.map(|text| without_lines(&text, &mut out.off_lines).unwrap_or(text));
    let text = masked.as_ref().map_or(text, |text| text.as_str());
    let mut look = Look {
        packages: packages.is_some(),
        ..Look::default()
    };
    let start = text.trim_start();
    if let Some(rest) = super::services::programs::git_not_read(&place, text) {
        look.lines(&rest);
    } else if kind == Kind::Script {
        look.script(text);
    } else if start.starts_with('<') && !start.starts_with("<<") && xml_like(start) {
        look.xml(text);
    } else if starts_json(start) {
        look.json(text);
        // A comment without an end: what stands there may have been a setting.
        out.partly_read |= look
            .left_off
            .and_then(|at| text.get(at..))
            .is_some_and(json_names_some);
    } else {
        look.lines(text);
    }
    out.not_understood = look
        .result()
        .map(|(line, what)| Unread::Names { line, what })
        // A file with nothing but comments sets nothing.
        .or(program.filter(|_| look.others > 0 && !off).map(Unread::Of));
    Ok(())
}

/// A text without the lines of settings that another reader understood and
/// that are off, each other line where it was. `None` where there are none.
fn without_lines(text: &str, off: &mut [(u32, u32)]) -> Option<Zeroizing<String>> {
    if off.is_empty() {
        return None;
    }
    off.sort_unstable();
    let mut off = off.iter().peekable();
    // Reserved once, so that no copy is left behind.
    let mut rest = Zeroizing::new(String::with_capacity(text.len()));
    // The last line up to which all is off.
    let mut until = 0;
    for (number, line) in (1u32..).zip(text.split_inclusive('\n')) {
        while let Some((_, last)) = off.next_if(|(first, _)| *first <= number) {
            until = until.max(*last);
        }
        if number > until {
            rest.push_str(line);
        } else if line.ends_with('\n') {
            rest.push('\n');
        }
    }
    Some(rest)
}

/// Whether a part of a document in XML names cryptography, for a reader that
/// has read the rest of it. How many sentences stand beside it does not count.
pub(super) fn xml_names_some(text: &str) -> bool {
    let mut look = Look::default();
    look.xml(text);
    look.first.or(look.used).is_some()
}

/// The same for a part of a document in JSON.
pub(super) fn json_names_some(text: &str) -> bool {
    let mut look = Look::default();
    look.json(text);
    look.first.or(look.used).is_some()
}

/// A text in which the words at some places say nothing: a letter `x` stands
/// for each letter and number there. The signs, the lines and everything else
/// stay as they are, so that what stands beside such a place is looked at as
/// before.
fn without_places(text: &str, places: &[Range<usize>]) -> Zeroizing<String> {
    let mut places = places.to_vec();
    places.sort_by_key(|place| place.start);
    let mut places = places.into_iter().peekable();
    let mut left = Zeroizing::new(String::with_capacity(text.len()));
    let mut end = 0;
    for (at, sign) in text.char_indices() {
        while let Some(place) = places.next_if(|place| place.start <= at) {
            end = end.max(place.end);
        }
        let says_nothing = at < end && sign.is_ascii_alphanumeric();
        left.push(if says_nothing { 'x' } else { sign });
    }
    left
}

/// Whether a text that starts with `<` is XML, and not the settings of a web
/// server (`<VirtualHost *:443>`, or `<Global>` with one setting on each
/// line below it).
fn xml_like(start: &str) -> bool {
    let (inside, after) = tag_end(start.get(1..).unwrap_or(""));
    let content = after.split('<').next().unwrap_or("");
    inside.starts_with(['?', '!'])
        || inside.ends_with('/')
        || inside.contains('=')
        || (!inside.contains(char::is_whitespace)
            && content.lines().filter(|l| !l.trim().is_empty()).count() <= 1)
}

/// Whether a text is JSON, also behind comments (`appsettings.json`).
fn starts_json(start: &str) -> bool {
    let mut rest = start;
    while rest.starts_with("//") || rest.starts_with("/*") {
        let end = if rest.starts_with("//") { "\n" } else { "*/" };
        rest = rest
            .get(2..)
            .and_then(|rest| rest.split_once(end))
            .map_or("", |(_, behind)| behind.trim_start());
    }
    rest.starts_with('{') || starts_a_json_list(rest)
}

/// Whether a text is a list in JSON, and not a section (`[name]`).
fn starts_a_json_list(start: &str) -> bool {
    start.strip_prefix('[').is_some_and(|rest| {
        matches!(
            rest.trim_start().bytes().next(),
            Some(b'{' | b'[' | b'"' | b']')
        )
    })
}

/// A name without anything but its letters and digits, in lower case:
/// `min-tls_Version` is `mintlsversion`.
fn flat(name: &str) -> String {
    name.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// What the value of a setting has to be for the setting to count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Wants {
    /// Anything that is not "off"
    Any,
    /// A size of a key in bits
    Size,
    /// A Diffie-Hellman group, by number or name
    Group,
    /// The number of a version of SSL or TLS
    Version,
    /// A version, or its place in the list of a browser: 0 is SSL 3.0
    Limit,
    /// "On": a switch of TLS says that it is used, and not how
    On,
    /// The place of a certificate or a key
    Place,
    /// Whatever the value is, also "off"
    Always,
}

impl Wants {
    /// What a setting with such a value names.
    fn names(self) -> &'static str {
        match self {
            Self::On | Self::Place => USE,
            _ => SETTING,
        }
    }
}

// The words in the names of settings, by what a value has to be.
const ANY: &str =
    "ciphersuite cipherspec cipherlist cipherstring cipheralg cipherpref cipherconfig \
         cipherorder sslcipher tlscipher sslciph encryptmethod encryptionmethod encryptionlevel \
         encryptiontype encryptionalg encalg cryptmethod cryptalg digestalg hashalg hashmethod \
         signaturealg keyalg macalg kexalg authalg  md5crypt sslpolicy tlspolicy \
         sslprotocol tlsprotocol dhparam insecureskipverify";
const SIZE: &str = "keysize keylength keylen keybits rsabits dsabits defaultbits modulussize \
     dhbits";
const GROUP: &str = "dhgroup dhgrp pfsgroup";
const VERSION: &str =
    "sslversion tlsversion sslmin tlsmin sslmax tlsmax minssl mintls maxssl maxtls minimumssl \
         minimumtls";
// The whole name, and not with a word behind it: `ssl` is a switch, and
// `sslcontext` is not.
const SWITCH: &str = "ssl tls starttls usessl usetls usestarttls enablessl enabletls sslenable \
     sslenabled tlsenable tlsenabled sslengine tlsengine sslrequired tlsrequired requiressl \
     requiretls forcessl forcetls tlsverify sslon tlson actionsendstreamdrivermode \
     inputtcpserverstreamdrivermode";
const PLACE: &str = "sslcert tlscert sslkey tlskey certfile certificatefile certpath \
     certificatepath servercert serverkey keyfile keypath privatekeyfile pemfile keystorefile \
     keystorepath keystorelocation httpsport";
const WEAK: &str = "weakssl weaktls weakcipher weakcrypt weakkey weakhash weakalg weakenc \
     weakdh strongcrypt strongcipher";

/// Whether a name holds one of these words: without one, [`setting`] knows
/// nothing of it. All of them are looked for in one go.
static MAY_BE_A_SETTING: LazyLock<Option<regex::Regex>> = LazyLock::new(|| {
    let words: Vec<&str> = [ANY, SIZE, GROUP, VERSION, PLACE, WEAK]
        .into_iter()
        .flat_map(str::split_ascii_whitespace)
        // Each of the switches holds one of these.
        .chain(["ssl", "tls", "cipher", "streamdrivermode"])
        .collect();
    regex::Regex::new(&words.join("|")).ok()
});

/// Whether the name of a setting (as [`flat`] gives it, the names it stands
/// under in front) is one for TLS, a cipher or a key.
fn setting(name: &str) -> Option<Wants> {
    let may_be = MAY_BE_A_SETTING.as_ref();
    if may_be.is_some_and(|words| !words.is_match(name)) {
        return None;
    }
    // "openssl.version" is the version of a program.
    let mut name = name.to_string();
    for library in [
        "openssl",
        "libressl",
        "boringssl",
        "wolfssl",
        "gnutls",
        "rustls",
        "mbedtls",
    ] {
        if name.contains(library) {
            name = name.replace(library, "");
        }
    }
    let within = |list: &str| list.split_ascii_whitespace().any(|w| name.contains(w));
    // Whom a program trusts says nothing of its own cryptography.
    let trust = ["cacert", "cafile", "capath", "trust", "rootcert"]
        .iter()
        .any(|word| name.contains(word));
    if within(WEAK) {
        Some(Wants::Always)
    } else if name.ends_with("tlsversionmin") || name.ends_with("tlsversionmax") {
        Some(Wants::Limit)
    } else if within(GROUP) {
        Some(Wants::Group)
    } else if within(SIZE) {
        Some(Wants::Size)
    } else if within(VERSION) {
        Some(Wants::Version)
    } else if within(ANY)
        || matches!(name.as_str(), "cipher" | "ciphers")
        || name.ends_with("ciphers")
    {
        Some(Wants::Any)
    } else if holds(SWITCH, &name) {
        Some(Wants::On)
    } else if within(PLACE) && !trust {
        Some(Wants::Place)
    } else {
        None
    }
}

/// The same for a name that says it only together with the name it stands
/// under: `min_version` under `tls`. A switch (`tls`) with other names below
/// it is the name of a part.
fn setting_under(under: &str, name: &str) -> Option<Wants> {
    if under.is_empty() || setting(under).is_some_and(|wants| wants != Wants::On) {
        return None;
    }
    setting(&format!("{under}{name}"))
}

/// Whether the value of a setting is what the setting needs to count.
fn meets(value: &str, wants: Wants) -> bool {
    // An option of a command is no value (`--digest-algo --define`).
    if value.starts_with("--") {
        return false;
    }
    let path = value.starts_with(['/', '\\', '~', '$', '%', '.']);
    let value = value.trim_matches(|c: char| !c.is_ascii_alphanumeric());
    if value.is_empty() || value.len() > 200 {
        return false;
    }
    let number = value.parse::<u32>().ok();
    match wants {
        Wants::Any => ![
            "0",
            "no",
            "none",
            "null",
            "nil",
            "off",
            "false",
            "disable",
            "disabled",
            "never",
            "undefined",
        ]
        .iter()
        .any(|off| value.eq_ignore_ascii_case(off)),
        Wants::Size => number.is_some_and(|n| {
            holds(
                "40 56 64 80 112 128 160 168 192 224 256 384 448 512 521",
                value,
            ) || ((768..=16_384).contains(&n) && n % 256 == 0)
        }),
        Wants::Group => {
            number.is_some_and(|n| (1..=31).contains(&n) || n >= 512)
                || algorithm(value)
                || value.to_ascii_lowercase().starts_with("group")
        }
        Wants::Version => {
            matches!(
                value,
                "1.0" | "1.1" | "1.2" | "1.3" | "3.0" | "3.1" | "3.2" | "3.3" | "3.4"
            ) || Version::parse(value).is_some()
        }
        Wants::Limit => {
            matches!(value, "0" | "1" | "2" | "3" | "4") || meets(value, Wants::Version)
        }
        Wants::On => holds(
            "1 yes on true enable enabled require required mandatory always force forced optional \
             opportunistic",
            value,
        ),
        Wants::Place => {
            path || value.rsplit_once('.').is_some_and(|(_, ending)| {
                holds(
                    "pem crt cer cert der key p12 pfx jks keystore bcfks",
                    ending,
                )
            })
        }
        Wants::Always => true,
    }
}

/// Whether the name of a setting says that its value is an algorithm.
fn takes_an_algorithm(name: &str) -> bool {
    const WITHIN: &str =
        "algo cipher ciph digest hash crypt encr proposal transform validation hmac signature \
             signing kex password passwd integrity keytype key-type key_type auth";
    const WHOLE: &str = "enc esp ah md mac macs sig pfs prf kdf eap login";
    // The shortest word of the lists has two letters.
    if name.len() < 2 {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    !lower.contains("checksum")
        && (WITHIN.split_ascii_whitespace().any(|w| lower.contains(w))
            || lower
                .split(|c: char| !c.is_ascii_alphanumeric())
                .any(|piece| holds(WHOLE, piece)))
}

/// Whether a word is the name of an algorithm.
fn algorithm(word: &str) -> bool {
    let word = word.trim_matches(|c: char| !c.is_ascii_alphanumeric());
    if !(3..=64).contains(&word.len()) || !word.bytes().any(|b| b.is_ascii_alphabetic()) {
        return false;
    }
    let known = |name: &str| name.len() >= 3 && names::parse(name).is_some();
    // `des-md5`: a cipher and a hash in one word.
    let mut parts = word.split(['-', '_', '/']);
    known(word.strip_prefix("ssl/").unwrap_or(word))
        || (parts.next().is_some_and(known) && parts.next().is_some_and(known))
}

/// Whether a word is the name of a hash or a cipher and nothing else, so that
/// it counts with no name of a setting beside it. Words that also mean
/// something else are left out: AES is a firm and a kind of pen, `rc2` is the
/// second candidate of a release, and Unicode has a blowfish and a camellia.
fn plain_algorithm(word: &str) -> bool {
    const STARTS: &str = "md4 md5 sha1 sha-1 sha224 sha-224 sha256 sha-256 sha384 sha-384 sha512 \
         sha-512 3des des-cbc des-ede des3 rc4- aes1 aes2 aes-1 aes-2 hmac- ripemd160 blowfish- \
         twofish- camellia- camellia1 camellia2 modp";
    let word = word.trim_matches(|c: char| !c.is_ascii_alphanumeric());
    let lower = word.to_ascii_lowercase();
    // `md5_ctx` is a name in program code.
    if word.contains('_') {
        return false;
    }
    (word == "RC4"
        || STARTS
            .split_ascii_whitespace()
            .any(|start| lower.starts_with(start)))
        && algorithm(word)
}

/// Whether a line switches an algorithm on or off by its name:
/// `md5.collision_resistance = "never"`.
fn switches_an_algorithm(list: &[Word<'_>]) -> bool {
    match list {
        [name, value, ..] if name.names => {
            let own = name.text.split('.').next().unwrap_or("");
            plain_algorithm(own)
                && holds(
                    "yes no on off true false always never allow allowed deny denied enable enabled \
                     disable disabled",
                    value.text,
                )
        }
        _ => false,
    }
}

/// Whether a text names a version of SSL or TLS: `SSLv3`, `TLSv1.1`,
/// `tls1_0`, `VersionTLS10`, `Tls11`, `TLS-1-0`, `TLS 1.2`.
fn names_a_version(text: &str) -> bool {
    let bytes = text.as_bytes();
    let byte = |at: usize| bytes.get(at).copied().unwrap_or(b'\n');
    for (at, three) in bytes.windows(3).enumerate() {
        let ssl = three.eq_ignore_ascii_case(b"ssl");
        if !ssl && !three.eq_ignore_ascii_case(b"tls") {
            continue;
        }
        let before = bytes.get(..at).unwrap_or(&[]);
        let joined = before
            .last()
            .is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'\\'));
        // `VersionTLS10`, `NoSSLv3`, `AllowSSL3`.
        let after_a_word = [
            &b"version"[..],
            b"no",
            b"allow",
            b"enable",
            b"disable",
            b"use",
            b"support",
            b"min",
            b"max",
        ]
        .iter()
        .any(|word| {
            before.len() >= word.len()
                && before
                    .get(before.len() - word.len()..)
                    .is_some_and(|end| end.eq_ignore_ascii_case(word))
        });
        if joined && !after_a_word {
            continue;
        }
        let mut next = at + 3;
        if byte(next).eq_ignore_ascii_case(&b'v') {
            next += 1;
        }
        let spaced = byte(next) == b' ';
        if matches!(byte(next), b'-' | b'_' | b'.' | b' ') {
            next += 1;
        }
        let major = byte(next);
        if !matches!((ssl, major), (true, b'2' | b'3') | (false, b'1')) {
            continue;
        }
        next += 1;
        let mut minor = false;
        let gap = usize::from(matches!(byte(next), b'.' | b'_' | b'-'));
        let digit = byte(next + gap);
        // SSLv23 is a name of OpenSSL for "any version".
        let known = if ssl {
            digit == b'0' || (gap == 0 && major == b'2' && digit == b'3')
        } else {
            (b'0'..=b'3').contains(&digit)
        };
        if known && !byte(next + gap + 1).is_ascii_alphanumeric() {
            minor = true;
            next += gap + 1;
        }
        if spaced && !minor {
            continue;
        }
        let (end, more) = (byte(next), byte(next + 1));
        let goes_on = end.is_ascii_alphanumeric()
            || (end == b'.' && more.is_ascii_alphanumeric())
            || (matches!(end, b'-' | b'_')
                && more.is_ascii_alphabetic()
                && !bytes
                    .get(next + 1..)
                    .is_some_and(|rest| rest.starts_with(b"method")));
        if !goes_on {
            return true;
        }
    }
    false
}

/// Whether a word is the name of a TLS cipher suite.
fn names_a_suite(word: &str) -> bool {
    let word = word.trim_matches(|c: char| !c.is_ascii_alphanumeric());
    if !(7..=80).contains(&word.len()) || !word.contains(['-', '_']) {
        return false;
    }
    let shape = word.contains("_WITH_")
        || word.starts_with("TLS_")
        || ["SHA", "SHA256", "SHA384", "MD5", "POLY1305", "CCM", "CCM8"]
            .iter()
            .any(|end| word.ends_with(end));
    shape
        && match tls_names::suite_name(word) {
            Some(SuiteName::Read(..)) => true,
            Some(SuiteName::NotRead(..)) => word.contains("_WITH_"),
            None => false,
        }
}

/// Whether a text is a sentence, or part of one, and not a setting.
fn sentence(text: &str) -> bool {
    // Small words of English, French, German, Spanish and Portuguese. "des" is
    // not among them: it is a cipher too.
    const SMALL: &str =
        "a an and are be been can cannot could does has have is it its may must not \
         of or should that the their there these they this was we were when which will would you \
         your le la les une est pas du dans pour que der die das und ist nicht eine einen von mit \
         el los las una por para con uma dos";
    if text.split_whitespace().nth(3).is_none() {
        return false;
    }
    // A block of settings on one line: `protocol ospf a { area 0 { ... }; };`
    if text.contains(" { ") || text.contains("};") {
        return false;
    }
    let mut words = 0_u32;
    let mut small = false;
    for word in text.split_whitespace().take(MAX_WORDS) {
        // An option of a command (`-A hmac-md5`) is no word.
        if word.len() > 1 && word.starts_with('-') {
            continue;
        }
        let word = word.trim_matches(|c: char| c.is_ascii_punctuation());
        let plain = !word.is_empty()
            && word.chars().all(|c| c.is_alphabetic() || c == '\'')
            && !word.chars().skip(1).any(char::is_uppercase);
        if plain {
            words += 1;
            // None of the small words is longer than six letters.
            small = small || (word.len() <= 6 && holds(SMALL, word));
        }
        if words >= 4 && small {
            return true;
        }
    }
    false
}

/// One word of a line, with the sign that follows it.
#[derive(Debug, Clone, Copy)]
struct Word<'a> {
    text: &'a str,
    /// The word is a name with its value behind it: `=`, `:` or `(` follows
    names: bool,
}

/// The words of a line: cut at white space and at the signs that stand
/// between names and values.
fn words(line: &str) -> Vec<Word<'_>> {
    let sign = |c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '=' | ','
                    | ';'
                    | ':'
                    | '|'
                    | '"'
                    | '\''
                    | '['
                    | ']'
                    | '('
                    | ')'
                    | '{'
                    | '}'
                    | '<'
                    | '>'
                    | '+'
                    | '!'
                    | '&'
            )
    };
    let mut out: Vec<Word<'_>> = Vec::new();
    let mut rest = line;
    while out.len() < MAX_WORDS {
        rest = rest.trim_start_matches(sign);
        if rest.is_empty() {
            break;
        }
        let end = rest.find(sign).unwrap_or(rest.len());
        let (text, after) = (rest.get(..end).unwrap_or(""), rest.get(end..).unwrap_or(""));
        let next = after.trim_start_matches(|c: char| c.is_whitespace() || matches!(c, '"' | '\''));
        out.push(Word {
            text,
            names: next.starts_with(['=', ':', '(']),
        });
        rest = after;
    }
    out
}

/// The part of a text up to a number of bytes, cut between characters.
fn front(text: &str, most: usize) -> &str {
    let mut end = text.len().min(most);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text.get(..end).unwrap_or("")
}

/// Names under which a text says what is possible, explains, or gives the
/// checksums of other files: they set nothing.
fn sets_nothing(name: &str) -> bool {
    holds(
        "enum enumnames enumdescriptions example examples description documentation title pattern \
         match comment summary checksum checksums digests hashes shasum",
        name,
    )
}

/// Whether a value describes the form of a setting, as a schema or the
/// description of a service does (`"type": "string"`), and sets nothing.
fn describes(name: &str, value: &str) -> bool {
    holds("shape $ref", name)
        || (holds("type", name)
            && holds(
                "string structure object array list map integer number boolean long float double \
                 blob timestamp null",
                value,
            ))
}

/// What was seen of a file so far.
#[derive(Debug, Default)]
struct Look {
    /// Where a comment in JSON begins that has no end
    left_off: Option<usize>,
    /// The first line that names cryptography, and what it names
    first: Option<(u64, &'static str)>,
    /// The first line that only says that some is used ([`USE`]), or takes in
    /// a library of it
    used: Option<(u64, &'static str)>,
    /// Lines and values that are sentences or describe a setting
    sentences: u64,
    /// All other lines and values
    others: u64,
    /// The file names packages, which another reader takes
    packages: bool,
    /// The setting that was looked at last, with the names it stands under.
    /// A list can hold a million values of one setting.
    last: Option<Asked>,
}

/// What a setting says by its names alone.
#[derive(Debug)]
struct Asked {
    under: String,
    name: String,
    /// Whether its value is an algorithm
    algorithm: bool,
    wants: Option<Wants>,
}

impl Asked {
    fn new(under: &str, name: &str) -> Self {
        let own = flat(name);
        Self {
            under: under.to_string(),
            name: name.to_string(),
            algorithm: takes_an_algorithm(name) || takes_an_algorithm(under),
            wants: setting(&own).or_else(|| setting_under(&flat(under), &own)),
        }
    }
}

/// Whether a value is the version of a package, or a range of versions, as
/// the files of npm, Cargo, Composer, Maven and others write it: `^1.2.0`,
/// `>=1.2,<2`, `1.x`, `*`, `workspace:*`, `{ version = "1", ... }`.
fn is_a_version(name: &str, value: &str) -> bool {
    let value = value.trim();
    // The version of a protocol is written in the same way.
    let of_a_protocol = matches!(value, "1.0" | "1.1" | "1.2" | "1.3") && {
        let name = flat(name);
        name.contains("tls") || name.contains("ssl")
    };
    if of_a_protocol {
        return false;
    }
    if value == "*"
        || value.starts_with('{') && value.contains("version")
        || [
            "workspace:",
            "npm:",
            "file:",
            "link:",
            "catalog:",
            "git+",
            "github:",
        ]
        .iter()
        .any(|start| value.starts_with(start))
    {
        return true;
    }
    let number = value.trim_start_matches(['^', '~', '<', '>', '=', '!', 'v', '[', '(', ' ']);
    number.starts_with(|c: char| c.is_ascii_digit())
        && number.contains('.')
        && number
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".-+*<>=,|^~! _[]()".contains(c))
}

impl Look {
    /// What the outputs list, if anything. A text with many sentences is a
    /// document that shows settings.
    fn result(&self) -> Option<(u64, &'static str)> {
        self.first
            .or(self.used)
            .filter(|_| self.sentences.saturating_mul(3) <= self.others)
    }

    fn found(&mut self, line: u64, names: &'static str) {
        let place = if names == USE || names == foreign::LIBRARY {
            &mut self.used
        } else {
            &mut self.first
        };
        if place.is_none() {
            *place = Some((line, names));
        }
    }

    /// One setting: its name, the name it stands under, and its value.
    fn pair(&mut self, line: u64, under: &str, name: &str, value: &str) {
        let value = front(value.trim(), MAX_PIECE);
        if value.is_empty() || (self.packages && is_a_version(name, value)) {
            return;
        }
        if sentence(value) || describes(name, value) {
            self.sentences += 1;
            return;
        }
        self.others += 1;
        // A certificate or a key says less than the others: once is enough.
        let once = self.first.is_none() && self.used.is_none();
        let place = once.then(|| places::given(under, name, value)).flatten();
        let looked_at = place.is_some() || hinted(value) || name_hinted(name) || name_hinted(under);
        if self.first.is_some() || !looked_at {
            return;
        }
        // `(?` and `\\\\` stand in a pattern for a search, and the second one
        // in a path of Windows too.
        let pattern = value.contains("(?") || (place.is_none() && value.contains("\\\\"));
        if pattern || sets_nothing(name) || sets_nothing(under) {
            return;
        }
        let asked = match self.last.take() {
            Some(last) if last.under == under && last.name == name => last,
            _ => Asked::new(under, name),
        };
        let names = value_names(&asked, value).or(place);
        self.last = Some(asked);
        if let Some(names) = names {
            self.found(line, names);
        }
    }

    /// A text with one setting on a line.
    fn lines(&mut self, text: &str) {
        let mut in_comment = false;
        // The name of the section, and whether it has to do with cryptography.
        let mut section = (String::new(), false);
        // The same for the names that the lines stand under, by how far they
        // are indented.
        let mut above: Vec<(usize, (String, bool))> = Vec::new();
        for (index, whole) in text.lines().enumerate() {
            let number = index as u64 + 1;
            let mut line = front(whole.trim(), MAX_PIECE);
            if in_comment {
                match line.split_once("*/") {
                    Some((_, after)) => {
                        in_comment = false;
                        line = after.trim();
                    }
                    None => continue,
                }
            }
            if line.starts_with("/*") {
                match line.split_once("*/") {
                    Some((_, after)) => line = after.trim(),
                    None => {
                        in_comment = true;
                        continue;
                    }
                }
            }
            let line = without_comment(line);
            if line.is_empty() || starts_with_a_time(line) {
                continue;
            }
            if sentence(line) {
                self.sentences += 1;
                continue;
            }
            self.others += 1;
            if self.first.is_some() {
                continue;
            }
            if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
                if !name.contains(['=', ',']) {
                    section = (flat(name), name_hinted(name));
                    above.clear();
                    continue;
                }
            }
            let indent = whole.len() - whole.trim_start().len();
            while above.last().is_some_and(|(by, _)| *by >= indent) {
                // Items of a list may stand as far left as their name.
                if line.starts_with("- ") && above.last().is_some_and(|(by, _)| *by == indent) {
                    break;
                }
                above.pop();
            }
            let (under, under_hinted) = above.last().map_or(&section, |(_, name)| name);
            let opens = line.ends_with([':', '{']) && above.len() < MAX_DEPTH;
            let looked_at = *under_hinted || hinted(line);
            // A certificate or a key says less than the others: once is enough.
            let place = self.used.is_none() && places::may_stand_in(line.as_bytes());
            if !opens && !looked_at && !place {
                continue;
            }
            let list = words(line);
            if (looked_at || place)
                && !sets_nothing(under)
                && !list.first().is_some_and(|w| sets_nothing(w.text))
            {
                let names = looked_at.then(|| line_names(under, line, &list)).flatten();
                let all = above.iter().map(|(_, (name, _))| name.as_str());
                let place = (place && names.is_none())
                    .then(|| places::named(all, &list))
                    .flatten();
                if let Some(names) = names.or(place) {
                    self.found(number, names);
                }
            }
            if opens {
                if let Some(first) = list.first() {
                    above.push((indent, (flat(first.text), name_hinted(first.text))));
                }
            }
        }
    }

    /// Program code in a language that no reader knows, up to the first line
    /// that names cryptography.
    fn code(&mut self, text: &str, language: &str) {
        if language == foreign::LITERATE_HASKELL {
            self.code(&comments::code_of_literate_haskell(text), "hs");
            return;
        }
        let parts = crate::readers::code::parts(language, text);
        match parts.or_else(|| comments::parts(language, text)) {
            Some(parts) => self.without_comments(text, &parts, language, |index| index + 1),
            None => self.code_by_lines(text, language),
        }
    }

    /// The lines of a program without its comments, up to the first that names
    /// cryptography. `number` gives the number of a line, which are counted
    /// from 0.
    fn without_comments(
        &mut self,
        program: &str,
        parts: &Parts<'_>,
        language: &str,
        number: impl Fn(u64) -> u64,
    ) {
        let clean = Clean::new(program, parts);
        let mut names = parts.names.iter().peekable();
        let lines = clean.code.lines().zip(clean.text.lines());
        for ((mut code, mut whole), index) in lines.zip(0_u64..) {
            let mut here = None;
            while let Some((_, name)) = names.next_if(|(line, _)| u64::from(*line) <= index + 1) {
                here = here.or_else(|| whole_text_names(name));
            }
            if comments::also_by_lines(language) {
                code = code_without_comment(code.trim(), language);
                whole = code_without_comment(whole.trim(), language);
                here = pieces(code).find_map(texts_of_code);
            }
            if whole.trim().is_empty() {
                continue;
            }
            self.others += 1;
            // In a text over several lines only a command counts: a program
            // gives it to a shell.
            let found = pieces(code)
                .find_map(|piece| foreign::names(piece, language))
                .or(here)
                .or_else(|| pieces(code).find_map(called))
                .or_else(|| pieces(whole).find_map(command_names));
            if let Some(found) = found {
                self.found(number(index), found);
                if self.first.is_some() {
                    return;
                }
            }
        }
    }

    /// The same for a language whose signs for a comment are not known.
    fn code_by_lines(&mut self, text: &str, language: &str) {
        // The sign that ends the comment that is open.
        let mut comment: Option<&str> = None;
        for (index, line) in text.lines().enumerate() {
            let mut line = line.trim();
            if let Some(end) = comment {
                let Some((_, after)) = line.split_once(end) else {
                    continue;
                };
                comment = None;
                line = after.trim();
            }
            for (start, end) in [("/*", "*/"), ("(*", "*)"), ("{-", "-}"), ("--[[", "]]")] {
                if let Some(inside) = line.strip_prefix(start) {
                    line = match inside.split_once(end) {
                        Some((_, after)) => after.trim(),
                        None => {
                            comment = Some(end);
                            ""
                        }
                    };
                    break;
                }
            }
            let line = code_without_comment(line, language);
            if line.is_empty() {
                continue;
            }
            self.others += 1;
            // Which options a command has is no use of one: the completions of
            // a shell.
            if line.starts_with("complete ") {
                continue;
            }
            let found = pieces(line)
                .find_map(|piece| foreign::names(piece, language))
                .or_else(|| pieces(line).find_map(texts_of_code))
                .or_else(|| pieces(line).find_map(called))
                .or_else(|| pieces(line).find_map(command_names));
            if let Some(found) = found {
                self.found(index as u64 + 1, found);
                if self.first.is_some() {
                    return;
                }
            }
        }
    }

    /// A script of a shell: what it assigns, and the properties it gives to
    /// a program (`-Dname=value`).
    fn script(&mut self, text: &str) {
        for (index, line) in text.lines().enumerate() {
            let line = front(line.trim(), MAX_PIECE);
            if line.starts_with(['#', ':']) || self.first.is_some() {
                continue;
            }
            self.others += 1;
            for word in line.split_whitespace().take(MAX_WORDS) {
                let word = word.trim_matches(['"', '\'']);
                let assigned = word.strip_prefix("-D").unwrap_or(word);
                let Some((name, value)) = assigned.split_once('=') else {
                    continue;
                };
                let plain = !name.is_empty()
                    && name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
                    && !name.starts_with('-');
                // `JAVA_OPTS=-Dname=value`
                let value = match value.trim_start_matches(['"', '\'']).strip_prefix("-D") {
                    Some(inner) => inner.split_once('=').map_or(value, |(_, value)| value),
                    None => value,
                };
                if plain {
                    if let Some(names) = version_or_suite(value) {
                        self.found(index as u64 + 1, names);
                    }
                }
            }
        }
    }

    /// A text in XML. Each part is passed once, so that the time grows with
    /// the size of the text and no faster.
    fn xml(&mut self, text: &str) {
        let mut line = 1_u64;
        let mut rest = text;
        let mut open: Vec<&str> = Vec::new();
        let mut too_deep = 0_usize;
        // The name that `<key>` or an attribute gives to the next value.
        let mut named = "";
        let count = |part: &str| part.bytes().filter(|b| *b == b'\n').count() as u64;
        while !rest.is_empty() {
            let (content, tag) = match rest.split_once('<') {
                Some((content, tag)) => (content, tag),
                None => (rest, ""),
            };
            let blank = content.len() - content.trim_start().len();
            let at = line + count(content.get(..blank).unwrap_or(""));
            self.content(at, &open, named, content);
            if open
                .last()
                .is_some_and(|tag| tag.eq_ignore_ascii_case("key"))
            {
                named = content.trim();
            }
            line += count(content);
            // What belongs to this tag, and what follows it.
            let (inside, after) = if let Some(comment) = tag.strip_prefix("!--") {
                comment.split_once("-->").unwrap_or((comment, ""))
            } else if let Some(data) = tag.strip_prefix("![CDATA[") {
                let (data, after) = data.split_once("]]>").unwrap_or((data, ""));
                self.content(line, &open, named, data);
                (data, after)
            } else {
                tag_end(tag)
            };
            if tag.starts_with(['!', '?']) {
                line += count(inside);
                rest = after;
                continue;
            }
            if inside.starts_with('/') {
                if too_deep > 0 {
                    too_deep -= 1;
                } else {
                    open.pop();
                }
            } else if !inside.is_empty() {
                let (name, attributes) = inside
                    .split_once(|c: char| c.is_whitespace())
                    .unwrap_or((inside, ""));
                let name = name.trim_end_matches('/');
                if open.is_empty() && self.others == 0 && holds(OTHER_ELEMENTS, name) {
                    // A document, a drawing, a translation.
                    return;
                }
                let given = self.attributes(line + count(name), name, attributes);
                if !inside.ends_with('/') {
                    if !given.is_empty() {
                        named = given;
                    }
                    if open.len() < MAX_DEPTH {
                        open.push(name);
                    } else {
                        too_deep += 1;
                    }
                }
            }
            line += count(inside);
            rest = after;
        }
    }

    /// The text of an element.
    fn content(&mut self, line: u64, open: &[&str], named: &str, text: &str) {
        let Some(name) = open.last().filter(|_| !text.trim().is_empty()) else {
            return;
        };
        let under = open.len().checked_sub(2).and_then(|i| open.get(i));
        // The element says little (`<string>`, `<value>`, `<item>`): the name
        // given before it is the name of the setting.
        let general = "string value item member entry integer param name";
        if holds(general, name) && !named.is_empty() {
            self.pair(line, under.copied().unwrap_or(""), named, text);
        } else {
            self.pair(line, under.copied().unwrap_or(""), name, text);
        }
    }

    /// The attributes of an element. Returns the name that one of them gives
    /// to the content of the element (`<Set name="IncludeProtocols">`).
    fn attributes<'a>(&mut self, line: u64, element: &str, text: &'a str) -> &'a str {
        let mut given = "";
        let mut list: Vec<(&str, &str)> = Vec::new();
        let mut rest = text;
        while list.len() < MAX_WORDS {
            let Some((name, after)) = rest.split_once('=') else {
                break;
            };
            let after = after.trim_start();
            let (value, next) = match after.chars().next() {
                Some(quote @ ('"' | '\'')) => after
                    .get(1..)
                    .and_then(|inner| inner.split_once(quote))
                    .unwrap_or((after, "")),
                _ => after
                    .split_once(|c: char| c.is_whitespace())
                    .unwrap_or((after, "")),
            };
            let name = name.trim();
            if holds("name key property id", name) {
                given = value;
            }
            list.push((name, value));
            rest = next;
        }
        for (name, value) in list {
            if holds("value val", name) && !given.is_empty() {
                self.pair(line, element, given, value);
            } else {
                self.pair(line, element, name, value);
            }
        }
        given
    }

    /// A text in JSON, also one with comments in it. Each byte is passed
    /// once.
    fn json(&mut self, text: &str) {
        let bytes = text.as_bytes();
        let byte = |at: usize| bytes.get(at).copied().unwrap_or(0);
        let mut line = 1_u64;
        let mut at = 0;
        // The last name at each depth.
        let mut names: Vec<&str> = vec![""];
        let mut too_deep = 0_usize;
        while at < bytes.len() {
            match byte(at) {
                b'\n' => {
                    line += 1;
                    at += 1;
                }
                b'{' | b'[' => {
                    if names.len() < MAX_DEPTH {
                        names.push("");
                    } else {
                        too_deep += 1;
                    }
                    at += 1;
                }
                b'}' | b']' => {
                    if too_deep > 0 {
                        too_deep -= 1;
                    } else if names.len() > 1 {
                        names.pop();
                    }
                    at += 1;
                }
                b'/' if byte(at + 1) == b'/' => {
                    while at < bytes.len() && byte(at) != b'\n' {
                        at += 1;
                    }
                }
                // One without an end takes the rest of the text with it.
                b'/' if byte(at + 1) == b'*' => {
                    at += 2;
                    let start = at;
                    while at < bytes.len() && !(byte(at) == b'*' && byte(at + 1) == b'/') {
                        line += u64::from(byte(at) == b'\n');
                        at += 1;
                    }
                    if at >= bytes.len() {
                        self.left_off = Some(start);
                    }
                    at += 2;
                }
                b'"' => {
                    let start = at + 1;
                    at = start;
                    let mut lines = 0;
                    while at < bytes.len() && byte(at) != b'"' {
                        lines += u64::from(byte(at) == b'\n');
                        at += if byte(at) == b'\\' { 2 } else { 1 };
                    }
                    let value = text.get(start..at.min(bytes.len())).unwrap_or("");
                    at += 1;
                    while matches!(byte(at), b' ' | b'\t') {
                        at += 1;
                    }
                    if byte(at) == b':' {
                        if let Some(name) = names.last_mut().filter(|_| too_deep == 0) {
                            *name = value;
                        }
                        at += 1;
                    } else {
                        self.json_value(line, &names, value);
                    }
                    line += lines;
                }
                b if b.is_ascii_alphanumeric() => {
                    let start = at;
                    while byte(at).is_ascii_alphanumeric() || matches!(byte(at), b'.' | b'-' | b'+')
                    {
                        at += 1;
                    }
                    self.json_value(line, &names, text.get(start..at).unwrap_or(""));
                }
                _ => at += 1,
            }
        }
    }

    /// A value of JSON under the names it stands under: its own name, or in a
    /// list the name of the list.
    fn json_value(&mut self, line: u64, names: &[&str], value: &str) {
        let mut stands = names.iter().rev().filter(|n| !n.is_empty());
        let name = stands.next().copied().unwrap_or("");
        let under = stands.next().copied().unwrap_or("");
        self.pair(line, under, name, value);
    }
}

/// Commands that take the name of an algorithm.
static COMMANDS: &str = "openssl gpg gpg2 ssh-keygen keytool jarsigner certutil signtool makecert \
     certreq fciv cksum shasum mcrypt ccrypt aescrypt";

/// A line of program code in pieces, none with more words than [`words`] takes
/// apart. A piece ends behind a `;` or at a blank, where there is one.
fn pieces(line: &str) -> impl Iterator<Item = &str> {
    let mut rest = line.trim();
    std::iter::from_fn(move || {
        let most = front(rest, 2 * MAX_WORDS);
        let end = if most.len() == rest.len() {
            rest.len()
        } else {
            let sign = most.rfind(';').or_else(|| most.rfind([' ', '\t']));
            sign.map_or(most.len(), |at| at + 1)
        };
        let (piece, after) = rest.split_at_checked(end)?;
        rest = after.trim_start();
        (!piece.is_empty()).then(|| piece.trim_end())
    })
}

/// What the texts in quotes on a line of program code name.
fn texts_of_code(line: &str) -> Option<&'static str> {
    let mut rest = Some(line).filter(|line| hinted(line))?;
    while let Some(at) = rest.find(['"', '\'', '`']) {
        let quote = rest.get(at..at + 1)?;
        rest = rest.get(at + 1..)?;
        if let Some((text, after)) = rest.split_once(quote) {
            if let Some(names) = whole_text_names(text) {
                return Some(names);
            }
            rest = after;
        }
    }
    None
}

/// Whether a line of program code calls a function of a library by its name.
fn called(line: &str) -> Option<&'static str> {
    if !hinted(line) {
        return None;
    }
    // A name such as `MD5` is a function where it is called.
    let called = |name: &str| {
        line.split_once(name)
            .is_some_and(|(_, after)| after.trim_start().starts_with('('))
    };
    words(line)
        .iter()
        .any(|word| {
            functions::function(word.text).is_some()
                && (word.text.contains('_') || called(word.text))
        })
        .then_some(FUNCTION)
}

/// What the arguments of a command on a line of program code name.
fn command_names(line: &str) -> Option<&'static str> {
    if !hinted(line) {
        return None;
    }
    let list = words(line);
    // The program of a command, without its folder and its ending.
    let base = |word: &str| -> String {
        let name = word.rsplit(['/', '\\']).next().unwrap_or(word);
        let lower = name.to_ascii_lowercase();
        lower.strip_suffix(".exe").unwrap_or(&lower).to_string()
    };
    let command = list.iter().position(|word| {
        let name = base(word.text);
        holds(COMMANDS, &name)
            || (name.strip_suffix("sum").is_some_and(plain_algorithm) && !word.names)
    });
    let behind = list.get(command?..).unwrap_or(&[]);
    if behind
        .first()
        .is_some_and(|word| !holds(COMMANDS, &base(word.text)))
    {
        // `md5sum`
        return Some(ALGORITHM);
    }
    behind.iter().skip(1).find_map(|word| {
        if names_a_version(word.text) {
            Some(PROTOCOL)
        } else if names_a_suite(word.text) {
            Some(SUITE)
        } else if algorithm(word.text)
            || holds("genrsa gendsa dsaparam dhparam gendh ecparam", word.text)
        {
            Some(ALGORITHM)
        } else {
            None
        }
    })
}

/// What a text names that is nothing else than a name.
fn whole_text_names(text: &str) -> Option<&'static str> {
    // Names that program code gives to nothing else than an algorithm ("RC2"
    // is also the second candidate of a release).
    const ALONE: &str = "aes des rc4 rc5 arcfour md2 md4 md5 rsa dsa ecdsa blowfish twofish \
         ripemd ripemd160 sha1 sha-1 3des des3 desede tripledes";
    if !is_one_word(text) {
        return None;
    }
    if let Some(names) = version_or_suite(text).filter(|_| !text.contains(['/', '\\'])) {
        return Some(names);
    }
    let first = text.split(['-', '_', '/']).next().unwrap_or("");
    let named = holds(ALONE, text)
        || (plain_algorithm(text) && !CHECKSUM.as_ref().is_some_and(|c| c.is_match(text)))
        || (text.contains(['-', '/']) && holds(ALONE, first) && algorithm(text));
    named.then_some(ALGORITHM)
}

/// A line of program code without its comment, by the signs that most
/// languages use. Some of these mean something else in a few of them.
fn code_without_comment<'a>(line: &'a str, language: &str) -> &'a str {
    // What begins a comment at the start of a line, and behind code.
    let (first, behind): (&[&str], &[&str]) = match language {
        // `%` stands on both sides of a variable: `%OPENSSL% enc -des3`.
        "Windows batch" => (&["::", "rem ", "@rem "], &[]),
        // `;` parts two commands, and `%` gives a remainder.
        "awk" | "C shell" | "fish" => (&["#"], &[" # "]),
        // Every line of it begins with `//`.
        "JCL" => (&["//*"], &[]),
        // `//` joins two texts, and `%` stands in front of a part.
        "Fortran" => (&["!", "*"], &[" ! "]),
        _ => (
            &["#", ";", "%", "*", "!", "--", "//", "::", "rem "],
            &[" -- ", " // ", " # ", " ; ", " % ", " ;; "],
        ),
    };
    let begins = |sign: &str| {
        let start = line.get(..sign.len());
        start.is_some_and(|start| start.eq_ignore_ascii_case(sign))
    };
    if first.iter().any(|sign| begins(sign)) {
        return "";
    }
    // A sign inside quotes begins no comment.
    let mut in_text = false;
    for (at, sign) in line.char_indices() {
        in_text ^= sign == '"';
        let rest = line.get(at..).unwrap_or("");
        if sign == ' ' && !in_text && behind.iter().any(|sign| rest.starts_with(sign)) {
            return line.get(..at).unwrap_or(line).trim_end();
        }
    }
    line
}

/// Whether a text names a version of SSL or TLS, or a cipher suite.
fn version_or_suite(text: &str) -> Option<&'static str> {
    if names_a_version(text) {
        Some(PROTOCOL)
    } else if words(text).iter().any(|w| names_a_suite(w.text)) {
        Some(SUITE)
    } else {
        None
    }
}

/// What the value of a setting names.
fn value_names(asked: &Asked, value: &str) -> Option<&'static str> {
    if let Some(names) = version_or_suite(value) {
        return Some(names);
    }
    let list = words(value);
    if CHECKSUM.as_ref().is_some_and(|c| c.is_match(value)) {
        return None;
    }
    if asked.algorithm && list.iter().any(|w| algorithm(w.text)) {
        return Some(ALGORITHM);
    }
    asked
        .wants
        .filter(|wants| list.iter().any(|w| meets(w.text, *wants)))
        .map(Wants::names)
}

/// What a line of settings names.
fn line_names(under: &str, line: &str, list: &[Word<'_>]) -> Option<&'static str> {
    if let Some(names) = version_or_suite(line) {
        return Some(names);
    }
    if CHECKSUM.as_ref().is_some_and(|c| c.is_match(line)) {
        return None;
    }
    // The text of a message, with places for its values.
    if line.contains("%s") || line.contains("%d") {
        return None;
    }
    if switches_an_algorithm(list) {
        return Some(ALGORITHM);
    }
    // Under a name that takes algorithms every word may be one:
    // `disable-ds-digests "." {` and `SHA-1;` on the next line.
    let from = if takes_an_algorithm(under) {
        Some(0)
    } else {
        list.iter()
            .position(|w| takes_an_algorithm(w.text))
            .map(|at| at + 1)
    };
    if from.is_some_and(|from| list.iter().skip(from).any(|w| algorithm(w.text))) {
        return Some(ALGORITHM);
    }
    // The settings of Microsoft's point-to-point encryption hold their value
    // in their name: `require-mppe-40`, `refuse-mschap-v2`.
    let point_to_point = |word: &str| {
        word.split(|c: char| !c.is_ascii_alphanumeric())
            .any(|piece| holds("mppe mschap mschapv2", piece))
    };
    if list
        .first()
        .is_some_and(|w| !w.text.contains('/') && point_to_point(w.text))
    {
        return Some(SETTING);
    }
    // A name stands in front of its value: with a sign between them, or as
    // the first word of the line, or behind a word that sets something.
    let mut used = None;
    let mut leads = true;
    for (index, word) in list.iter().enumerate() {
        let stands = word.names || leads;
        leads = leads
            && holds(
                "set set_var setenv export option o no default config crypto ip user_pref pref \
                 lockpref defaultpref",
                word.text,
            );
        // A path is no name of a setting.
        if !stands || word.text.matches('/').count() > 1 {
            continue;
        }
        let own = flat(word.text);
        let wants =
            setting(&own).or_else(|| (index == 0).then(|| setting_under(under, &own)).flatten());
        let Some(wants) = wants else { continue };
        let value = list.get(index + 1);
        if value.is_some_and(|value| meets(value.text, wants)) {
            if wants.names() != USE {
                return Some(wants.names());
            }
            used = Some(USE);
        }
    }
    // A name of several words: `encryption level:i:1`, `Key Size = 1024`.
    if let Some((name, value)) = line.split_once([':', '=']) {
        let blanks = name.split_whitespace().count();
        if (2..=5).contains(&blanks) {
            let value = value.trim_start_matches([':', '=']).trim();
            let value = value.split_whitespace().next().unwrap_or("");
            if let Some(wants) = setting(&flat(name)).filter(|wants| meets(value, *wants)) {
                return Some(wants.names());
            }
        }
    }
    list.iter()
        .skip(1)
        .any(|w| !w.names && plain_algorithm(w.text))
        .then_some(ALGORITHM)
        .or(used)
}

/// A line without its comment.
fn without_comment(line: &str) -> &str {
    // `>` stands before a quoted line, and before a further test in the
    // database of `file`.
    if line.starts_with(['#', ';', '!', '\'', '>'])
        || ["//", "--", "* ", "% ", "%%", "REM ", "rem ", "dnl "]
            .iter()
            .any(|start| line.starts_with(start))
        || line == "*"
        // A script for IBM MQ: `*DEFINE CHANNEL(...)`.
        || line
            .strip_prefix('*')
            .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_uppercase()))
    {
        return "";
    }
    match line.find(" #").or_else(|| line.find("\t#")) {
        Some(at) => line.get(..at).unwrap_or(line).trim_end(),
        None => line,
    }
}

/// Whether a line starts with a date or a time of day: a line of a log.
fn starts_with_a_time(line: &str) -> bool {
    let line = line.trim_start_matches(['[', '<']);
    let bytes = line.as_bytes();
    let digits = |from: usize, to: usize| {
        bytes
            .get(from..to)
            .is_some_and(|d| d.iter().all(u8::is_ascii_digit))
    };
    let sign = |at: usize, sign: u8| bytes.get(at) == Some(&sign);
    // 2026-12-22 and 02:10:11
    (digits(0, 4) && sign(4, b'-') && digits(5, 7) && sign(7, b'-') && digits(8, 10))
        || (digits(0, 2) && sign(2, b':') && digits(3, 5) && sign(5, b':') && digits(6, 8))
        // Dec 22 02:10:11
        || (bytes.get(..3).is_some_and(|m| m.iter().all(u8::is_ascii_alphabetic))
            && sign(3, b' ')
            && digits(7, 9)
            && sign(9, b':')
            && digits(10, 12)
            && sign(12, b':'))
}

/// The inside of a tag, and what follows it. A tag ends at `>` outside
/// quotes; a tag that is not closed ends at the next one.
fn tag_end(tag: &str) -> (&str, &str) {
    let mut quote = None;
    for (at, c) in tag.char_indices() {
        match (quote, c) {
            (Some(open), c) if open == c => quote = None,
            (Some(_), _) => {}
            (None, '"' | '\'') => quote = Some(c),
            (None, '>') => {
                return (tag.get(..at).unwrap_or(""), tag.get(at + 1..).unwrap_or(""));
            }
            (None, '<') => {
                return (tag.get(..at).unwrap_or(""), tag.get(at..).unwrap_or(""));
            }
            _ => {}
        }
    }
    (tag, "")
}

#[cfg(test)]
mod tests {
    use crate::fsio::FileView;
    use crate::limits::Limits;
    use crate::model::{Found, Unread};
    use crate::readers::{read_file, Ctx};

    /// What all readers together say of a file.
    fn scan(name: &str, text: &str) -> Found {
        let limits = Limits::default();
        let cx = Ctx {
            limits: &limits,
            now_unix: 1_800_000_000,
        };
        let mut view = FileView::from_bytes(name, text.as_bytes().to_vec(), &limits);
        let (found, error) = read_file(&mut view, &cx);
        assert!(error.is_none(), "{name}: {error:?}");
        found
    }

    /// What this reader says of a file when no other one took anything from
    /// it. The samples are of programs that a later reader may read.
    fn alone(name: &str, text: &str) -> Option<Unread> {
        let limits = Limits::default();
        let cx = Ctx {
            limits: &limits,
            now_unix: 1_800_000_000,
        };
        let mut view = FileView::from_bytes(name, text.as_bytes().to_vec(), &limits);
        let mut found = Found::new();
        super::read(&mut view, &cx, &mut found).unwrap();
        found.not_understood
    }

    /// The files that are not listed as they should be: all of them, so that
    /// one run shows every case.
    #[derive(Default)]
    struct Wrong(Vec<String>);

    impl Wrong {
        fn check(&mut self, name: &str, text: &str, want: Option<Unread>) {
            let listed = alone(name, text);
            if listed != want {
                self.0.push(format!("{name}: {listed:?}: {text}"));
            }
        }
    }

    impl Drop for Wrong {
        fn drop(&mut self) {
            assert!(self.0.is_empty(), "{}", self.0.join("\n"));
        }
    }

    const PROTOCOL: &str = "a version of SSL or TLS";
    const SUITE: &str = "a cipher suite";
    const ALGORITHM: &str = "an algorithm";
    const SETTING: &str = "a TLS, cipher or key setting";
    const USE: &str = "a setting that turns TLS on, or a certificate or key";
    const FUNCTION: &str = "a function of a cryptographic library";

    #[test]
    fn every_name_of_a_setting_passes_the_quick_look() {
        use super::{setting, ANY, GROUP, MAY_BE_A_SETTING, PLACE, SIZE, SWITCH, VERSION, WEAK};
        let words = MAY_BE_A_SETTING.as_ref().unwrap();
        for list in [ANY, SIZE, GROUP, VERSION, SWITCH, PLACE, WEAK] {
            for word in list.split_ascii_whitespace() {
                assert!(words.is_match(word), "{word}");
                assert!(setting(word).is_some(), "{word}");
            }
        }
        for word in [
            "cipher",
            "ciphers",
            "aciphers",
            "tlsversionmin",
            "atlsversionmax",
        ] {
            assert!(setting(word).is_some(), "{word}");
        }
        for word in ["a", "", "openssl", "opensslversion", "name"] {
            assert!(setting(word).is_none(), "{word}");
        }
    }

    #[test]
    fn the_names_and_versions_of_packages_are_no_settings() {
        for (name, text) in [
            ("package.json", "{\"dependencies\": {\"tls-check\": \"^1.2.0\", \"cipher-base\": \"~1.0.4\", \"ssl-root-cas\": \"*\"}}"),
            ("package-lock.json", "{\"packages\": {\"node_modules/create-cipher\": {\"version\": \"1.2.4\", \"integrity\": \"sha512-FILLER\"}}}"),
            ("Cargo.toml", "[dependencies]\nnative-tls = \"0.2\"\nopenssl-probe = { version = \"0.1\", optional = true }\n"),
            ("go.sum", "golang.org/x/tls v0.1.0 h1:FILLER=\ngolang.org/x/tls v0.1.0/go.mod h1:FILLER=\n"),
            ("requirements.txt", "certifi==2024.2.2 --hash=sha256:00\nciphersuite==1.0\n"),
        ] {
            assert!(alone(name, text).is_none(), "{name}: {:?}", alone(name, text));
        }
        // What else such a file holds is still looked at.
        let text = "{\"dependencies\": {}, \"config\": {\"tlsMinVersion\": \"TLSv1.0\"}}";
        assert!(alone("package.json", text).is_some());
        let text = "{\"config\": {\"minTls\": \"1.0\"}}";
        assert!(alone("package.json", text).is_some());
    }

    #[test]
    fn settings_in_lines_that_no_reader_knows_are_listed_with_their_line() {
        let mut wrong = Wrong::default();
        for (name, text, line, names) in [
            ("a.properties", "server.port=8443\nserver.ssl.enabled-protocols=TLSv1,TLSv1.1\n", 2, PROTOCOL),
            ("a.yml", "server:\n  ssl:\n    ciphers: TLS_RSA_WITH_3DES_EDE_CBC_SHA\n", 3, SUITE),
            ("mongod.conf", "net:\n  tls:\n    disabledProtocols: TLS1_0\n", 3, PROTOCOL),
            ("rabbitmq.conf", "listeners.ssl.default = 5671\nssl_options.versions.1 = tlsv1.1\n", 2, PROTOCOL),
            ("slapd.conf", "include /etc/x.schema\nTLSCipherSuite HIGH:MEDIUM\nTLSProtocolMin 3.1\n", 2, SETTING),
            ("named.conf", "options { directory \"/x\"; };\nkey \"k\" { algorithm hmac-md5; secret \"AAAA\"; };\n", 2, ALGORITHM),
            ("exim.conf", "tls_advertise_hosts = *\ntls_require_ciphers = ALL:RC4-SHA\n", 2, SUITE),
            ("imapd.conf", "configdirectory: /var/lib/imap\ntls_versions: ssl3 tls1_0\n", 2, PROTOCOL),
            ("squid.conf", "https_port 3129 tls-cert=/x.pem options=NO_SSLv2 tls-min-version=1.0\n", 1, PROTOCOL),
            ("eap", "eap {\n default_eap_type = md5\n tls-config x {\n  tls_min_version = \"1.0\"\n }\n}\n", 2, ALGORITHM),
            ("sip.conf", "[general]\ntlsenable=yes\ntlsclientmethod=sslv3\n", 3, PROTOCOL),
            ("gpg.conf", "cipher-algo 3DES\ndigest-algo SHA1\n", 1, ALGORITHM),
            ("fortigate.conf", "config vpn ipsec phase1-interface\n  set proposal des-md5 3des-sha1\n  set dhgrp 2\n", 2, ALGORITHM),
            ("export.rsc", "/ip ipsec proposal\nset [ find default=yes ] auth-algorithms=md5 pfs-group=modp768\n", 2, ALGORITHM),
            ("ch.mqsc", "DEFINE CHANNEL('TO.OLD') CHLTYPE(SVRCONN) +\n SSLCIPH(RC4_MD5_US)\n", 2, ALGORITHM),
            ("app.ica", "[App]\nEncryptionLevelSession=EncRC5-128\n", 2, SETTING),
            ("vars", "export KEY_SIZE=1024\nset_var EASYRSA_DIGEST \"md5\"\n", 1, SETTING),
            ("pg_hba.conf", "# TYPE DATABASE\nhostssl all all 0.0.0.0/0 md5\n", 2, ALGORITHM),
            ("system-auth", "password sufficient pam_unix.so md5 shadow nullok try_first_pass use_authtok\n", 1, ALGORITHM),
            ("login.defs", "UID_MIN 1000\nENCRYPT_METHOD DES\n", 2, ALGORITHM),
            ("DEFAULT.PFL", "snc/enable = 1\nssl/ciphersuites = MEDIUM:HIGH:+e3DES\n", 2, SETTING),
            (".curlrc", "insecure\ntlsv1.0\n", 2, PROTOCOL),
            (".wgetrc", "check_certificate = off\nsecure_protocol = TLSv1\n", 2, PROTOCOL),
            ("options.pptpd", "name pptpd\nrequire-mschap-v2\nrequire-mppe-40\n", 2, SETTING),
            ("options.pptp", "lock\nrefuse-mppe-128\n", 2, SETTING),
            ("macros", "%_gpg_name x\n%_source_filedigest_algorithm 8\n", 2, SETTING),
            ("crypttab", "old /dev/sda5 none plain,cipher=des-cbc-plain,hash=ripemd160\n", 1, ALGORITHM),
            ("ca.cnf", "[ req ]\ndistinguished_name = dn\ndefault_bits = 512\ndefault_md = md5\n", 3, SETTING),
            ("sendmail.mc.cf", "O CipherList=HIGH:MEDIUM\nO DHParameters=1024\n", 1, SETTING),
            ("a.toml", "[server.tls]\nmin_version = \"1.0\"\n", 2, SETTING),
            ("main.tf", "resource \"x\" \"y\" {\n  algorithm = \"RSA\"\n  rsa_bits  = 1024\n}\n", 2, ALGORITHM),
            ("cert.yaml", "kind: Certificate\nspec:\n  privateKey:\n    algorithm: RSA\n    size: 2048\n", 4, ALGORITHM),
            ("bind.config", "disable-ds-digests \".\" {\n  SHA-1;\n};\n", 2, ALGORITHM),
            ("sequoia.config", "[hash_algorithms]\nmd5.collision_resistance = \"never\"\n", 2, ALGORITHM),
            ("a.yml", "ssh:\n  macs:\n  - hmac-md5\n", 3, ALGORITHM),
            ("bigip.conf", "ltm profile client-ssl /Common/old {\n    ciphers DEFAULT:!EXPORT\n}\n", 2, SETTING),
            ("server.xml.bak", "ssl.protocol=SSLv3\n", 1, PROTOCOL),
            ("cupsd.conf", "Listen 631\nSSLOptions AllowSSL3 AllowRC4\n", 2, PROTOCOL),
            (".fetchmailrc", "poll mail.example.org proto IMAP\n  user \"joe\" ssl sslproto 'SSL3'\n", 2, PROTOCOL),
            ("tac_plus.conf", "user = joe {\n  login = des aaaaaaaaaaaaa\n}\n", 2, ALGORITHM),
            ("proftpd.conf", "TLSEngine on\nTLSProtocol SSLv3\n", 2, PROTOCOL),
            ("upsd.conf", "LISTEN 127.0.0.1 3493\nDISABLE_WEAK_SSL false\n", 2, SETTING),
            ("old.rdp", "full address:s:host\nencryption level:i:1\n", 2, SETTING),
            ("a.ini", "[old]\nName = x\nKey Size = 1024\n", 3, SETTING),
            ("lynx.cfg", "FORCE_SSL_PROMPT:NO\nSSL_CERT_FILE:/etc/a.pem\n", 2, USE),
            ("a.conf", "port = 1\ntls = yes\n", 2, USE),
            ("a.conf", "port = 1\n  tls_cert server.pem\n", 2, USE),
            ("gitlab.rb", "nginx['listen_port'] = 443\nnginx['ssl_protocols'] = \"TLSv1 TLSv1.1\"\n", 2, PROTOCOL),
            ("prosody.cfg.lua", "ssl = {\n  protocol = \"tlsv1+\";\n}\n", 2, PROTOCOL),
            ("user.js", "user_pref(\"a.b\", 1);\nuser_pref(\"security.tls.version.min\", 0);\n", 2, SETTING),
            ("objects.C", "(\n  :vpn_encryption (\n  :encryption_algorithm (DES)\n)\n)\n", 3, ALGORITHM),
        ] {
            wrong.check(name, text, Some(Unread::Names { line, what: names }));
        }
    }

    #[test]
    fn the_settings_of_a_program_that_uses_cryptography_are_listed_by_their_name() {
        let mut wrong = Wrong::default();
        for (name, text, program) in [
            ("etc/named.conf", "options { directory \"/x\"; recursion yes; };\n", "BIND"),
            ("squid.conf", "# a proxy\nhttp_port 3128\nhttp_access deny all\n", "Squid"),
            ("squid.conf.rpmnew", "http_port 3128\n", "Squid"),
            ("slapd.conf", "database mdb\nsuffix \"dc=example\"\n", "OpenLDAP"),
            ("exim.conf", "primary_hostname = a.example\n", "Exim"),
            ("sendmail.cf", "V10/Berkeley\nCwlocalhost\nO AliasFile=/etc/aliases\n", "sendmail"),
            ("torrc", "SocksPort 9050\nHiddenServiceVersion 2\n", "Tor"),
            ("mods-enabled/eap", "eap {\n  timer_expire = 60\n}\n", "FreeRADIUS"),
            (".vnc/config", "SecurityTypes=VncAuth\n", "a VNC server"),
            ("office.rdp", "full address:s:host\n", "Remote Desktop of Microsoft"),
            ("backup.txt", "#config-version=FGT60F-7.2.5-FW-build1517-230606:opmode=0\nconfig system global\nend\n", "FortiOS (Fortinet)"),
            ("router.txt", "# jan/02/2022 10:11:12 by RouterOS 6.49.6\n/interface bridge\nadd name=lan\n", "RouterOS (MikroTik)"),
            ("fw.xml", "<?xml version=\"1.0\"?>\n<pfsense>\n<version>21.0</version>\n</pfsense>\n", "pfSense"),
        ] {
            wrong.check(name, text, Some(Unread::Of(program)));
        }
        for (name, text) in [
            // Nothing is set, or it is a document that shows settings.
            ("squid.conf", ""),
            ("squid.conf", "# http_port 3128\n\n"),
            ("share/doc/squid/squid.conf", "http_port 3128\n"),
            // Other files with a name that is like one of them.
            ("named.conf.html", "options\n"),
            (
                "sysusers.d/sssd.conf",
                "u sssd - \"User for sssd\" /run/sssd/\n",
            ),
            ("eap", "a = 1\n"),
            ("config", "a = 1\n"),
            ("objects.c", "int a = 1;\n"),
        ] {
            wrong.check(name, text, None);
        }
    }

    #[test]
    fn settings_in_xml_and_json_are_listed_too() {
        let mut wrong = Wrong::default();
        for (name, text, line, names) in [
            ("server.xml", "<Server>\n<Connector port=\"8443\" sslProtocol=\"SSLv3\"/>\n</Server>", 2, PROTOCOL),
            ("standalone.xml", "<s><l enabled-cipher-suites=\"TLS_RSA_WITH_RC4_128_SHA\"/></s>", 1, SUITE),
            ("config.xml", "<d>\n<ssl>\n<ciphersuite>TLS_RSA_WITH_RC4_128_SHA</ciphersuite></ssl></d>", 3, SUITE),
            ("jetty.xml", "<C><Set name=\"IncludeProtocols\"><Array><Item>TLSv1</Item></Array></Set></C>", 1, PROTOCOL),
            ("web.config", "<c><machineKey validation=\"SHA1\" decryption=\"3DES\"/></c>", 1, ALGORITHM),
            ("palo.xml", "<c><encryption>\n<member>3des</member></encryption></c>", 2, ALGORITHM),
            ("config.xml", "<p><phase1><hash-algorithm>md5</hash-algorithm><dhgroup>2</dhgroup></phase1></p>", 1, ALGORITHM),
            (".encfs6.xml", "<?xml version=\"1.0\"?><c><cipherAlg><name>ssl/blowfish</name></cipherAlg><keySize>160</keySize></c>", 1, ALGORITHM),
            ("Info.plist", "<plist><dict><key>NSExceptionMinimumTLSVersion</key>\n<string>TLSv1.0</string></dict></plist>", 2, PROTOCOL),
            ("app.xml", "<c><add key=\"HashAlgorithm\" value=\"MD5\"/></c>", 1, ALGORITHM),
            ("app.json", "{\n \"server\": {\n  \"minTlsVersion\": \"1.0\"\n }\n}", 3, SETTING),
            ("app.json", "{\"protocols\": [\"http\",\n \"TLSv1\"]}", 2, PROTOCOL),
            ("hash.json", "{\"passwords\": {\"hashAlgorithm\": \"md5\", \"rounds\": 1}}", 1, ALGORITHM),
            ("daemon.json", "{\"hosts\": [\"tcp://0.0.0.0:2376\"],\n \"tls\": true}", 2, USE),
        ] {
            wrong.check(name, text, Some(Unread::Names { line, what: names }));
        }
    }

    /// `JsonConfigurationFileParser.cs` of .NET passes over both kinds of
    /// comments, and so does every program that takes a file with them.
    #[test]
    fn a_comment_in_json_names_nothing() {
        let mut wrong = Wrong::default();
        for text in [
            "{\n  // \"SslProtocols\": \"Ssl2\"\n  /* \"SslProtocols\": \"Ssl3\" */\n  \"Logging\": { \"Default\": \"Information\" }\n}\n",
            "{\n  /* \"a\": 1,\n  \"SslProtocols\": \"Ssl3\" **/\n  \"x\": 1 }",
            "// a\n/* \"SslProtocols\": \"Ssl2\" */ {\n  // \"SslProtocols\": \"Ssl2\"\n  \"x\": 1 }",
            "/* \"SslProtocols\": \"Ssl3\" */\n[ 1 ]",
            // One without an end takes the rest of the file with it.
            "{ \"x\": 1, /* \"SslProtocols\": \"Ssl3\"\n}",
            "{ \"x\": 1 } /*",
            "/*",
        ] {
            wrong.check("appsettings.json", text, None);
        }
        // That is said where a setting may stand there.
        for (text, cut) in [
            ("{ \"x\": 1, /* \"SslProtocols\": \"Ssl3\"\n}", true),
            ("{ \"x\": 1, /* \"SslProtocols\": \"Ssl3\" */\n}", false),
            ("{ \"x\": 1, // \"SslProtocols\": \"Ssl3\" /*\n}", false),
            ("{ \"x\": 1 } /* filler", false),
        ] {
            let found = crate::readers::network::scan("a.json", text);
            assert_eq!(found.partly_read, cut, "{text}");
        }
        for (text, line) in [
            (
                "{\n  /* \"SslProtocols\":\n \"Ssl3\" */ \"SslProtocols\": \"Ssl3\" }",
                3,
            ),
            (
                "{\n  \"Path\": \"/*\",\n  \"SslProtocols\": \"Ssl3\", \"b\": \"*/\" }",
                3,
            ),
            (
                "{\n  \"Url\": \"a//b\\\"/*\",\n  \"SslProtocols\": \"Ssl3\" }",
                3,
            ),
            (
                "/* a\n */ {\n  /*/ \"b\" */ \"SslProtocols\": \"Ssl3\" }",
                3,
            ),
        ] {
            let names = PROTOCOL;
            wrong.check("a.json", text, Some(Unread::Names { line, what: names }));
        }
    }

    #[test]
    fn a_start_script_that_sets_the_protocol_is_listed() {
        let mut wrong = Wrong::default();
        for (name, text, line) in [
            (
                "start.sh",
                "#!/bin/sh\nexec java -Dhttps.protocols=TLSv1,TLSv1.1 -jar app.jar\n",
                2,
            ),
            (
                "run",
                "#!/bin/bash\nif [ -z \"$1\" ]; then\n  exit 1\nfi\nexport SSL_VERSION=SSLv3\n",
                5,
            ),
            (
                "start.bat",
                "@echo off\r\nset JAVA_OPTS=-Djdk.tls.client.protocols=TLSv1\r\n",
                2,
            ),
        ] {
            wrong.check(
                name,
                text,
                Some(Unread::Names {
                    line,
                    what: PROTOCOL,
                }),
            );
        }
    }

    /// An SBOM, a CBOM or the findings of a tool in a scanned folder are no
    /// settings, whatever they name. A file that only looks a bit like one is
    /// listed as before.
    #[test]
    fn a_list_in_a_folder_is_a_list_and_no_settings_file() {
        for (name, text) in [
            ("cbom.baseline.json", "{\n \"bomFormat\": \"CycloneDX\",\n \"components\": [{\"name\": \"x\", \"algorithm\": \"RC4\"}]}"),
            ("app.cdx.json", "{\"components\": [{\"cipher\": \"RC4-SHA\"}], \"bomFormat\": \"CycloneDX\"}"),
            ("sbom.spdx.json", "{\"spdxVersion\": \"SPDX-2.3\", \"x\": {\"cipher\": \"RC4-SHA\"}}"),
            ("sbom3.json", "{\"@context\": \"https://spdx.org/rdf/3.0.1/spdx-context.jsonld\", \"cipher\": \"RC4-SHA\"}"),
            ("found.sarif", "{\"$schema\": \"https://json.schemastore.org/sarif-2.1.0.json\", \"cipher\": \"RC4-SHA\"}"),
            ("found.jsonl", "{\"record\":\"scan\",\"tool\":\"x\"}\n{\"record\":\"asset\",\"cipher\":\"RC4-SHA\"}\n"),
            ("bom.xml", "<?xml version=\"1.0\"?>\n<bom xmlns=\"http://cyclonedx.org/schema/bom/1.5\"><cipher>RC4-SHA</cipher></bom>"),
            ("sbom.spdx", "SPDXVersion: SPDX-2.3\ncipher: RC4-SHA\n"),
        ] {
            let found = scan(name, text);
            assert!(found.is_a_list, "{name}");
            assert_eq!(found.not_understood, None, "{name}");
        }
        for (name, text) in [
            ("a.json", "{\"inner\": {\"bomFormat\": \"CycloneDX\"}, \"tls\": {\"cipher\": \"RC4-SHA\"}}"),
            ("b.json", "{\"$schema\": \"https://example.test/x.json\", \"tls\": {\"cipher\": \"RC4-SHA\"}}"),
            ("c.conf", "# SPDXVersion: SPDX-2.3\ncipher = RC4-SHA\n"),
        ] {
            let found = scan(name, text);
            assert!(!found.is_a_list && found.not_understood.is_some(), "{name}");
        }
        assert_eq!(super::lists_statement(0, &[]), None);
        assert!(super::lists_statement(2, &["a.json".to_string()])
            .is_some_and(|said| said.contains("2 files") && said.contains("a.json")));
    }

    #[test]
    fn program_code_documents_and_translations_are_not_listed() {
        let mut wrong = Wrong::default();
        for (name, text) in [
            ("a.py", "ssl_version = ssl.PROTOCOL_TLSv1\nciphers = 'RC4-SHA'\n"),
            ("a.java", "String protocol = \"SSLv3\";\n"),
            ("a.go", "proto := \"SSLv3\"\n"),
            ("a.c", "ctx = SSL_CTX_new(TLSv1_method());\n"),
            ("a.py.in", "ciphers = 'RC4-SHA'\n"),
            ("README", "my.protocol = TLSv1\n"),
            // The patterns by which the command `file` tells files apart.
            ("misc/magic", "0\tstring\tscrypt\\0\tscrypt encrypted file\n>7\tbyte\tx\t\\b, N=2**%d\n0\tstring\tBF\tBlowfish\n"),
            ("README.md", "my.protocol = TLSv1\n"),
            ("ChangeLog", "my.protocol = TLSv1\n"),
            ("CHANGES.txt", "my.protocol = TLSv1\n"),
            ("LICENSE", "my.protocol = TLSv1\n"),
            ("share/doc/x/server.conf", "my.protocol = TLSv1\n"),
            ("share/locale/fr/x", "my.protocol = TLSv1\n"),
            ("man/man5/x.conf", "my.protocol = TLSv1\n"),
            ("x.5", ".TH X 5\n.SH NAME\nmy.protocol = TLSv1\n"),
            ("fr.po", "msgid \"cipher = RC4-SHA\"\n"),
            ("messages_fr.properties", "err.ssl=SSLv3 inconnu\n"),
            ("x.html", "<p class=\"SSLv3\">TLSv1</p>\n"),
            ("access.log", "my.protocol = TLSv1\n"),
            // Program code with no telling name.
            ("wget", "_comp_cmd_wget()\n{\n    case $prev in\n    --secure-protocol)\n        _comp_compgen -- -W 'auto SSLv2 SSLv3 TLSv1'\n        return\n        ;;\n    esac\n    if true; then\n        x=1\n    fi\n}\n"),
            ("_curl", "#compdef curl\n  {-1,--tlsv1}'[TLSv1.0 or greater]' \\\n"),
            ("tpm2_completion.bash", "tpm2_x()\n{\n    local hash_methods=(sha1 sha256 sha384)\n}\n"),
            ("go1.txt", "pkg crypto/tls, const VersionSSL30 = 768\npkg crypto/tls, const VersionTLS10 = 769\npkg crypto/md5, const Size = 16\n"),
            ("X-MIB.txt", "X-MIB DEFINITIONS ::= BEGIN\n  usmAuth uses HMAC-SHA-224\nEND\n"),
            ("php.tmLanguage.json", "{\"match\": \"TLSv1\"}"),
            // A log and a text that only talks about it.
            ("maillog", "Dec 22 02:10:11 h postfix[1]: TLS connection established: TLSv1.2 with cipher ECDHE-RSA-AES128-GCM-SHA256\n"),
            ("notes", "The server still speaks SSLv3 and that has to be changed soon.\nAll of the clients use TLSv1 and the old cipher RC4-SHA for now.\n"),
        ] {
            wrong.check(name, text, None);
        }
    }

    #[test]
    fn what_sets_nothing_does_not_count() {
        let mut wrong = Wrong::default();
        for (name, text) in [
            // Comments.
            ("a.conf", "# ssl_protocols TLSv1\n; ciphers = RC4-SHA\n// cipher = des\nport = 1 # not SSLv3\n"),
            ("a.xml", "<a><!-- <ssl protocol=\"SSLv3\"/>\n TLSv1 --><b port=\"1\"/></a>"),
            ("a.conf", "/* protocol = SSLv3;\n cipher = RC4-SHA; */\nport = 1\n"),
            // Checksums and the hash of a download.
            ("package-lock.json", "{\"p\": {\"integrity\": \"sha512-+OJ9konv95ClSTOJCmMZqpd5+YGsB2S+x6w3E1oaM8UuR5j8nTNHYSz8c9BEPGDOCMQYIAAAAAAAAAAAAAAAAA==\"}}"),
            ("image.yaml", "image: x@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"),
            ("META-INF/MANIFEST.MF", "Name: a.class\nSHA-256-Digest: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"),
            ("Release", "MD5Sum:\n aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa 10 main/x\nSHA256:\n"),
            ("repomd.xml", "<r><checksum type=\"sha256\">aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa</checksum></r>"),
            // What is possible, not what is set.
            ("service.json", "{\"SslProtocols\": {\"type\": \"list\"}, \"Version\": {\"type\": \"string\",\n\"enum\": [\"SSLv3\", \"TLSv1\"]}}"),
            ("crd.yaml", "minVersion:\n  type: string\n  enum:\n  - TLSv1\n  - TLSv1.1\n"),
            ("service-2.json", "{\"shapes\": {\"SslProtocol\": {\"type\": \"string\"}, \"H\": {\"shape\": \"Sha256\"}, \"a\": \"TLSv1\"}}"),
            ("x.pcrlock", "{\"records\":[{\"pcr\":4,\"digests\":[{\"hashAlg\":\"sha256\",\"digest\":\"aa\"}]}]}"),
            ("bom.json", "{\"hashes\": [{\"alg\": \"SHA-256\", \"content\": \"aa\"}]}"),
            ("grammar.json", "{\"begin\": \"(?i)TLSv1\", \"end\": \"\\\\bSSLv3\"}"),
            ("fr.json", "{\"signature\": \"Les signatures des fonctions ne sont pas compatibles\"}"),
            // Words that mean something else.
            ("vendor.hwdb", "ID_VENDOR_FROM_DATABASE=Cipher Systems Inc\nID_MODEL=2K2000 AES Controller\n"),
            ("words", "keep\nKemppe\nLemppenau\n"),
            ("os-db", "Class FreeBSD\nCPE cpe:/o:freebsd:freebsd:5.2.1:rc2\n"),
            ("names", "1F421\tBLOWFISH\n1F33A\tCAMELLIA\n"),
            ("magic", ">>>>&1 string x \\\\b, MD5 %s\n"),
            ("dist.json", "{\"sha256\": \"7380a890787452f14b2db7835dfa94de538caf358ebc2600\", \"md5\": \"blueimp-md5\"}"),
            ("examples-1.json", "{\"Encryption\": \"AES256\"}"),
            ("gtype.state", "(!type struct 1505 nil gc_unused \"md5_ctx\" nil\n"),
            ("mail", "> cipher = RC4-SHA\n>24 belong 1 SHA-1 checksum\n"),
            ("pen.stylus", "[0x802]\nName=AES Pen\nType=Mobile\n"),
            ("script.db", "Entry { filename = \"ssl-dh-params.nse\", categories = { \"safe\", \"vuln\", } }\n"),
            ("popt", "rpmsign alias --digest-algo --define '_gpg_digest_algo !#:+'\n"),
            ("a.conf", "language = des\nname = idea\nseed = 5\n"),
            ("deps", "kernel/drivers/net/ppp/ppp_mppe.ko: kernel/drivers/net/ppp/ppp_generic.ko\n"),
            ("config", "CONFIG_ARCH_PKEY_BITS=4\nCONFIG_X=y\n"),
            ("versions.json", "{\"openssl\": {\"version\": \"1.1\"}, \"openssl_version\": \"3.0\"}"),
            ("a.xml", "<m><Message name=\"NoCipher\">cipher support not enabled</Message></m>"),
            ("a.json", "{\"Digest-SHA1\": \"We don't support SHA-1 in TLS 1.2 (without a switch)\"}"),
            ("plain.conf", "port = 80\nhost = example\n"),
            ("ldap.conf", "TLS_CACERTDIR /etc/openldap/certs\nSASL_NOCANON on\n"),
        ] {
            wrong.check(name, text, None);
        }
    }

    #[test]
    fn the_settings_of_the_agent_of_nagios_are_not_taken_for_those_of_dovecot() {
        let text = "server_port=5666\nssl_version=SSLv3+\nssl_cipher_list=ALL:!aNULL\n";
        let found = scan("nrpe.cfg", text);
        assert_eq!(found.not_understood, None);
        let of = |name: &str| -> Vec<&str> {
            let all = found.assets.iter().filter_map(|a| a.properties.get(name));
            all.map(String::as_str).collect()
        };
        assert!(!of("tls.product").is_empty());
        assert!(of("tls.product").iter().all(|product| *product == "NRPE"));
        // `SSLv3+` is that version and all above it.
        let versions = "SSL 3.0, TLS 1.0, TLS 1.1, TLS 1.2, TLS 1.3";
        assert!(of("tls.versions").iter().all(|v| *v == versions));
        // Without the sign it is that version alone.
        let one = scan("nrpe_local.cfg", "ssl_version=TLSv1\n");
        assert_eq!(one.assets.len(), 1);
        assert_eq!(one.assets[0].properties["tls.versions"], "TLS 1.0");
    }

    #[test]
    fn program_code_in_a_language_that_is_not_read_is_listed_where_it_names_cryptography() {
        let named = |line, what| Some(Unread::Names { line, what });
        for (name, text, want) in [
            // An argument of a command.
            (
                "backup.bat",
                "@echo off\r\nrem openssl enc -rc4\r\nopenssl enc -des3 -in a -out b\r\n",
                named(3, ALGORITHM),
            ),
            (
                "check.cmd",
                "certutil -hashfile a.zip MD5\r\n",
                named(1, ALGORITHM),
            ),
            (
                "old.fish",
                "# md5sum\ncurl --sslv3 https://example.org\nopenssl s_client -ssl3\n",
                named(3, PROTOCOL),
            ),
            (
                "new.csh",
                "/usr/bin/openssl genrsa -out k.pem 1024\n",
                named(1, ALGORITHM),
            ),
            (
                "sum.awk",
                "{ \"md5sum \" $1 | getline x }\n",
                named(1, ALGORITHM),
            ),
            (
                "a.bat",
                "set FILLER=-Dhttps.protocols=TLSv1\r\n",
                named(1, PROTOCOL),
            ),
            // A whole text in quotes, or a symbol.
            (
                "a.lua",
                "-- \"rc4\"\nlocal d = openssl.digest(\"md5\", text) -- \"rc4\"\n",
                named(2, ALGORITHM),
            ),
            (
                "a.lua",
                "local h = tls.hello({protocol=\"TLSv1.1\"})\n",
                named(1, PROTOCOL),
            ),
            ("a.tcl", "set c [list \"DES-CBC3-SHA\"]\n", named(1, SUITE)),
            (
                "a.ex",
                "# :md5\nOwn.Seal.hash(:md5, data)\n",
                named(2, ALGORITHM),
            ),
            ("a.jl", "c = Cipher(\"aes-128-ecb\")\n", named(1, ALGORITHM)),
            // A function of a library.
            ("a.adb", "   Result := EVP_des_cbc;\n", named(1, FUNCTION)),
            (
                "a.nim",
                "proc MD5(d: cstring): cstring {.importc.}\n",
                named(1, FUNCTION),
            ),
            // Nothing of it, or only words that are like it.
            (
                "start.bat",
                "@echo off\r\ncd /d %~dp0\r\necho done\r\n",
                None,
            ),
            (
                "a.bat",
                "openssl version\r\nopenssl x509 -in a.pem -noout -text\r\n",
                None,
            ),
            (
                "a.lua",
                "--[[ openssl.digest(\"md5\")\n \"rc4\" ]]\nlocal MD5 = 5\n",
                None,
            ),
            (
                "a.lua",
                "x = { \"RC2\", \"seed\", \"idea\" }\nerror(\"md5 of the file is wrong\")\n",
                None,
            ),
            (
                "openssl.fish",
                "complete -c openssl -a \"md5 sha1 des3\"\n",
                None,
            ),
            ("doc/a.lua", "openssl.digest(\"md5\")\n", None),
        ] {
            let found = scan(name, text);
            assert!(
                (found.code_not_read.is_some() || found.code_by_libraries)
                    && found.assets.is_empty(),
                "{name}"
            );
            assert_eq!(found.not_understood, want, "{name}: {text}");
        }
    }

    #[test]
    fn a_name_in_a_comment_of_program_code_lists_no_file() {
        for (name, text) in [
            // ABAP: `"` up to the end of the line, and `*` in its first column.
            ("a.abap", "\" hash 'MD5'\nDATA a TYPE i. \"with 'SHA1'\n"),
            ("a.abap", "* CALL 'MD5'\nWRITE a.\n"),
            // Comments that hold others, begin behind code, or go on over
            // lines that look like code.
            (
                "a.jl",
                "a = 1\n#= x #= digest(\"md5\") =#\ny(\"sha1\") =#\nb = a\n",
            ),
            ("a.jl", "a = 1 #= \"md5\" =# + 2 #\"sha1\"\n"),
            (
                "a.lua",
                "--[==[\ndigest(\"md5\")\n]] digest(\"rc4\")\n]==]\na = 1\n",
            ),
            (
                "a.lua",
                "a = 1 --[[ digest(\"md5\") ]]\nb = 2 --[[\nf(\"rc4\")\n]]\n",
            ),
            (
                "a.hs",
                "{- \"MD5\" {- \"md5\" -}\n digest \"md5\" x\n-}\na = 1 {- \"md5\" -}\n",
            ),
            (
                "a.dart",
                "int a() {\n return 1; /* md5('md5')\n f('sha1') */\n}\n/// 'md5'\n",
            ),
            ("a.erl", "a() -> b. % \"md5\"\n%% crypto:hash(md5, X)\n"),
            ("a.adb", "A := B; --\"MD5\"\n"),
            ("a.tcl", "set a 1 ;# hash \"md5\" \\\nhash \"md5\"\n"),
            ("a.R", "a <- 1 #\"md5\"\n"),
            // Languages of which no reader knows anything.
            (
                "a.ml",
                "let a = 1 (* md5 \"md5\"\n (* \"sha1\" *) \"rc4\" *)\n",
            ),
            (
                "a.fs",
                "module A\nlet a = 1 (* MD5.Create()\nMD5.Create() *) //\"md5\"\n",
            ),
            ("a.nim", "echo 1 #[ \"md5\" #[ x ]#\n\"md5\" ]#\n"),
            (
                "a.d",
                "module a;\nint b; /+ md5Of(\"x\") /+ +/\nmd5Of(\"x\") +/\n",
            ),
            (
                "a.clj",
                "(ns a)\n#_(hash \"md5\"\n \"x\")\n(comment (hash :md5))\n",
            ),
            (
                "a.rkt",
                "#lang racket\n#| (md5 \"x\")\n(md5 \"y\") |#\n#;(md5 \"z\")\n",
            ),
            ("a.coffee", "a = 1\n###\nhash 'md5'\n###\n"),
            (
                "a.cfm",
                "<cfset a = 1>\n<!--- <!--- a --->\n<cfset b = hash(p, \"MD5\")> --->\n",
            ),
            ("a.sas", "* h = md5(\"x\")\n md5(\"y\");\nrun;\n"),
            ("a.lhs", "The hash was \"md5\".\n\n> a = 1\n"),
            ("a.jcl", "//STEP1 EXEC PGM=A\n//* openssl enc -des3\n"),
            (
                "a.bat",
                "REM openssl enc -des3\r\n:: md5sum\r\n@rem \"md5\"\r\n",
            ),
            (
                "a.ipynb",
                "{\"cells\":[{\"cell_type\":\"code\",\"source\":[\"a = 1 #\\\"md5\\\"\"]}]}",
            ),
        ] {
            assert_eq!(scan(name, text).not_understood, None, "{name}: {text}");
        }
    }

    #[test]
    fn a_name_beside_a_comment_of_program_code_lists_the_file() {
        for (name, text, line, what) in [
            (
                "a.abap",
                "* 'MD5'\nx = hash( 'MD5' ). \" 'SHA1'\n",
                2,
                ALGORITHM,
            ),
            (
                "a.abap",
                "a = b *\n* c. x = 'MD5'.\n  * 'MD5'\n",
                3,
                ALGORITHM,
            ),
            ("a.jl", "#= a #= b =# c =# digest(\"md5\")\n", 1, ALGORITHM),
            (
                "a.jl",
                "#= a\n=# b = \"#=\"; c = digest(\"sha1\")\n",
                2,
                ALGORITHM,
            ),
            (
                "a.lua",
                "--[==[ a ]] b\n]==] digest(\"md5\")\n",
                2,
                ALGORITHM,
            ),
            (
                "a.lua",
                "a = \"--[[\" -- b\nc = digest(\"md5\")\n",
                2,
                ALGORITHM,
            ),
            ("a.hs", "a = b --> \"md5\"\n", 1, ALGORITHM),
            ("a.dart", "/* a /* b */ c */ f('md5');\n", 1, ALGORITHM),
            (
                "a.dart",
                "var a = 'https://b.example/'; f('md5');\n",
                1,
                ALGORITHM,
            ),
            ("a.adb", "A := \"--\"; B := \"MD5\";\n", 1, ALGORITHM),
            ("a.tcl", "set a #b ; hash \"md5\"\n", 1, ALGORITHM),
            (
                "a.ml",
                "let a = (* b (* c *) *) digest \"md5\"\n",
                1,
                ALGORITHM,
            ),
            (
                "a.ml",
                "let a = '\"' and b = digest \"md5\" (* c *)\n",
                1,
                ALGORITHM,
            ),
            (
                "a.fs",
                "module A\nlet m = (*) 1 2\nlet a = MD5.Create()\n",
                3,
                FUNCTION,
            ),
            (
                "a.d",
                "module a;\nauto b = \"/+\"; auto c = md5Of(\"x\");\n",
                2,
                FUNCTION,
            ),
            ("a.clj", "(ns a)\n(f #_b (hash :md5))\n", 2, ALGORITHM),
            (
                "a.cfm",
                "<!--- a --->\n<cfset b = hash(p, \"MD5\")>\n",
                2,
                ALGORITHM,
            ),
            ("a.sas", "* a; h = md5(\"x\");\n", 1, FUNCTION),
            ("a.lhs", "Text.\n\n> a = digest \"md5\"\n", 3, ALGORITHM),
            // What stands around a variable, joins two texts or parts two
            // commands begins no comment.
            (
                "a.bat",
                "%OPENSSL% enc\r\n%SSL%\\bin\\openssl enc -des3\r\n",
                2,
                ALGORITHM,
            ),
            ("a.f90", "a = 'x' // digest('md5') ! b\n", 1, ALGORITHM),
            (
                "a.csh",
                "set a = 1 ; openssl enc -des3 -in a\n",
                1,
                ALGORITHM,
            ),
            (
                "a.awk",
                "{ a = 7 % 3 ; system(\"md5sum b\") }\n",
                1,
                ALGORITHM,
            ),
            (
                "a.jcl",
                "//S1 EXEC PGM=B,PARM='openssl enc -des3'\n",
                1,
                ALGORITHM,
            ),
        ] {
            let want = Some(Unread::Names { line, what });
            assert_eq!(scan(name, text).not_understood, want, "{name}: {text}");
        }
    }

    #[test]
    fn a_name_inside_of_a_longer_text_lists_no_file() {
        for (name, text) in [
            // A help text, the description of a function, a query.
            ("a.lua", "local help = [[\n  use \"md5\" or 'sha1'\n  md5.sum(x)\n]]\n"),
            ("a.lua", "local help = [==[\n ]] \"md5\"\n]==]\n"),
            ("a.jl", "\"\"\"\n    f(x)\n\nLike `md5` or \"sha1\".\n\"\"\"\nf(x) = x\n"),
            ("a.ex", "@doc \"\"\"\nCalls `:md5`, \"md5\" and :sha.\n\n    f(:md5)\n\"\"\"\ndef f, do: 1\n"),
            ("a.ex", "@doc ~S'''\nLike f(\"md5\").\n'''\n"),
            ("a.dart", "var help = '''\nf('md5') or \"sha1\"\n''';\n"),
            ("a.R", "help <- \"\n use 'md5' here\n\"\n"),
            ("a.fs", "module A\nlet help = \"\"\"\nuse \"md5\" here\n\"\"\"\n"),
            ("a.ml", "let help = {|\nuse \"md5\"\n|}\n"),
            (
                "a.ipynb",
                "{\"cells\":[{\"cell_type\":\"code\",\"source\":[\"a = '''\\n\",\
                 \"use \\\"md5\\\"\\n\",\"'''\\n\"]}]}",
            ),
            // A symbol in a sentence is a word of it.
            ("a.ex", "raise \"use :sha256, not :md5 here\"\n"),
            ("a.ex", "IO.puts('no :md5')\n"),
            ("a.cr", "raise \"use :sha256, not :md5 here\"\n"),
            // In these languages a colon in front of a name is something else.
            ("a.erl", "a(X) -> io:format(\"use :md5 or :sha\"), b :md5.\n"),
            ("a.bat", "call :md5 a.txt\r\ngoto :md5\r\n"),
            ("a.hs", "a = x :md5\n"),
        ] {
            assert_eq!(scan(name, text).not_understood, None, "{name}: {text}");
        }
        for (name, text, line, what) in [
            // A command that the program gives to a shell, and code behind the
            // text or put into it.
            (
                "a.lua",
                "os.execute([[\nopenssl enc -des3 -in a -out b\n]])\n",
                2,
                ALGORITHM,
            ),
            ("a.lua", "a = [[\n b ]] .. digest(\"md5\")\n", 2, ALGORITHM),
            ("a.lua", "a = digest([[md5]], [[\n b\n]])\n", 1, ALGORITHM),
            (
                "a.jl",
                "a = \"\"\"\n b $(digest(\"md5\")) \"\"\"\n",
                2,
                ALGORITHM,
            ),
            ("a.ex", "a = \"\"\"\n b\n\"\"\"\nf(:md5, a)\n", 4, ALGORITHM),
            ("a.ex", "f([:md5], \"no :sha\")\n", 1, ALGORITHM),
            ("a.ex", "f(:\"md5\", 'x')\n", 1, ALGORITHM),
            ("a.jl", "a = f(x, :md5)\n", 1, ALGORITHM),
            ("a.cr", "f(:md5, \"no :sha\")\n", 1, ALGORITHM),
            (
                "a.fs",
                "module A\nlet a = \"\"\"\nb\n\"\"\" + hash \"md5\"\n",
                4,
                ALGORITHM,
            ),
        ] {
            let want = Some(Unread::Names { line, what });
            assert_eq!(scan(name, text).not_understood, want, "{name}: {text}");
        }
    }

    #[test]
    fn a_program_in_one_long_line_is_looked_at_to_its_end() {
        let long = "a = b + 1; ".repeat(3_000);
        for (name, last) in [("a.lua", "c = digest(\"md5\")"), ("a.awk", "c = \"md5\"")] {
            let want = Some(Unread::Names {
                line: 1,
                what: ALGORITHM,
            });
            assert_eq!(scan(name, &format!("{long}{last}\n")).not_understood, want);
            assert_eq!(scan(name, &format!("{long}\n")).not_understood, None);
        }
    }

    #[test]
    fn a_file_in_which_a_reader_found_something_is_not_listed() {
        let found = scan("nginx.conf", "ssl_protocols TLSv1;\nssl_ciphers RC4-SHA;\n");
        assert!(!found.assets.is_empty());
        assert_eq!(found.not_understood, None);
    }

    #[test]
    fn program_code_that_was_read_for_its_calls_is_not_listed() {
        // C with SQL in it, whose ending says nothing to this reader.
        let code = "int f(void) { return use(c, \"RC4-SHA\", \"TLSv1\"); }\n";
        let found = scan("accounts.pc", code);
        assert!(found.code_read && found.assets.is_empty());
        assert_eq!(found.not_understood, None);
        // In a script the settings are what it assigns. The reader of program
        // code looks at its commands only.
        for name in ["setenv.sh", "setenv"] {
            let script = "#!/bin/sh\nexport FILLER=\"-Dhttps.protocols=TLSv1\"\n";
            let found = scan(name, script);
            assert!(found.code_read && found.assets.is_empty(), "{name}");
            let line_two = Unread::Names {
                line: 2,
                what: PROTOCOL,
            };
            assert_eq!(found.not_understood, Some(line_two), "{name}");
        }
    }

    #[test]
    fn a_hostile_file_is_looked_at_in_time_that_grows_with_its_size() {
        for unit in [
            "<", "<a", "<!--", "{", "{\"a\":[", "[", "\"", "\\\"", "/*", "a=", "tls ", "ssl=",
            "cipher,", "- a:\n ", "sha256:",
        ] {
            let text = unit.repeat(2_000_000 / unit.len());
            let start = crate::worktime::used();
            let _ = scan("a.conf", &text);
            let took = crate::worktime::used() - start;
            assert!(took.as_secs() < 20, "{unit}: {took:?}");
        }
    }

    /// The names of the setting that was looked at last do not stay for one
    /// with another name.
    #[test]
    fn values_of_one_list_are_read_like_the_first_and_others_by_their_name() {
        let of = |text: &str| scan("a.json", text).not_understood.is_some();
        assert!(of(
            "{\"cipher\": [\"filler\", \"filler\", \"aes-128-cbc\"]}"
        ));
        assert!(of("{\"note\": [\"filler\"], \"cipher\": \"aes-128-cbc\"}"));
        assert!(!of("{\"cipher\": null, \"note\": \"filler\"}"));
    }
}
