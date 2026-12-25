//! What is not handed on from a document that another tool wrote.
//!
//! `assess` and `merge` write the documents of other tools again, and what
//! stands in them stays as it is. One thing does not: a value that is a
//! secret by its place. That is
//!
//! * the value of a key, a password or a token
//!   (`relatedCryptoMaterialProperties.value`; that of a public key stays),
//! * the sign-in and the tokens in an address
//!   (`https://user:password@host/?token=...`), also inside a package URL. A
//!   token is known by the name before it, or by its look,
//! * the value of a property, a parameter or an environment variable whose
//!   name says that it holds one. A name is read by its words: `secretValue`
//!   has the word `secret`, `tokenizer` is a word of its own.
//!
//! Anchors (`#section-2`), checksums, commits and paths of files stay.
//!
//! It is left out, and the document says how many were. A signature over a
//! part that was changed so goes with it, because it holds no more. The
//! signature of a whole document is left to the command, which says so or
//! refuses.

use crate::output::cyclonedx::PROPERTY_PREFIX;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};

/// How many secrets were left out, in the metadata of a CycloneDX document.
pub(crate) const LEFT_OUT: &str = "handedOn.secretsLeftOut";

/// Said on an asset whose value was left out.
pub(crate) const VALUE_LEFT_OUT: &str = "value.leftOut";

/// The words that say that a value is a secret, with the signs between their
/// parts left out: `api_key`, `api-key` and `apiKey` are all `apikey`.
const SECRET_NAMES: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "pwd",
    "secret",
    "token",
    "apikey",
    "accesskey",
    "secretkey",
    "privatekey",
    "accountkey",
    "authkey",
    "subscriptionkey",
    "credential",
    "credentials",
];

/// Words for keys that are secrets, and that lists of cryptography use for the
/// algorithm of such a key as well: `encryption-key` with the value `AES-256`.
const SECRET_KEYS: &[&str] = &[
    "encryptionkey",
    "masterkey",
    "presharedkey",
    "psk",
    "sessionkey",
    "sharedkey",
    "signingkey",
];

/// Words that say it only at the end of a name: `db.pass`, but not
/// `pass.through`.
const SECRET_AT_THE_END: &[&str] = &["pass", "authorization"];

/// Words behind a name that say nothing about it: `secretValue`.
const FILLERS: &[&str] = &["value", "val", "text", "string", "raw", "plain", "header"];

/// Last words of a name that tell something about a secret and are none:
/// `token.type`, `passwordMinLength`, `secretName`.
const ABOUT_A_SECRET: &[&str] = &[
    "age",
    "alg",
    "algorithm",
    "audience",
    "bits",
    "cipher",
    "cost",
    "count",
    "created",
    "date",
    "derivation",
    "description",
    "detection",
    "detector",
    "dir",
    "enabled",
    "encoding",
    "encryption",
    "endpoint",
    "expiration",
    "expires",
    "expiry",
    "file",
    "files",
    "folder",
    "format",
    "hashing",
    "host",
    "id",
    "ids",
    "issuer",
    "iterations",
    "kdf",
    "kind",
    "label",
    "length",
    "lifetime",
    "limit",
    "location",
    "manager",
    "manufacturer",
    "max",
    "min",
    "mode",
    "model",
    "name",
    "names",
    "note",
    "notes",
    "owner",
    "path",
    "policy",
    "port",
    "provider",
    "purpose",
    "required",
    "rotation",
    "rounds",
    "scan",
    "scanner",
    "scanning",
    "scope",
    "scopes",
    "serial",
    "server",
    "service",
    "signing",
    "size",
    "status",
    "storage",
    "strength",
    "support",
    "tool",
    "ttl",
    "type",
    "uri",
    "url",
    "usage",
    "used",
    "version",
];

/// Last words of a name whose value is a secret when it looks like one.
const PERHAPS: &[&str] = &["auth", "bearer", "cookie", "jwt", "session"];

/// Names of parameters that hold a token in some addresses and something else
/// in others: 32 and more hexadecimal digits are a token there, and a
/// checksum or a commit under any other name.
const PERHAPS_PARAMETER: &[&str] = &[
    "code",
    "jsessionid",
    "k",
    "phpsessid",
    "session",
    "sessionid",
    "sid",
    "t",
];

/// How the tokens of some services begin.
const TOKEN_STARTS: &[&str] = &[
    "eyJ",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "glpat-",
    "npm_",
    "pypi-",
    "sk_live_",
    "rk_live_",
    "hvs.",
];

/// Values that a property with such a name can have without being a secret.
const NO_SECRET: &[&str] = &[
    "", "true", "false", "yes", "no", "none", "null", "0", "1", "required", "optional", "enabled",
    "disabled",
];

/// How often a part of an address is decoded, for an address in a parameter
/// of an address. What lies deeper is left out.
const DEPTH: usize = 6;

/// Take the secrets out of a document and write down in it how many there
/// were. Returns the number of this run.
pub(crate) fn clean(document: &mut Value) -> usize {
    let Some(members) = document.as_object_mut() else {
        return 0;
    };
    let mut left_out = 0;
    let mut refs = Vec::new();
    for member in members.values() {
        identifiers(member, &mut refs);
    }
    let refs = without_secrets_in(&refs);
    // The parser refuses a document that is nested deeper than 128 levels, so
    // this goes no deeper either.
    for member in members.values_mut() {
        walk(member, &refs, &mut left_out);
    }
    if left_out > 0 {
        if members.contains_key("spdxVersion") {
            note_in_spdx(members, left_out);
        } else {
            note(members, left_out);
        }
    }
    left_out
}

/// The number in the metadata, together with that of an earlier run.
fn note(document: &mut Map<String, Value>, left_out: usize) {
    #[cfg(test)]
    crate::output::names::check(LEFT_OUT);
    let full = format!("{PROPERTY_PREFIX}{LEFT_OUT}");
    let list = document
        .entry("metadata")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .and_then(|metadata| list_in(metadata, "properties"));
    let Some(list) = list else {
        return;
    };
    let earlier = list
        .iter_mut()
        .find(|p| p.get("name").and_then(Value::as_str) == Some(full.as_str()));
    match earlier {
        Some(property) => {
            let before = property
                .get("value")
                .and_then(Value::as_str)
                .and_then(|count| count.parse::<usize>().ok())
                .unwrap_or(0);
            *property =
                json!({ "name": full, "value": before.saturating_add(left_out).to_string() });
        }
        None => list.push(json!({ "name": full, "value": left_out.to_string() })),
    }
}

/// The same in SPDX 2.3, which has no properties: a line in the comment of
/// the document.
fn note_in_spdx(document: &mut Map<String, Value>, left_out: usize) {
    let line = format!(
        "{}: secrets that stood in this document and were left out: {left_out}",
        crate::TOOL_NAME
    );
    let comment = match document.get("comment").and_then(Value::as_str) {
        Some(before) if !before.trim().is_empty() => format!("{before}\n{line}"),
        _ => line,
    };
    document.insert("comment".to_string(), json!(comment));
}

/// The list in a member, which is made when it is not there.
pub(crate) fn list_in<'a>(
    members: &'a mut Map<String, Value>,
    name: &str,
) -> Option<&'a mut Vec<Value>> {
    members
        .entry(name)
        .or_insert_with(|| json!([]))
        .as_array_mut()
}

/// All identifiers of a CycloneDX document that others can refer to.
fn identifiers<'a>(value: &'a Value, refs: &mut Vec<&'a str>) {
    match value {
        Value::Object(members) => {
            refs.extend(members.get("bom-ref").and_then(Value::as_str));
            for member in members.values() {
                identifiers(member, refs);
            }
        }
        Value::Array(items) => {
            for item in items {
                identifiers(item, refs);
            }
        }
        _ => {}
    }
}

/// What the identifiers with a secret in them become. Two that differed only
/// in the secret still differ, so that each link leads to the same thing.
fn without_secrets_in(refs: &[&str]) -> HashMap<String, String> {
    let mut changed: HashMap<String, String> = HashMap::new();
    let mut taken: HashSet<String> = HashSet::new();
    let mut with_secret = Vec::new();
    for one in refs {
        match without_secrets(one) {
            Some(clean) => with_secret.push((*one, clean)),
            None => {
                taken.insert((*one).to_string());
            }
        }
    }
    // The next number for a text, so that very many equal ones take no time.
    let mut numbers: HashMap<String, usize> = HashMap::new();
    for (one, clean) in with_secret {
        if changed.contains_key(one) {
            continue;
        }
        let mut free = clean.clone();
        while !taken.insert(free.clone()) {
            let number = numbers.entry(clean.clone()).or_insert(1);
            *number = number.saturating_add(1);
            free = format!("{clean}-{number}");
        }
        changed.insert(one.to_string(), free);
    }
    changed
}

/// A text of the document without its secrets, `None` when there are none.
/// `refs` are the identifiers that had one.
fn clean_text(text: &str, refs: &HashMap<String, String>) -> Option<String> {
    if let Some(clean) = refs.get(text) {
        return Some(clean.clone());
    }
    // A link into a document holds the identifier percent-encoded.
    if let Some((document, part)) = text
        .split_once('#')
        .filter(|(document, _)| starts_with(document, "urn:cdx:"))
    {
        let part = decoded(part);
        let clean = refs.get(&part).cloned().or_else(|| without_secrets(&part));
        return clean.map(|part| format!("{document}#{}", crate::output::sarif::uri(&part)));
    }
    without_secrets(text)
}

fn walk(value: &mut Value, refs: &HashMap<String, String>, left_out: &mut usize) {
    match value {
        Value::Object(members) => {
            let before = *left_out;
            *left_out += usize::from(take_value(members));
            *left_out += usize::from(take_named(members));
            for member in members.values_mut() {
                walk(member, refs, left_out);
            }
            if *left_out > before && members.get("signature").is_some_and(Value::is_object) {
                members.remove("signature");
            }
        }
        Value::Array(items) => {
            for item in items {
                walk(item, refs, left_out);
            }
        }
        Value::String(text) => {
            if let Some(clean) = clean_text(text, refs) {
                *text = clean;
                *left_out += 1;
            }
        }
        _ => {}
    }
}

/// Take out the value of a key, a password or a token that stands on a
/// component, and say so there. Only a public key may be shown.
pub(crate) fn take_value(component: &mut Map<String, Value>) -> bool {
    let taken = component
        .get_mut("cryptoProperties")
        .and_then(|crypto| crypto.get_mut("relatedCryptoMaterialProperties"))
        .and_then(Value::as_object_mut)
        .is_some_and(|material| {
            material.get("type").and_then(Value::as_str) != Some("public-key")
                && material.remove("value").is_some()
        });
    if taken {
        if let Some(list) = list_in(component, "properties") {
            mark(list);
        }
    }
    taken
}

/// Say among the properties of an asset that its value was left out.
pub(crate) fn mark(properties: &mut Vec<Value>) {
    #[cfg(test)]
    crate::output::names::check(VALUE_LEFT_OUT);
    let full = format!("{PROPERTY_PREFIX}{VALUE_LEFT_OUT}");
    properties.retain(|p| p.get("name").and_then(Value::as_str) != Some(full.as_str()));
    properties.push(json!({ "name": full, "value": "true" }));
}

/// Whether an asset says that its value was left out.
pub(crate) fn is_marked(component: &Value) -> bool {
    let full = format!("{PROPERTY_PREFIX}{VALUE_LEFT_OUT}");
    crate::output::parts::property(component, &full) == Some("true")
}

/// Take out the value of a property whose name says that it is a secret. The
/// properties of this tool hold none.
fn take_named(members: &mut Map<String, Value>) -> bool {
    let text = |member: &str| members.get(member).and_then(Value::as_str);
    let secret = match (text("name"), text("value")) {
        (Some(name), Some(value)) => {
            !name.starts_with(PROPERTY_PREFIX) && holds_a_secret(name, value)
        }
        _ => false,
    };
    secret && members.remove("value").is_some()
}

fn is_no_mere_answer(value: &str) -> bool {
    !NO_SECRET.contains(&value.trim().to_ascii_lowercase().as_str())
}

/// Whether the value of a property or of a variable is a secret.
fn holds_a_secret(name: &str, value: &str) -> bool {
    if !is_no_mere_answer(value) || is_working_folder(name, value) {
        return false;
    }
    let value = value.trim();
    match said_by(name) {
        Says::Secret => true,
        Says::Key => names_no_algorithm(value),
        // `tokens` is a number of them, or a list.
        Says::Several => !value.bytes().all(|b| b.is_ascii_digit()),
        Says::About => looks_like_a_token(value),
        Says::Perhaps => {
            let scheme = value.split_once(' ').map_or("", |(scheme, _)| scheme);
            looks_like_a_token(value)
                || ["bearer", "basic"]
                    .iter()
                    .any(|known| scheme.eq_ignore_ascii_case(known))
        }
        Says::Nothing => false,
    }
}

/// Whether this is one of the variables `PWD` and `OLDPWD`, which hold the
/// absolute path of a folder (POSIX, `cd`). In small letters, or with another
/// value, `pwd` is short for a password.
fn is_working_folder(name: &str, value: &str) -> bool {
    let name = name.trim();
    let variable = name
        .strip_prefix("env")
        .and_then(|rest| rest.strip_prefix(['.', ':']))
        .unwrap_or(name);
    let drive = value.as_bytes();
    let absolute = value.starts_with('/')
        || drive.first().is_some_and(u8::is_ascii_alphabetic)
            && matches!(drive.get(1..3), Some(b":\\" | b":/"));
    matches!(variable, "PWD" | "OLDPWD") && absolute
}

/// What a name says about its value.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Says {
    /// It is a secret: `DB_PASSWORD`, `secretValue`, `foo.token.bar`.
    Secret,
    /// It is a key, or tells its algorithm: `encryption-key`.
    Key,
    /// It is several of them, or their number: `tokens`.
    Several,
    /// It tells something about a secret: `token.type`.
    About,
    /// It can be one: `auth`.
    Perhaps,
    Nothing,
}

fn said_by(name: &str) -> Says {
    let mut words = words(name);
    while words.len() > 1 && words.last().is_some_and(|w| FILLERS.contains(&w.as_str())) {
        words.pop();
    }
    let last = words.last().map_or("", String::as_str);
    let mut joined = String::new();
    let mut says = Says::Nothing;
    for word in &words {
        joined.push_str(word);
        let ends_with_one = |text: &str| SECRET_NAMES.iter().any(|end| text.ends_with(end));
        // The mark of a .NET assembly is a short form of its public key.
        if joined.ends_with("publickeytoken") {
            continue;
        }
        if ends_with_one(&joined) {
            says = Says::Secret;
        } else if says != Says::Secret && ends_with_a_key(&joined, word) {
            says = Says::Key;
        } else if says == Says::Nothing && joined.strip_suffix('s').is_some_and(ends_with_one) {
            says = Says::Several;
        }
    }
    if says != Says::Nothing {
        // The `secret_id` of a role is a secret itself.
        let about = ABOUT_A_SECRET.contains(&last) && !joined.ends_with("secretid");
        return if about { Says::About } else { says };
    }
    let name = name.trim().to_ascii_lowercase();
    if SECRET_AT_THE_END.contains(&last) || name == "_auth" || name.ends_with(":_auth") {
        Says::Secret
    } else if PERHAPS.contains(&last) {
        Says::Perhaps
    } else {
        Says::Nothing
    }
}

/// Whether the words so far end with the name of a secret key. `psk` is a word
/// of its own.
fn ends_with_a_key(joined: &str, word: &str) -> bool {
    SECRET_KEYS.iter().any(|key| match *key {
        "psk" => word == "psk",
        key => joined.ends_with(key),
    })
}

/// Whether a value is neither the name of an algorithm nor a size.
fn names_no_algorithm(value: &str) -> bool {
    crate::knowledge::names::parse(value).is_none() && !value.bytes().all(|b| b.is_ascii_digit())
}

/// Whether a text of a document holds a secret that is left out of a result,
/// so that no message repeats it.
pub(crate) fn has_a_secret(text: &str) -> bool {
    // A message is judged more strictly than a result: a text that is no
    // address can hold one too, and settings can stand in a row.
    let in_a_piece = |piece: &str| {
        looks_like_a_token(piece)
            || piece
                .split_once('=')
                .is_some_and(|(name, value)| is_secret_parameter(name) && is_no_mere_answer(value))
    };
    without_secrets(text).is_some()
        || !crate::knowledge::vocabulary::keys_in(text).is_empty()
        || text
            .split(|c: char| c.is_whitespace() || PARAMETER_SIGNS.contains(&c))
            .any(in_a_piece)
}

/// The words of a name in small letters. They end at a sign, at a digit and
/// where the case changes: `APIKey_2` has the words `api` and `key`.
fn words(name: &str) -> Vec<String> {
    let mut words: Vec<String> = Vec::new();
    let mut word = String::new();
    let mut before = ' ';
    let mut signs = name.chars().peekable();
    while let Some(sign) = signs.next() {
        let next_is_small = signs.peek().is_some_and(|next| next.is_lowercase());
        let begins = sign.is_uppercase()
            && (before.is_lowercase() || before.is_uppercase() && next_is_small);
        if (begins || !sign.is_alphabetic()) && !word.is_empty() {
            words.push(std::mem::take(&mut word));
        }
        if sign.is_alphabetic() {
            word.extend(sign.to_lowercase());
        }
        before = sign;
    }
    if !word.is_empty() {
        words.push(word);
    }
    words
}

/// Whether a text looks like a token that a computer made: 20 letters and
/// digits or more, in which small letters, capital letters and digits change
/// all the time. Words with numbers in them do not
/// (`Using-TLS-1.3-with-Java17`), and hexadecimal digits are the checksum or
/// the commit that a list of software is full of.
pub(crate) fn looks_like_a_token(text: &str) -> bool {
    let of_a_token = |b: u8| b.is_ascii_alphanumeric() || b"-_.~+/=".contains(&b);
    if text.len() < 20 || !text.bytes().all(of_a_token) {
        return false;
    }
    let known = TOKEN_STARTS.iter().any(|start| {
        text.strip_prefix(start).is_some_and(|rest| {
            rest.len() >= 16
                && rest.bytes().take(16).all(|b| b.is_ascii_alphanumeric())
                && rest.bytes().any(|b| b.is_ascii_digit())
        })
    });
    let (mut signs, mut pairs, mut changes) = (0usize, 0usize, 0usize);
    for run in text.split(|c: char| !c.is_ascii_alphanumeric()) {
        if is_hexadecimal(run) {
            continue;
        }
        let run = run.as_bytes();
        signs = signs.saturating_add(run.len());
        pairs = pairs.saturating_add(run.len().saturating_sub(1));
        let after = run.iter().skip(1);
        for (at, (one, next)) in run.iter().zip(after).enumerate() {
            let third = run.get(at.saturating_add(2));
            let change = one.is_ascii_digit() != next.is_ascii_digit()
                || one.is_ascii_lowercase() && next.is_ascii_uppercase()
                || one.is_ascii_uppercase()
                    && next.is_ascii_uppercase()
                    && third.is_some_and(u8::is_ascii_lowercase);
            changes = changes.saturating_add(usize::from(change));
        }
    }
    known || signs >= 20 && changes >= 6 && changes.saturating_mul(10) >= pairs.saturating_mul(3)
}

/// Whether a text has hexadecimal digits alone, in one case.
fn is_hexadecimal(text: &str) -> bool {
    text.bytes().all(|b| b.is_ascii_hexdigit())
        && !(text.bytes().any(|b| b.is_ascii_lowercase())
            && text.bytes().any(|b| b.is_ascii_uppercase()))
}

/// Whether the name of a parameter says that it holds a secret. `sig` and the
/// names that end with `signature` belong to addresses that are signed in
/// advance.
fn is_secret_parameter(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(said_by(name), Says::Secret | Says::Key | Says::Several)
        || lower.ends_with("signature")
        || matches!(lower.as_str(), "sig" | "auth" | "key" | "jwt")
}

/// Whether a value is one by its look, under a name that does not say it.
fn is_token(name: &str, value: &str) -> bool {
    // The checksum of a package, in the base64 of npm too.
    let checksum = ["sha1", "sha256", "sha384", "sha512", "md5"]
        .iter()
        .any(|known| starts_with(value, known) || name.eq_ignore_ascii_case(known))
        || ["checksum", "digest", "hash", "integrity"]
            .iter()
            .any(|known| name.eq_ignore_ascii_case(known));
    let perhaps = PERHAPS_PARAMETER
        .iter()
        .any(|known| name.eq_ignore_ascii_case(known));
    !checksum && looks_like_a_token(value) || perhaps && value.len() >= 32 && is_hexadecimal(value)
}

/// A text without the secrets in it: the value of `NAME=value`, as an
/// environment variable is written, and those in addresses and package URLs.
/// `None` when there are none.
fn without_secrets(text: &str) -> Option<String> {
    if let Some((name, value)) = text.split_once('=') {
        let of_a_name = |b: u8| b.is_ascii_alphanumeric() || b"_-.".contains(&b);
        if name.bytes().all(of_a_name) && holds_a_secret(name, value) {
            return Some(format!("{name}="));
        }
    }
    if starts_with(text, "pkg:") {
        return package_without_secrets(text);
    }
    // An address can go without its scheme: `/download?token=...`.
    let no_address = |c: char| ends_an_address(c) || matches!(c, '(' | ')' | '{' | '}');
    let bare = text.contains('?') && !text.contains("://") && !text.contains(no_address);
    let first = if bare { First::Path } else { First::Text };
    addresses_without_secrets(text, first, DEPTH)
}

fn starts_with(text: &str, start: &str) -> bool {
    text.get(..start.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(start))
}

/// What a text begins with, before the first address in it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum First {
    /// Words, which stay as they are.
    Text,
    /// A path, with parameters behind it.
    Path,
    /// A parameter.
    Parameter,
}

/// A text whose addresses have no sign-in and no parameter with a secret.
fn addresses_without_secrets(text: &str, first: First, depth: usize) -> Option<String> {
    let mut out = String::new();
    let mut rest = text;
    let mut changed = false;
    if first != First::Text {
        let (before, after) = rest.split_at(next_address(rest, first).unwrap_or(rest.len()));
        changed |= push_parameters(before, first, depth, &mut out);
        rest = after;
    }
    while let Some((before, after)) = rest.split_once("://") {
        out.push_str(before);
        let web = ends_in(&out, "http") || ends_in(&out, "https");
        out.push_str("://");
        let next = next_address(after, First::Path).unwrap_or(after.len());
        let (address, _) = after.split_at(next);
        let (address, next) =
            after.split_at(address.find(ends_an_address).unwrap_or(address.len()));
        changed |= push_address(address, web, depth, &mut out);
        rest = next;
    }
    out.push_str(rest);
    changed.then_some(out)
}

/// An address goes to a space or a quote, or to where another one begins in it
/// (`https://proxy/https://user:password@host/`).
fn ends_an_address(sign: char) -> bool {
    sign.is_whitespace() || matches!(sign, '"' | '\'' | '<' | '>' | '\\')
}

/// Where the `://` of the next address stands. One in the value of a secret
/// (`?password=a://b`) is a part of that value.
fn next_address(text: &str, first: First) -> Option<usize> {
    let mut from = 0usize;
    loop {
        let rest = text.get(from..)?;
        let at = rest.find("://")?;
        let (head, behind) = rest.split_at(at);
        let begin = head.rfind(PARAMETER_SIGNS);
        let piece = begin.and_then(|begin| head.get(begin.saturating_add(1)..));
        let piece = piece.or((first == First::Parameter && from == 0).then_some(head));
        let secret = piece
            .and_then(|piece| piece.split_once('='))
            .is_some_and(|(name, _)| is_secret_parameter(&decoded(name)));
        if !secret {
            return Some(from.saturating_add(at));
        }
        let end = behind.find(PARAMETER_SIGNS)?;
        // Behind the end of an address its parameters say nothing.
        if head.contains(ends_an_address) || behind.get(..end)?.contains(ends_an_address) {
            return Some(from.saturating_add(at));
        }
        from = from.saturating_add(at).saturating_add(end);
    }
}

fn ends_in(text: &str, end: &str) -> bool {
    text.len()
        .checked_sub(end.len())
        .and_then(|at| text.as_bytes().get(at..))
        .is_some_and(|tail| tail.eq_ignore_ascii_case(end.as_bytes()))
}

/// Write what stands behind the `://` of an address, without the sign-in and
/// the parameters that hold a secret. Returns whether something was left out.
fn push_address(address: &str, web: bool, depth: usize, out: &mut String) -> bool {
    let end = address.find(['/', '?', '#']).unwrap_or(address.len());
    let (host, _) = address.split_at(end);
    // A password with a sign in it that had to be encoded goes on behind the
    // place where the host would end: `user:pass/word@host`.
    let torn = host
        .rsplit_once(':')
        .is_some_and(|(_, port)| !port.ends_with(']') && !port.bytes().all(|b| b.is_ascii_digit()));
    let at = host
        .rfind('@')
        .or_else(|| address.rfind('@').filter(|_| torn))
        .map(|at| (at, "@"))
        .or_else(|| Some((host.rfind("%40").filter(|_| torn)?, "%40")));
    let Some((at, sign)) = at else {
        return push_parameters(address, First::Path, depth, out);
    };
    let (user, behind) = address.split_at(at);
    let account = user.split_once(':').map_or(user, |(account, _)| account);
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"._-+%$~".contains(&b);
    // `ssh://git@host` names an account that everybody uses. On the web the
    // part before the sign is a password or a token itself.
    let kept = match (web, user) {
        (true, "git") => user,
        (true, _) => "",
        (false, _) if account.bytes().all(plain) => account,
        // No account: `//host;password=pass@word`. Where the secret ends
        // cannot be told, so nothing of the address is shown.
        (false, _) => return true,
    };
    out.push_str(kept);
    let behind = behind.strip_prefix(sign).unwrap_or(behind);
    if !kept.is_empty() {
        out.push('@');
    }
    push_parameters(behind, First::Path, depth, out) || kept.len() != user.len()
}

/// The signs before a parameter: `?` and `&`, the `#` in which some services
/// send a token, or a `;` as in the addresses of JDBC.
const PARAMETER_SIGNS: [char; 4] = ['?', '#', '&', ';'];

/// Write a host, a path and their parameters, without those that hold a
/// secret.
fn push_parameters(text: &str, first: First, depth: usize, out: &mut String) -> bool {
    let mut changed = false;
    let mut at = 0usize;
    // What is written in place of the next sign, when the first parameter of
    // a list was left out: the sign that begins the list, or nothing.
    let mut open: Option<Option<char>> = None;
    for piece in text.split(PARAMETER_SIGNS) {
        let before = at.checked_sub(1).and_then(|at| text.as_bytes().get(at));
        let sign = before.map(|b| char::from(*b));
        at = at.saturating_add(piece.len()).saturating_add(1);
        let begins = matches!(sign, Some('?' | '#'));
        let part = if sign.is_none() && first != First::Parameter {
            path(piece, depth)
        } else {
            parameter(piece, depth)
        };
        let clean = match &part {
            Part::Same => piece,
            Part::Changed(clean) => clean,
            Part::Gone => {
                changed = true;
                if begins || sign.is_none() {
                    open = Some(sign);
                }
                continue;
            }
        };
        changed |= part != Part::Same;
        out.extend(if begins { sign } else { open.unwrap_or(sign) });
        open = None;
        out.push_str(clean);
    }
    changed
}

/// What is left of a part of an address.
#[derive(PartialEq, Eq)]
enum Part {
    Same,
    Changed(String),
    Gone,
}

/// A host and a path. They can hold another address, or parameters, in
/// percent codes: `/login%3Ftoken%3D...`.
fn path(text: &str, depth: usize) -> Part {
    let (host, path) = text.split_at(text.find('/').unwrap_or(text.len()));
    match encoded_part(path, First::Path, depth) {
        Part::Changed(clean) => Part::Changed(format!("{host}{clean}")),
        Part::Gone => Part::Changed(format!("{host}/")),
        Part::Same => Part::Same,
    }
}

/// A parameter with its name, or a value without one.
fn parameter(piece: &str, depth: usize) -> Part {
    let (name, value) = match piece.split_once('=') {
        Some((name, value)) => (Some(name), value),
        None => (None, piece),
    };
    let plain = decoded(value);
    let label = name.map(decoded).unwrap_or_default();
    // `max_tokens=4096` is a number of them.
    let number = said_by(&label) == Says::Several && plain.bytes().all(|b| b.is_ascii_digit());
    if is_secret_parameter(&label) && !number && is_no_mere_answer(&plain)
        || is_token(&label, &plain)
    {
        return Part::Gone;
    }
    match (encoded_part(value, First::Parameter, depth), name) {
        (Part::Changed(clean), Some(name)) => Part::Changed(format!("{name}={clean}")),
        (Part::Gone, Some(name)) => Part::Changed(format!("{name}=")),
        (part, _) => part,
    }
}

/// A part of an address in which percent codes can hide an address or
/// parameters.
fn encoded_part(text: &str, first: First, depth: usize) -> Part {
    if !text.contains('%') {
        return Part::Same;
    }
    let plain = decoded(text);
    if plain == text
        || !plain.contains("://") && !plain.contains(PARAMETER_SIGNS) && !plain.contains('=')
            // A code in the code: what it hides is seen one step deeper.
            && !plain.contains('%')
    {
        return Part::Same;
    }
    let Some(depth) = depth.checked_sub(1) else {
        return Part::Gone;
    };
    match addresses_without_secrets(&plain, first, depth) {
        Some(clean) if clean.is_empty() => Part::Gone,
        Some(clean) => Part::Changed(crate::output::sarif::uri(&clean)),
        None => Part::Same,
    }
}

/// A package URL (`pkg:type/name@version?key=value#part`) without the secrets
/// in its qualifiers. Those that hold an address (`vcs_url`, `download_url`,
/// `repository_url`) hold it percent-encoded. The part is a path in the
/// package and stays, unless it is a parameter with the name of a secret.
fn package_without_secrets(text: &str) -> Option<String> {
    let (whole, part) = text.split_once('#').unwrap_or((text, ""));
    let (package, qualifiers) = whole.split_once('?').unwrap_or((whole, ""));
    let mut changed = false;
    let mut pieces = |text: &str, named: bool| {
        let mut kept: Vec<String> = Vec::new();
        for one in text.split('&') {
            match parameter(one, DEPTH) {
                Part::Gone => changed = true,
                Part::Changed(clean) => {
                    changed = true;
                    kept.push(clean);
                }
                Part::Same => match addresses_without_secrets(one, First::Text, DEPTH) {
                    Some(clean) if named => {
                        changed = true;
                        kept.push(clean);
                    }
                    _ => kept.push(one.to_string()),
                },
            }
        }
        kept.join("&")
    };
    let qualifiers = pieces(qualifiers, true);
    let part = if part.contains('=') {
        pieces(part, false)
    } else {
        part.to_string()
    };
    let package = match addresses_without_secrets(package, First::Text, DEPTH) {
        Some(clean) => {
            changed = true;
            clean
        }
        None => package.to_string(),
    };
    let with = |sign: &str, text: String| match text.as_str() {
        "" => text,
        _ => format!("{sign}{text}"),
    };
    changed.then(|| format!("{package}{}{}", with("?", qualifiers), with("#", part)))
}

/// A text with its percent codes undone.
fn decoded(text: &str) -> String {
    let mut out = Vec::with_capacity(text.len());
    let mut rest = text.as_bytes();
    while let Some((&byte, next)) = rest.split_first() {
        let code = next
            .get(..2)
            .filter(|digits| byte == b'%' && digits.iter().all(u8::is_ascii_hexdigit))
            .and_then(|digits| std::str::from_utf8(digits).ok())
            .and_then(|digits| u8::from_str_radix(digits, 16).ok());
        out.push(code.unwrap_or(byte));
        rest = match code {
            Some(_) => next.get(2..).unwrap_or_default(),
            None => next,
        };
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_in_an_address_is_left_out() {
        for (address, want) in [
            ("https://u:p@example.org/a", "https://example.org/a"),
            (
                "https://FILLER@example.org/a.git",
                "https://example.org/a.git",
            ),
            ("HTTPS://u:p@example.org", "HTTPS://example.org"),
            (
                "git+https://u:p@example.org/a.git@v1#sub",
                "git+https://example.org/a.git@v1#sub",
            ),
            ("https://u:p@x@example.org/a", "https://example.org/a"),
            ("https://u:p;x&y@example.org/a", "https://example.org/a"),
            ("https://u:p/w?x@example.org/a", "https://example.org/a"),
            ("https://[::1]:8443/a?token=T#b", "https://[::1]:8443/a#b"),
            (
                "https://proxy.example/https://u:p@example.org/a",
                "https://proxy.example/https://example.org/a",
            ),
            (
                "https://a.example/?url=https://u:p@example.org/a&token=T",
                "https://a.example/?url=https://example.org/a",
            ),
            (
                "jdbc:sqlserver://db.example:1433;user=sa;password=p;encrypt=true",
                "jdbc:sqlserver://db.example:1433;user=sa;encrypt=true",
            ),
            (
                "jdbc:sqlserver://db.example;user=sa;password=p@w",
                "jdbc:sqlserver://",
            ),
            ("ssh://git:p@example.org/a", "ssh://git@example.org/a"),
            ("ftp://:p@example.org/a", "ftp://example.org/a"),
            (
                "postgresql://app:p@db.example:5432/shop?sslmode=require",
                "postgresql://app@db.example:5432/shop?sslmode=require",
            ),
            (
                "https://example.org/a?x=1&token=T&y=2#part",
                "https://example.org/a?x=1&y=2#part",
            ),
            (
                "https://example.org/a?access_token=T",
                "https://example.org/a",
            ),
            (
                "https://example.org/a#access_token=T&state=1",
                "https://example.org/a#state=1",
            ),
            (
                "https://b.example/f?X-Amz-Credential=A&X-Amz-Date=D&X-Amz-Signature=S",
                "https://b.example/f?X-Amz-Date=D",
            ),
            (
                "see https://u:p@one.example/ and https://two.example/?sig=S.",
                "see https://one.example/ and https://two.example/",
            ),
            (
                r#"{"url":"https://u:p@example.org/a?token=T"}"#,
                r#"{"url":"https://example.org/a"}"#,
            ),
            (
                r#"{\"url\":\"https://example.org/a?token=T\"}"#,
                r#"{\"url\":\"https://example.org/a\"}"#,
            ),
        ] {
            assert_eq!(without_secrets(address).as_deref(), Some(want));
        }
    }

    #[test]
    fn a_secret_in_a_package_url_or_a_variable_is_left_out() {
        for (text, want) in [
            (
                "pkg:npm/a@1?vcs_url=git%2Bhttps://u:p%40example.org/a.git",
                "pkg:npm/a@1?vcs_url=git%2Bhttps%3A//example.org/a.git",
            ),
            (
                "pkg:generic/a@1?download_url=https%3A%2F%2Fexample.org%2Fa%3Ftoken%3DT%26x%3D1&arch=x86#sub",
                "pkg:generic/a@1?download_url=https%3A//example.org/a%3Fx%3D1&arch=x86#sub",
            ),
            ("pkg:generic/a@1?token=T", "pkg:generic/a@1"),
            ("DB_PASSWORD=p", "DB_PASSWORD="),
            ("npm_config_token=p=q", "npm_config_token="),
        ] {
            assert_eq!(without_secrets(text).as_deref(), Some(want));
        }
    }

    #[test]
    fn a_text_without_a_secret_stays_as_it_is() {
        for text in [
            "https://example.org/a?x=1&token=&y#part",
            "https://example.org/@scope/name",
            "https://git@example.org/a.git",
            "https://example.org/a?",
            "https://[::1]/a@b",
            "https://example.org:8443/a@b?x=1;y=2",
            "https://example.org/monkey?id=5&keyword=a",
            "ssh://git@example.org/a",
            "http://cyclonedx.org/schema/bom-1.7.schema.json",
            "://",
            "pkg:npm/%40scope/name@1.0",
            "pkg:rpm/a@1?arch=x86_64&repository_url=https%3A%2F%2Fexample.org",
            "mailto:security@example.org",
            "PWD=/build",
            "USE_TOKEN=true",
            "a password=b in a sentence",
            "100%",
            "",
        ] {
            assert_eq!(without_secrets(text), None, "{text}");
        }
    }

    /// Letters and digits as a computer makes a token of them, put together
    /// here so that no check for secrets takes them for one.
    fn token_like() -> String {
        ["aB3", "dE6", "gH9"].concat().repeat(4)
    }

    #[test]
    fn a_token_is_known_by_its_look_where_no_name_says_it() {
        let token = token_like();
        let hexadecimal = "0a1b".repeat(8);
        let small = "a1b2z3".repeat(5);
        for (text, want) in [
            ("https://a.example/p?k={}&x=1", "https://a.example/p?x=1"),
            (
                "https://a.example/p?x=1&t={}#part",
                "https://a.example/p?x=1#part",
            ),
            ("https://a.example/p?{}", "https://a.example/p"),
            ("https://a.example/p#{}", "https://a.example/p"),
            (
                "https://a.example/#/start?t={}",
                "https://a.example/#/start",
            ),
            ("file:///srv/a.pem?x={}", "file:///srv/a.pem"),
            (
                "pkg:generic/a@1?x={}&arch=x86#sub",
                "pkg:generic/a@1?arch=x86#sub",
            ),
        ] {
            for token in [&token, &small] {
                let text = text.replace("{}", token);
                assert_eq!(without_secrets(&text).as_deref(), Some(want), "{text}");
            }
        }
        // Hexadecimal digits are a checksum or a commit, but not here.
        for name in ["k", "T", "code", "jsessionid"] {
            let text = format!("https://a.example/p?{name}={hexadecimal}");
            assert_eq!(
                without_secrets(&text).as_deref(),
                Some("https://a.example/p")
            );
        }
        for text in [
            format!("https://a.example/p?id={hexadecimal}"),
            format!("git+https://a.example/p.git#{hexadecimal}"),
            format!("https://a.example/a.tgz#sha512-{token}=="),
            format!("https://a.example/a.whl#sha256={hexadecimal}"),
            format!("pkg:generic/a@1?checksum=sha256:{hexadecimal}"),
            format!("pkg:generic/a@1#lib/{token}"),
        ] {
            assert_eq!(without_secrets(&text), None, "{text}");
        }
    }

    #[test]
    fn a_secret_in_percent_codes_is_left_out() {
        for (text, want) in [
            (
                "https://a.example/p#%61ccess_token%3DT",
                "https://a.example/p",
            ),
            (
                "https://a.example/p%23access_token%3DT",
                "https://a.example/p",
            ),
            (
                "https://a.example/p%3ftoken%3dT%26x%3d1",
                "https://a.example/p%3Fx%3D1",
            ),
            (
                "https://a.example/?next=%2Fb%3Ftoken%3DT&x=1",
                "https://a.example/?next=/b&x=1",
            ),
            (
                "https://a.example/?next=https%3A%2F%2Fu%3Ap%40b.example%2F&x=1",
                "https://a.example/?next=https%3A//b.example/&x=1",
            ),
            // Twice, and a sign in the secret itself.
            (
                "https://a.example/?next=%252Fb%253Ftoken%253DT",
                "https://a.example/?next=/b",
            ),
            (
                "https://a.example/?password=a%26b%23c&x=1",
                "https://a.example/?x=1",
            ),
            ("https://u:p%40a.example/p", "https://a.example/p"),
        ] {
            assert_eq!(without_secrets(text).as_deref(), Some(want), "{text}");
        }
    }

    #[test]
    fn what_a_setting_says_about_a_password_is_no_secret() {
        for name in [
            "passwordEncryption",
            "password.kdf",
            "password_hashing",
            "password-hash-iterations",
            "token.cipher",
            "token_signing",
            "secretStorage",
            "apiKeyBits",
            "password.key.derivation",
        ] {
            assert_eq!(said_by(name), Says::About, "{name}");
        }
        // The value itself, whatever its form.
        for name in [
            "passwordHash",
            "password.encrypted",
            "token",
            "cipher.password",
        ] {
            assert_eq!(said_by(name), Says::Secret, "{name}");
        }
    }

    #[test]
    fn names_of_parameters_are_read_by_their_words() {
        for (text, want) in [
            (
                "https://a.example/?user_pass=p&x=1",
                "https://a.example/?x=1",
            ),
            ("https://a.example/?tokenValue=p", "https://a.example/"),
            // Twice, once without a value.
            (
                "https://a.example/?token=&TOKEN=p&x=1&token=q",
                "https://a.example/?token=&x=1",
            ),
            // Another address in the secret goes with it.
            (
                "https://a.example/?password=a://b/c&x=1",
                "https://a.example/?x=1",
            ),
            ("/a?token=p#part", "/a#part"),
            ("PKG:generic/a?token=p", "PKG:generic/a"),
            ("pkg:generic/a#access_token=p", "pkg:generic/a"),
            ("--password=p", "--password="),
            ("db.pass=p", "db.pass="),
        ] {
            assert_eq!(without_secrets(text).as_deref(), Some(want), "{text}");
        }
    }

    #[test]
    fn anchors_paths_and_harmless_parameters_stay() {
        for text in [
            "https://example.org/docs#section-2",
            "https://example.org/docs#frag-of-somebody",
            "https://example.org/docs#Using-TLS-1.3-with-Java17-and-RFC5280",
            "https://example.org/docs#secret-rotation",
            "https://example.org/docs#token",
            "https://example.org/a#L10-L20",
            "https://example.org/a#egg=name&subdirectory=src",
            "https://example.org/?t=90&k=short",
            "https://example.org/?token_type=bearer&max_tokens=4096",
            "https://example.org/?tokenizer=bert&compass=north&author=me",
            "https://example.org/?q=a%26b%3Dc&x=%E4%BD%A0",
            "https://example.org/a%23b/c",
            "https://spdx.org/spdxdocs/a-3f2504e0-4f89-41d3-9a0c-0305e82c3301#SPDXRef-Package",
            "file:///srv/somebody/secret.key",
            "FILE://localhost/srv/somebody/k.pem",
            "pkg:npm/a@1#sub/path",
            "pkg:golang/example.org/a@v0.0.0-20210921155107-089bfa567519#sub/path",
            "urn:cdx:99999999-9999-4999-8999-999999999999/1#ref",
            "really?",
            "PublicKeyToken=b77a5c561934e089",
        ] {
            assert_eq!(clean_text(text, &HashMap::new()), None, "{text}");
        }
    }

    #[test]
    fn the_name_of_a_secret_key_says_it_unless_the_value_is_an_algorithm() {
        for name in [
            "pre_shared_key",
            "PreSharedKey",
            "psk",
            "wifi.psk",
            "ENCRYPTION_KEY",
            "master-key",
            "app.signingKey",
            "session_key",
            "AZURE_SHARED_KEY",
        ] {
            assert!(holds_a_secret(name, "FILLER-1"), "{name}");
            for harmless in ["AES-256-GCM", "RSA-2048", "256", "true", ""] {
                assert!(!holds_a_secret(name, harmless), "{name} {harmless}");
            }
        }
        for (name, value) in [
            ("encryption-key.algorithm", "FILLER-1"),
            ("signing.key.id", "FILLER-1"),
            ("key", "FILLER-1"),
            ("monkey", "FILLER-1"),
            ("epsk", "FILLER-1"),
            ("keyboard", "FILLER-1"),
        ] {
            assert!(!holds_a_secret(name, value), "{name}");
        }
        // A password that is the name of an algorithm is a password.
        assert!(holds_a_secret("password", "AES-256-GCM"));
        assert_eq!(
            without_secrets("https://h/?psk=FILLER-1&a=b").as_deref(),
            Some("https://h/?a=b")
        );
    }

    #[test]
    fn a_name_is_read_by_its_words() {
        for name in [
            "Authorization",
            "http.authorization.header",
            "pwd",
            "db.PWD",
            "PASS",
            "db.pass",
            "dbPass2",
            "secretValue",
            "SECRET_VALUE",
            "foo.token.bar",
            "bearerToken",
            "bearertoken",
            "APIKey",
            "api-key_2",
            "apikey.prod",
            "AWS_SECRET_ACCESS_KEY",
            "passPhrase",
            "x_password",
            "password1",
            "passwords",
            "secret_id",
            "npm:_auth",
            "credentials",
        ] {
            assert!(holds_a_secret(name, "FILLER"), "{name}");
            assert!(!holds_a_secret(name, " True "), "{name}");
            assert!(!holds_a_secret(name, ""), "{name}");
        }
        for name in [
            "tokenizer",
            "author",
            "authority",
            "authorizationUrl",
            "keySize",
            "compass",
            "bypass",
            "passed",
            "pass.through",
            "encompass_all",
            "secretary",
            "public_key_note",
            "publicKeyToken",
            "PublicKeyToken",
            "token.type",
            "passwordMinLength",
            "secretName",
            "access_key_id",
            "auth",
            "key",
            "",
        ] {
            assert!(!holds_a_secret(name, "FILLER"), "{name}");
        }
        assert!(!holds_a_secret("tokens", "5"));
        assert!(holds_a_secret("tokens", "a,b"));
        // Under a name that only speaks of a secret its look decides.
        assert!(holds_a_secret("token.name", &token_like()));
        assert!(holds_a_secret("auth", &token_like()));
        assert!(holds_a_secret("auth", "Bearer FILLER"));
        assert!(!holds_a_secret("signature", &token_like()));
    }

    #[test]
    fn the_variables_for_a_folder_stay_with_a_folder_in_them() {
        for (name, value, secret) in [
            ("PWD", "/build", false),
            ("OLDPWD", "/", false),
            ("env.PWD", "/build", false),
            ("PWD", r"C:\build", false),
            ("PWD", "FILLER", true),
            ("OLDPWD", "FILLER", true),
            ("pwd", "/FILLER", true),
            ("DB_PWD", "/FILLER", true),
        ] {
            assert_eq!(holds_a_secret(name, value), secret, "{name} {value}");
        }
    }

    #[test]
    fn links_stay_equal_and_identifiers_stay_apart() {
        let encoded = |text: &str| crate::output::sarif::uri(text);
        let one = "https://example.org/a?token=FILLER-1";
        let two = "https://example.org/a?token=FILLER-2";
        let mut document = json!({
            "bomFormat": "CycloneDX",
            "components": [
                { "bom-ref": one },
                { "bom-ref": two },
                { "bom-ref": "https://example.org/a#part" }
            ],
            "services": [{ "bom-ref": "https://example.org/a" }],
            "dependencies": [{ "ref": one, "dependsOn": [two, "https://example.org/a#part"] }],
            "externalReferences": [
                { "url": format!("urn:cdx:1/1#{}", encoded(two)) },
                { "url": format!("urn:cdx:2/1#{}", encoded("https://u:FILLER@b.example/")) },
                { "url": "urn:cdx:1/1#ref" }
            ]
        });
        assert_eq!(clean(&mut document), 6);
        document.as_object_mut().unwrap().remove("metadata");
        assert_eq!(
            document,
            json!({
                "bomFormat": "CycloneDX",
                "components": [
                    { "bom-ref": "https://example.org/a-2" },
                    { "bom-ref": "https://example.org/a-3" },
                    { "bom-ref": "https://example.org/a#part" }
                ],
                "services": [{ "bom-ref": "https://example.org/a" }],
                "dependencies": [{
                    "ref": "https://example.org/a-2",
                    "dependsOn": ["https://example.org/a-3", "https://example.org/a#part"]
                }],
                "externalReferences": [
                    { "url": "urn:cdx:1/1#https%3A//example.org/a-3" },
                    { "url": "urn:cdx:2/1#https%3A//b.example/" },
                    { "url": "urn:cdx:1/1#ref" }
                ]
            })
        );
        assert_eq!(clean(&mut document), 0);
    }

    #[test]
    fn secrets_in_nested_places_are_left_out_and_the_document_stays_valid() {
        use crate::validate::{require_valid, Schema};
        let address = format!("https://a.example/p?t={}#part", token_like());
        for (version, schema) in [("1.6", Schema::CycloneDx16), ("1.7", Schema::CycloneDx17)] {
            let mut document = json!({
                "bomFormat": "CycloneDX", "specVersion": version, "version": 1,
                "components": [{ "type": "library", "name": "a", "bom-ref": "a",
                    "properties": [
                        { "name": "Authorization", "value": "Bearer FILLER" },
                        { "name": "tokenizer", "value": "bert" }
                    ] }],
                "services": [{ "name": "s", "bom-ref": "s", "endpoints": [address] }],
                "definitions": { "standards": [{ "bom-ref": "d", "name": "d",
                    "externalReferences": [{ "type": "website", "url": address }] }] },
                "vulnerabilities": [{ "bom-ref": "v", "id": "v", "source": { "url": address } }]
            });
            require_valid(&document, schema, "before").unwrap();
            assert_eq!(clean(&mut document), 4);
            require_valid(&document, schema, "after").unwrap();
            let want = "https://a.example/p#part";
            assert_eq!(document["services"][0]["endpoints"][0], want);
            assert_eq!(
                document["definitions"]["standards"][0]["externalReferences"][0]["url"],
                want
            );
            assert_eq!(document["vulnerabilities"][0]["source"]["url"], want);
            assert_eq!(
                document["components"][0]["properties"],
                json!([{ "name": "Authorization" }, { "name": "tokenizer", "value": "bert" }])
            );
            assert_eq!(clean(&mut document), 0);
        }
    }

    #[test]
    fn a_text_with_very_many_marks_is_read_in_a_short_time() {
        for part in [
            "a://",
            "pkg:?a=",
            "u@",
            "?token=",
            "&",
            "#",
            "%25",
            "%2525",
            " ?token=b://&",
            "?token=b://",
            "%3Ftoken%3Da://",
            "aB3",
        ] {
            for start in ["", "pkg:a?b=", "https://", "https://a/?b="] {
                let text = format!("{start}{}", part.repeat(300_000));
                let begin = std::time::Instant::now();
                let _ = without_secrets(&text);
                assert!(begin.elapsed().as_secs() < 5, "{start}{part}");
            }
        }
    }

    fn with_secrets() -> Value {
        json!({
            "bomFormat": "CycloneDX",
            "signature": { "algorithm": "ES256", "value": "whole" },
            "components": [{
                "name": "key",
                "signature": { "algorithm": "ES256", "value": "part" },
                "cryptoProperties": { "relatedCryptoMaterialProperties":
                    { "type": "secret-key", "value": "FILLER-1", "size": 128 } },
                "externalReferences": [
                    { "type": "vcs", "url": "https://u:FILLER-2@example.org/a" }
                ],
                "properties": [
                    { "name": "registry.accessToken", "value": "FILLER-3" },
                    { "name": "DB_PASSWORD", "value": "FILLER-4" },
                    { "name": "tokens", "value": "5" },
                    { "name": "usesToken", "value": "true" },
                    { "name": "qnsqy-cbom:secret", "value": "kept" }
                ]
            }, {
                "name": "public",
                "signature": { "algorithm": "ES256", "value": "other part" },
                "cryptoProperties": { "relatedCryptoMaterialProperties":
                    { "type": "public-key", "value": "shown" } }
            }]
        })
    }

    #[test]
    fn secrets_are_taken_out_of_a_document_and_counted() {
        let mut document = with_secrets();
        assert_eq!(clean(&mut document), 4);
        let text = document.to_string();
        assert!(!text.contains("FILLER"), "{text}");
        for kept in [
            "\"size\":128",
            "\"5\"",
            "kept",
            "shown",
            "https://example.org/a",
        ] {
            assert!(text.contains(kept), "{kept}: {text}");
        }
        assert_eq!(
            document["metadata"]["properties"],
            json!([{ "name": "qnsqy-cbom:handedOn.secretsLeftOut", "value": "4" }])
        );
        let marks = document["components"][0]["properties"].as_array().unwrap();
        assert!(marks.contains(&json!({ "name": "qnsqy-cbom:value.leftOut", "value": "true" })));
        assert!(document["components"][1].get("properties").is_none());
        // A signature over what was changed holds no more. That of the whole
        // document is left to the command.
        assert!(document["components"][0].get("signature").is_none());
        assert!(document["components"][1].get("signature").is_some());
        assert!(document.get("signature").is_some());
        // What is clean stays the same, byte for byte.
        let again = document.to_string();
        assert_eq!(clean(&mut document), 0);
        assert_eq!(document.to_string(), again);
        // More of them later are added to the number.
        document["components"][1]["properties"] = json!([{ "name": "password", "value": "p" }]);
        assert_eq!(clean(&mut document), 1);
        assert_eq!(document["metadata"]["properties"][0]["value"], "5");
    }

    #[test]
    fn a_document_in_spdx_says_it_in_its_comment() {
        let spdx = |comment: Option<&str>| {
            let mut document = json!({
                "spdxVersion": "SPDX-2.3",
                "packages": [{ "downloadLocation": "git+https://u:FILLER@example.org/a.git" }]
            });
            if let Some(comment) = comment {
                document["comment"] = json!(comment);
            }
            assert_eq!(clean(&mut document), 1);
            assert!(!document.to_string().contains("FILLER"));
            assert!(document.get("metadata").is_none());
            document["comment"].as_str().unwrap().to_string()
        };
        let line = "qnsqy-cbom: secrets that stood in this document and were left out: 1";
        assert_eq!(spdx(None), line);
        assert_eq!(spdx(Some("Of the shop.")), format!("Of the shop.\n{line}"));
    }

    #[test]
    fn a_token_without_a_name_is_left_out_of_a_document_in_spdx() {
        let mut document = json!({
            "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
            "name": "a", "documentNamespace": "https://a.example/a#b",
            "creationInfo": { "created": "2026-01-01T00:00:00Z", "creators": ["Tool: a"] },
            "packages": [{
                "name": "a", "SPDXID": "SPDXRef-a", "filesAnalyzed": false,
                "downloadLocation":
                    format!("https://a.example/a.tgz?t={}&x=1#part", token_like()),
                "externalRefs": [{
                    "referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                    "referenceLocator": "pkg:npm/a@1?apiKey=FILLER#sub/path"
                }]
            }]
        });
        assert_eq!(clean(&mut document), 2);
        let package = &document["packages"][0];
        assert_eq!(
            package["downloadLocation"],
            "https://a.example/a.tgz?x=1#part"
        );
        assert_eq!(
            package["externalRefs"][0]["referenceLocator"],
            "pkg:npm/a@1#sub/path"
        );
        assert_eq!(document["documentNamespace"], "https://a.example/a#b");
        crate::validate::require_valid(&document, crate::validate::Schema::Spdx23, "after")
            .unwrap();
    }

    /// A key in hex has no sign by which it could be told, so an error leaves
    /// out every text that can be a key, and repeats names.
    #[test]
    fn a_text_that_can_be_a_key_is_repeated_in_no_error() {
        for key in [
            "9c3e71fa05d8b26e4f1a7c93d0e852b7",
            "hK3xQv9TzB+Wm7RfYc2LpN/Gd5JsUe8XaV+oZ4iHbCq1M",
        ] {
            assert!(has_a_secret(key), "{key}");
            assert!(has_a_secret(&format!("type {key} here")), "{key}");
        }
        for name in ["cryptographic-asset", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"] {
            assert!(!has_a_secret(name), "{name}");
        }
    }
}
