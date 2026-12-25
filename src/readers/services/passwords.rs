//! How a system keeps passwords: `login.defs`, PAM, PostgreSQL and the
//! password file of Samba.
//!
//! The names and their meaning are those of the manuals: login.defs(5),
//! pam.d(5), pam_unix(8) and pam_unix2(8); PostgreSQL, "Client
//! Authentication" and `password_encryption`; smbpasswd(5).
use super::{
    document, lines,
    network::{self, Setting, DEFAULT, KEPT_AS_THEY_ARE},
    own_name, trim, Ctx,
};
use crate::error::Result;
use crate::fsio::FileView;
use crate::model::{AlgorithmSpec, Family, Found, HashAlg, ProtocolType};
use crate::readers::pwhash::Hashes;
use std::collections::BTreeMap;

pub(in crate::readers) const ABOUT: &str = "Password hashing in Linux login.defs and PAM (pam.d, pam.conf, system-auth, common-password), PostgreSQL pg_hba.conf and postgresql.conf, the clients of PgBouncer, and the LM and NT hashes of Samba's smbpasswd";

pub(in crate::readers) fn read(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    let rel = view.rel().to_string();
    let folder = view.place().rsplit(['/', '!']).nth(1).unwrap_or("");
    let in_pam = folder.eq_ignore_ascii_case("pam.d");
    let reader: fn(&str, &str, &mut Found) = match own_name(view.name()) {
        "login.defs" => login_defs,
        "pam.conf" => pam_conf,
        "system-auth" | "system-auth-ac" | "password-auth" | "password-auth-ac"
        | "common-password" => pam,
        _ if in_pam && !document(view.ext()) => pam,
        "pg_hba.conf" => pg_hba,
        "postgresql.conf" | "postgresql.auto.conf" => postgresql,
        "pgbouncer.ini" => pgbouncer,
        "smbpasswd" => smbpasswd,
        _ => return Ok(()),
    };
    if let Some(text) = network::text(view, cx, &[], out)? {
        reader(text, &rel, out);
    }
    Ok(())
}

/// What a password hashing method of a C library is, by the name that
/// `login.defs` and PAM give it.
fn method(name: &str) -> Option<AlgorithmSpec> {
    Some(AlgorithmSpec::new(
        match name.to_ascii_lowercase().as_str() {
            // `bigcrypt` is the hash on DES for each eight characters.
            "des" | "bigcrypt" => Family::DesCrypt,
            "md5" => Family::Md5Crypt,
            "sha256" => Family::Sha256Crypt,
            "sha512" => Family::Sha512Crypt,
            "blowfish" | "bcrypt" => Family::Bcrypt,
            "yescrypt" | "gost_yescrypt" => Family::Yescrypt,
            _ => return None,
        },
    ))
}

/// `/etc/login.defs` of the shadow tools. `MD5_CRYPT_ENAB` counts only
/// without `ENCRYPT_METHOD`, which replaced it.
fn login_defs(text: &str, rel: &str, out: &mut Found) {
    let mut set: BTreeMap<&str, (u32, &str)> = BTreeMap::new();
    for (n, line) in lines(text) {
        let mut words = line.split_ascii_whitespace();
        let (Some(name), Some(value)) = (words.next(), words.next()) else {
            continue;
        };
        if matches!(
            name,
            "ENCRYPT_METHOD"
                | "MD5_CRYPT_ENAB"
                | "HMAC_CRYPTO_ALGO"
                | "SHA_CRYPT_MIN_ROUNDS"
                | "SHA_CRYPT_MAX_ROUNDS"
                | "BCRYPT_MIN_ROUNDS"
                | "BCRYPT_MAX_ROUNDS"
                | "YESCRYPT_COST_FACTOR"
        ) {
            set.insert(name, (n, trim(value)));
        }
    }
    let chosen = set.get("ENCRYPT_METHOD").copied().or_else(|| {
        set.get("MD5_CRYPT_ENAB")
            .filter(|(_, value)| value.eq_ignore_ascii_case("yes"))
            .map(|(n, _)| (*n, "md5"))
    });
    let line = chosen.map_or(1, |(n, _)| n);
    let mut s = Setting::new("login.defs password hashing", ProtocolType::Other, line);
    match chosen {
        None => s.note("passwordHash.scheme", DEFAULT),
        Some((n, value)) => match method(value) {
            Some(spec) => {
                s.note("passwordHash.scheme", "configured");
                let of = |name: &str| set.get(name).map(|(_, value)| *value);
                match login_cost(spec.family, of) {
                    Ok(Some(cost)) => s.note("passwordHash.cost", cost),
                    Ok(None) => {}
                    Err(()) => s.unknown("passwordHash.cost.notRecognised"),
                }
                s.algorithm(n, "passwordHash", spec);
            }
            None => s.unknown("passwordHash.scheme.notRecognised"),
        },
    }
    s.emit(rel, out);
    // The key of `pam_timestamp`.
    if let Some((n, value)) = set.get("HMAC_CRYPTO_ALGO") {
        let mut s = Setting::new("login.defs HMAC", ProtocolType::Other, *n);
        match network::digest(&value.to_ascii_lowercase()) {
            Some(hash) => {
                let spec = AlgorithmSpec::new(Family::Hmac).with_digest(hash);
                s.algorithm(*n, "mac", spec);
            }
            None => s.unknown("hmac.digest.notRecognised"),
        }
        s.emit(rel, out);
    }
}

/// The cost that `login.defs` sets for a method: one number, or the two
/// between which one is taken for each password. A number outside of what the
/// method allows is replaced by the nearest that it does (`salt.c`).
fn login_cost<'a>(
    family: Family,
    of: impl Fn(&str) -> Option<&'a str>,
) -> std::result::Result<Option<String>, ()> {
    let (low, high, least, most) = match family {
        Family::Sha256Crypt | Family::Sha512Crypt => (
            "SHA_CRYPT_MIN_ROUNDS",
            "SHA_CRYPT_MAX_ROUNDS",
            1000,
            999_999_999,
        ),
        Family::Bcrypt => ("BCRYPT_MIN_ROUNDS", "BCRYPT_MAX_ROUNDS", 4, 31),
        Family::Yescrypt => ("YESCRYPT_COST_FACTOR", "YESCRYPT_COST_FACTOR", 1, 11),
        _ => return Ok(None),
    };
    let number = |name: &str| -> std::result::Result<Option<i64>, ()> {
        let Some(value) = of(name) else {
            return Ok(None);
        };
        // A zero in front makes it an octal number.
        if value.len() > 1 && value.starts_with('0') {
            return Err(());
        }
        let number: i64 = value.parse().map_err(|_| ())?;
        Ok(Some(number).filter(|number| *number != -1))
    };
    let (low, high) = (number(low)?, number(high)?);
    let Some(from) = low.or(high) else {
        return Ok(None);
    };
    // Of two in the wrong order the first counts, which is the higher one.
    let to = high.unwrap_or(from).max(from).clamp(least, most);
    let from = from.clamp(least, most);
    Ok(Some(if from == to {
        from.to_string()
    } else {
        format!("{from} to {to}")
    }))
}

/// Whether `pam_unix.so` uses the number of `rounds=` for a method. It throws
/// others away, or takes one of its own in their place.
fn pam_takes(family: Option<Family>, rounds: i32) -> bool {
    match family {
        Some(Family::Sha256Crypt | Family::Sha512Crypt) => (1000..i32::MAX).contains(&rounds),
        Some(Family::Bcrypt) => (4..=31).contains(&rounds),
        Some(Family::Yescrypt) => (3..=11).contains(&rounds),
        // Not said which: the number is told as it stands.
        None => true,
        Some(_) => false,
    }
}

/// One file of `pam.d`: `password sufficient pam_unix.so md5 shadow`.
fn pam(text: &str, rel: &str, out: &mut Found) {
    pam_rules(text, rel, false, out);
}

/// `pam.conf`: the same with the name of the service in front.
fn pam_conf(text: &str, rel: &str, out: &mut Found) {
    pam_rules(text, rel, true, out);
}

fn pam_rules(text: &str, rel: &str, with_service: bool, out: &mut Found) {
    // A rule goes on behind a backslash at the end of its line.
    let mut rules: Vec<(u32, String)> = Vec::new();
    let mut open = false;
    for (n, line) in lines(text) {
        let line = line.split('#').next().unwrap_or("").trim_end();
        let part = line.trim_end_matches('\\');
        match rules.last_mut().filter(|_| open) {
            Some((_, rule)) => {
                rule.push(' ');
                rule.push_str(part);
            }
            None => rules.push((n, part.to_string())),
        }
        open = line.ends_with('\\');
    }
    for (n, rule) in &rules {
        let rule = if with_service {
            rule.split_once(|c: char| c.is_ascii_whitespace())
                .map_or("", |(_, rest)| rest.trim_start())
        } else {
            rule.as_str()
        };
        let mut words = rule.split_ascii_whitespace();
        // Only a rule for a new password says how it is kept.
        let kind = words.next().unwrap_or("").trim_start_matches('-');
        if !kind.eq_ignore_ascii_case("password") {
            continue;
        }
        let words: Vec<&str> = words.collect();
        let Some(at) = words.iter().position(|word| {
            matches!(
                word.rsplit('/').next(),
                Some("pam_unix.so" | "pam_unix2.so" | "pam_pwdb.so" | "pam_unix_passwd.so")
            )
        }) else {
            continue;
        };
        let options = words.get(at + 1..).unwrap_or(&[]);
        let mut s = Setting::new("PAM password hashing", ProtocolType::Other, *n);
        // The last word for a method counts.
        let chosen = options.iter().rev().find_map(|word| method(word));
        let family = chosen.as_ref().map(|spec| spec.family);
        match chosen {
            Some(spec) => {
                s.note("passwordHash.scheme", "configured");
                s.algorithm(*n, "passwordHash", spec);
            }
            None => s.note("passwordHash.scheme", DEFAULT),
        }
        // Here too the last word counts, and one that is no number is skipped.
        let rounds = options
            .iter()
            .rev()
            .find_map(|word| word.strip_prefix("rounds=")?.parse::<i32>().ok());
        if let Some(rounds) = rounds {
            let name = if pam_takes(family, rounds) {
                "passwordHash.cost"
            } else {
                "passwordHash.cost.notInEffect"
            };
            // The module takes no more than this.
            s.note(name, rounds.min(9_999_999).to_string());
        }
        s.emit(rel, out);
    }
}

/// The words of a line of `pg_hba.conf`. A name in quotes may hold spaces.
fn hba_words(line: &str) -> Vec<&str> {
    let mut words = Vec::new();
    let mut rest = line.trim_start();
    while !rest.is_empty() && !rest.starts_with('#') && words.len() < 32 {
        let mut quoted = false;
        let end = rest
            .find(|c: char| {
                quoted ^= c == '"';
                !quoted && (c.is_ascii_whitespace() || c == '#')
            })
            .unwrap_or(rest.len());
        let (word, after) = rest.split_at_checked(end).unwrap_or((rest, ""));
        words.push(word);
        rest = after.trim_start();
    }
    words
}

/// What the connections of one method have in common.
#[derive(Default)]
struct Method {
    lines: Vec<u32>,
    count: u32,
    /// One of them may come without TLS
    open: bool,
}

/// `pg_hba.conf`: with which method a client proves who it is. The methods
/// that use no cryptography of their own (`trust`, `peer`, `ldap`) are read
/// and give no entry; `reject` lets nobody in.
fn pg_hba(text: &str, rel: &str, out: &mut Found) {
    let mut methods: BTreeMap<&str, Method> = BTreeMap::new();
    for (n, line) in lines(text) {
        let words = hba_words(line);
        let Some(kind) = words.first() else {
            continue;
        };
        let place = match *kind {
            "local" => 3,
            "host" | "hostssl" | "hostnossl" | "hostgssenc" | "hostnogssenc" => {
                // An address may have its mask in a word of its own.
                let mask = words.get(4).is_some_and(|word| {
                    word.contains(['.', ':'])
                        && word
                            .bytes()
                            .all(|b| b.is_ascii_hexdigit() || b".:".contains(&b))
                });
                if mask {
                    5
                } else {
                    4
                }
            }
            "include" | "include_if_exists" | "include_dir" => continue,
            _ => {
                out.partly_read = true;
                continue;
            }
        };
        let Some(name) = words.get(place) else {
            out.partly_read = true;
            continue;
        };
        // The sample that comes with the server: `@authmethodhost@` is filled
        // in when a database is made.
        if name.starts_with('@') {
            continue;
        }
        let method = methods.entry(name).or_default();
        method.count = method.count.saturating_add(1);
        method.open |= matches!(*kind, "host" | "hostnossl" | "hostnogssenc");
        if method.lines.len() < 256 {
            method.lines.push(n);
        }
    }
    for (name, found) in methods {
        let line = found.lines.first().copied().unwrap_or(1);
        let mut s = Setting::new(
            "PostgreSQL client authentication",
            ProtocolType::Other,
            line,
        );
        s.note("postgresql.entries", found.count.to_string());
        let mut each = |role: &'static str, spec: AlgorithmSpec| {
            for line in &found.lines {
                s.algorithm(*line, role, spec.clone());
            }
        };
        match name {
            // MD5 over the password and the name of the user. Where the
            // password is kept for SCRAM, the server uses that instead.
            "md5" => {
                each("passwordHash", HashAlg::Md5.spec());
                s.note("passwordHash.lowestCost", "1");
                s.note("postgresql.method", "md5");
            }
            "scram-sha-256" => {
                scram(&mut s, &found.lines);
                s.note("postgresql.method", "scram-sha-256");
            }
            "crypt" => {
                each("passwordHash", AlgorithmSpec::new(Family::DesCrypt));
                s.note("postgresql.method", "crypt");
            }
            "password" => {
                s.note(
                    "postgresql.method",
                    "password: the client sends it as it is",
                );
                if found.open {
                    s.note(
                        "protocol.noEncryption",
                        "a password is sent as it is wherever the connection has no TLS",
                    );
                }
            }
            "gss" | "sspi" | "krb5" | "krb4" => {
                s.note("postgresql.method", "Kerberos");
            }
            "cert" => s.note("postgresql.method", "a certificate for TLS"),
            "trust" | "reject" | "ident" | "peer" | "ldap" | "radius" | "pam" | "bsd" | "oauth" => {
                continue;
            }
            _ => s.unknown("postgresql.method.notRecognised"),
        }
        s.emit(rel, out);
    }
}

/// `auth_type` of `pgbouncer.ini`: how a client proves who it is (PgBouncer,
/// `doc/config.md`). The last line counts.
fn pgbouncer(text: &str, rel: &str, out: &mut Found) {
    let (mut set, mut with_tls) = (None, false);
    for (n, line) in lines(text) {
        let Some((name, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim();
        match name.trim().to_ascii_lowercase().as_str() {
            "auth_type" => set = Some((n, value)),
            "client_tls_sslmode" => {
                with_tls = matches!(value, "require" | "verify-ca" | "verify-full");
            }
            _ => {}
        }
    }
    let Some((line, value)) = set else { return };
    let mut s = Setting::new("PgBouncer client authentication", ProtocolType::Other, line);
    match value {
        "md5" => {
            s.algorithm(line, "passwordHash", HashAlg::Md5.spec());
            s.note("passwordHash.lowestCost", "1");
            s.note("postgresql.method", "md5");
        }
        "scram-sha-256" => {
            scram(&mut s, &[line]);
            s.note("postgresql.method", "scram-sha-256");
        }
        "plain" => {
            s.note(
                "postgresql.method",
                "password: the client sends it as it is",
            );
            if !with_tls {
                s.note(
                    "protocol.noEncryption",
                    "a password is sent as it is wherever the connection has no TLS",
                );
            }
        }
        "cert" => s.note("postgresql.method", "a certificate for TLS"),
        // `pg_hba.conf` says it, or none of these names an algorithm.
        "hba" | "trust" | "any" | "pam" | "ldap" | "peer" => return,
        _ => s.unknown("postgresql.method.notRecognised"),
    }
    s.emit(rel, out);
}

/// SCRAM-SHA-256 (RFC 7677): PBKDF2 and HMAC with SHA-256.
fn scram(s: &mut Setting, lines: &[u32]) {
    for line in lines {
        for (role, family) in [("passwordHash", Family::Pbkdf2), ("mac", Family::Hmac)] {
            let spec = AlgorithmSpec::new(family).with_digest(HashAlg::Sha256);
            s.algorithm(*line, role, spec);
        }
    }
}

/// A yes or no of PostgreSQL: "on, off, true, false, yes, no, 1, 0 (all
/// case-insensitive) or any unambiguous prefix of one of these" ("Setting
/// Parameters"). `word` is in lower case.
fn yes_or_no(word: &str) -> Option<bool> {
    let is_one = |all: [&str; 4]| all.iter().any(|full| full.starts_with(word));
    let yes = is_one(["on", "true", "yes", "1"]);
    let no = is_one(["off", "false", "no", "0"]);
    (yes != no).then_some(yes)
}

/// `password_encryption` in `postgresql.conf`. Up to PostgreSQL 9.6 it was a
/// yes or no: yes stands for MD5, and no keeps passwords as they are. "The
/// password_encryption server parameter no longer supports off or plain"
/// (release notes of PostgreSQL 10).
fn postgresql(text: &str, rel: &str, out: &mut Found) {
    let set = lines(text)
        .filter_map(|(n, line)| {
            let line = line.split('#').next().unwrap_or("").trim();
            let (name, value) = line.split_once(|c: char| c == '=' || c.is_ascii_whitespace())?;
            name.eq_ignore_ascii_case("password_encryption")
                .then(|| (n, trim(value.trim_start().trim_start_matches('='))))
        })
        .last();
    // Only the main file says by its silence that the default holds.
    if set.is_none() && rel.contains("auto.conf") {
        return;
    }
    let line = set.map_or(1, |(n, _)| n);
    let mut s = Setting::new("PostgreSQL password hashing", ProtocolType::Other, line);
    match set.map(|(_, value)| value.to_ascii_lowercase()).as_deref() {
        None => s.note("passwordHash.scheme", DEFAULT),
        Some("scram-sha-256") => {
            scram(&mut s, &[line]);
            s.note("passwordHash.scheme", "configured");
        }
        Some(word) => match yes_or_no(word) {
            Some(false) => s.note(
                "passwordHash.scheme",
                format!(
                    "{KEPT_AS_THEY_ARE} (PostgreSQL 9.6 and earlier; later ones do not take this \
                     word)"
                ),
            ),
            None if word != "md5" => s.unknown("passwordHash.scheme.notRecognised"),
            _ => {
                s.algorithm(line, "passwordHash", HashAlg::Md5.spec());
                s.note("passwordHash.lowestCost", "1");
                s.note("passwordHash.scheme", "configured");
            }
        },
    }
    s.emit(rel, out);
}

/// `user:uid:LM hash:NT hash:[flags]:LCT-...:`. The hashes are counted; no
/// user and no hash goes any further.
fn smbpasswd(text: &str, rel: &str, out: &mut Found) {
    // What stands for the empty password in the place of an LM hash.
    const EMPTY: &str = "AAD3B435B51404EEAAD3B435B51404EE";
    let mut hashes = Hashes::default();
    for (n, line) in lines(text) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split(':').skip(2);
        let (Some(lan_manager), Some(nt)) = (fields.next(), fields.next()) else {
            out.partly_read = true;
            continue;
        };
        let is_hash =
            |field: &str| field.len() == 32 && field.bytes().all(|b| b.is_ascii_hexdigit());
        let is_none = |field: &str| {
            field.starts_with("NO PASSWORD") || field.bytes().all(|b| matches!(b, b'X' | b'x'))
        };
        for (field, lm) in [(lan_manager, true), (nt, false)] {
            if is_none(field) || (lm && field.eq_ignore_ascii_case(EMPTY)) {
                continue;
            }
            if !is_hash(field) {
                out.partly_read = true;
            } else if lm {
                hashes.one_pass(
                    n,
                    "lm",
                    "LM hash, DES without salt",
                    AlgorithmSpec::new(Family::Des).bits(56),
                    field,
                );
            } else {
                hashes.one_pass(
                    n,
                    "nt",
                    "NT hash, MD4 without salt",
                    HashAlg::Md4.spec(),
                    field,
                );
            }
        }
    }
    hashes.emit(rel, out);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Asset;
    use crate::readers::network::{at, scan};

    fn property<'a>(found: &'a Found, name: &str) -> Vec<&'a str> {
        found
            .assets
            .iter()
            .filter_map(|a| a.properties.get(name))
            .map(String::as_str)
            .collect()
    }

    fn rules(found: Found) -> Vec<&'static str> {
        let mut inv = crate::model::Inventory::new(100);
        inv.absorb(found);
        inv.finish();
        crate::assess::assess(&mut inv);
        let mut rules: Vec<_> = inv.findings.iter().map(|f| f.rule).collect();
        rules.sort_unstable();
        rules.dedup();
        rules
    }

    #[test]
    fn login_defs_names_one_method_for_new_passwords() {
        let text = "UID_MIN 1000\nMD5_CRYPT_ENAB yes\n#ENCRYPT_METHOD SHA512\nENCRYPT_METHOD DES\n";
        let found = scan("etc/login.defs", text);
        // The newer setting replaces the older one.
        assert!(at(&found, 4, Family::DesCrypt) && !at(&found, 2, Family::Md5Crypt));
        assert!(rules(found).contains(&"weak/password-hash"));
        let old = scan("login.defs", "MD5_CRYPT_ENAB yes\n");
        assert!(at(&old, 1, Family::Md5Crypt));
        for text in ["UID_MIN 1000\n", "MD5_CRYPT_ENAB no\n"] {
            let found = scan("login.defs", text);
            assert_eq!(property(&found, "passwordHash.scheme"), [DEFAULT], "{text}");
        }
        let new = scan(
            "login.defs",
            "ENCRYPT_METHOD YESCRYPT\nHMAC_CRYPTO_ALGO SHA512\n",
        );
        assert!(at(&new, 1, Family::Yescrypt) && at(&new, 2, Family::Hmac));
        let odd = scan("login.defs", "ENCRYPT_METHOD ROT13\n");
        assert_eq!(property(&odd, "passwordHash.scheme.notRecognised").len(), 1);
    }

    #[test]
    fn pam_says_how_a_new_password_is_kept() {
        let text = "auth required pam_unix.so md5\npassword requisite pam_cracklib.so md5\npassword sufficient pam_unix.so md5 shadow nullok \\\n try_first_pass use_authtok\n-password [success=1 default=ignore] /lib/security/pam_unix.so obscure sha512 rounds=65536\n# password required pam_unix.so bigcrypt\n";
        let found = scan("etc/system-auth", text);
        assert!(at(&found, 3, Family::Md5Crypt) && at(&found, 5, Family::Sha512Crypt));
        assert_eq!(
            found.assets.iter().filter(|a| a.spec().is_none()).count(),
            2
        );
        assert_eq!(property(&found, "passwordHash.cost"), ["65536"]);
        let found = scan("etc/pam.d/passwd", "password required pam_unix.so nullok\n");
        assert_eq!(property(&found, "passwordHash.scheme"), [DEFAULT]);
        let found = scan(
            "pam.conf",
            "login password required pam_unix.so.1 md5\nlogin password required pam_unix.so md5\n",
        );
        assert!(at(&found, 2, Family::Md5Crypt) && !at(&found, 1, Family::Md5Crypt));
        // The same words in a file that is none of PAM.
        assert!(scan("a.conf", text).assets.is_empty());
        assert!(scan("etc/pam.d/sshd", "auth include password-auth\n")
            .assets
            .is_empty());
    }

    /// `SHA_CRYPT_MIN_ROUNDS` and its neighbours in login.defs(5).
    #[test]
    fn the_cost_in_login_defs_is_that_of_the_chosen_method() {
        for (method, lines, want) in [
            ("SHA512", "SHA_CRYPT_MAX_ROUNDS 1000\n", "1000"),
            ("SHA256", "SHA_CRYPT_MIN_ROUNDS\t7000\n", "7000"),
            (
                "SHA512",
                "SHA_CRYPT_MIN_ROUNDS 5000\nSHA_CRYPT_MAX_ROUNDS 9000\n",
                "5000 to 9000",
            ),
            (
                "SHA512",
                "SHA_CRYPT_MIN_ROUNDS 9000\nSHA_CRYPT_MAX_ROUNDS 5000\n",
                "9000",
            ),
            (
                "SHA512",
                "SHA_CRYPT_MAX_ROUNDS 5000\nSHA_CRYPT_MAX_ROUNDS 6000\n",
                "6000",
            ),
            ("SHA512", "SHA_CRYPT_MAX_ROUNDS 10\n", "1000"),
            ("SHA512", "#SHA_CRYPT_MAX_ROUNDS 1000\n", ""),
            ("SHA512", "SHA_CRYPT_MAX_ROUNDS\n", ""),
            ("SHA512", "SHA_CRYPT_MAX_ROUNDS -1\n", ""),
            ("SHA512", "YESCRYPT_COST_FACTOR 3\n", ""),
            ("YESCRYPT", "YESCRYPT_COST_FACTOR 3\n", "3"),
            ("BCRYPT", "BCRYPT_MIN_ROUNDS 13\n", "13"),
            ("MD5", "SHA_CRYPT_MAX_ROUNDS 1000\n", ""),
        ] {
            let text = format!("ENCRYPT_METHOD {method}\n{lines}");
            let found = scan("login.defs", &text);
            assert_eq!(
                property(&found, "passwordHash.cost").join("|"),
                want,
                "{text}"
            );
            assert!(property(&found, "passwordHash.cost.notRecognised").is_empty());
        }
        for value in ["many", "010000", "0x1000"] {
            let text = format!("ENCRYPT_METHOD SHA512\nSHA_CRYPT_MAX_ROUNDS {value}\n");
            let found = scan("login.defs", &text);
            assert!(property(&found, "passwordHash.cost").is_empty());
            assert_eq!(property(&found, "passwordHash.cost.notRecognised").len(), 1);
        }
    }

    #[test]
    fn of_two_numbers_of_rounds_in_pam_the_last_counts() {
        for (options, cost, not) in [
            ("sha512 rounds=1000 rounds=500000", "500000", ""),
            ("rounds=6000 sha512 shadow", "6000", ""),
            ("sha512 rounds=6000 rounds=many", "6000", ""),
            ("sha512 rounds=6000 rounds=100", "", "100"),
            ("sha512 rounds=999", "", "999"),
            ("sha256 rounds=1000", "1000", ""),
            ("sha512 rounds=20000000", "9999999", ""),
            ("blowfish rounds=12", "12", ""),
            ("yescrypt rounds=100", "", "100"),
            ("md5 rounds=5000", "", "5000"),
            ("sha512", "", ""),
        ] {
            let text = format!("password required pam_unix.so {options}\n");
            let found = scan("etc/pam.d/passwd", &text);
            assert_eq!(
                property(&found, "passwordHash.cost").join("|"),
                cost,
                "{text}"
            );
            let left = property(&found, "passwordHash.cost.notInEffect").join("|");
            assert_eq!(left, not, "{text}");
        }
    }

    #[test]
    fn the_methods_of_a_database_for_its_clients_are_told_apart() {
        let text = "# TYPE DATABASE USER ADDRESS METHOD md5\nlocal all all peer\nhostssl all \"filler md5\" 0.0.0.0/0 md5\nhost all all 10.0.0.0 255.0.0.0 md5\nhost all all 10.0.0.0/8 password\nhost all all ::1/128 scram-sha-256 # md5\nhost all all all reject\n";
        let found = scan("pg_hba.conf", text);
        assert!(at(&found, 3, Family::Md5) && at(&found, 4, Family::Md5));
        assert!(at(&found, 6, Family::Pbkdf2) && !at(&found, 6, Family::Md5));
        assert_eq!(property(&found, "postgresql.method").len(), 3);
        assert_eq!(property(&found, "postgresql.entries"), ["2", "1", "1"]);
        assert!(!found.partly_read);
        let rules = rules(found);
        assert!(rules.contains(&"weak/password-hash") && rules.contains(&"weak/no-encryption"));
        // Behind TLS the password is not in the clear.
        for (text, family) in [
            (
                "[pgbouncer]\n;auth_type = plain\nauth_type = md5\n",
                Family::Md5,
            ),
            (
                "[pgbouncer]\nauth_type=md5\nauth_type = scram-sha-256\n",
                Family::Pbkdf2,
            ),
        ] {
            assert!(at(&scan("pgbouncer.ini", text), 3, family), "{text}");
        }
        let plain = |tls: &str| {
            let text = format!("[pgbouncer]\nauth_type = plain\nclient_tls_sslmode = {tls}\n");
            let found = scan("pgbouncer.ini", &text);
            found
                .assets
                .iter()
                .any(|asset| asset.properties.contains_key("protocol.noEncryption"))
        };
        assert!(plain("prefer") && !plain("require"));
        let safe = scan("pg_hba.conf", "hostssl all all all password\n");
        assert!(property(&safe, "protocol.noEncryption").is_empty());
        let odd = scan("pg_hba.conf", "host all all all rot13\n");
        assert_eq!(property(&odd, "postgresql.method.notRecognised").len(), 1);
        let sample = "local all all @authmethodlocal@\n";
        assert!(scan("pg_hba.conf.sample", sample).assets.is_empty());
        assert!(scan("pg_hba.conf", "host all all\n").partly_read);
        assert!(scan("pg_hba.conf", "local all all trust\n")
            .assets
            .is_empty());
    }

    #[test]
    fn password_encryption_of_postgresql_is_read_beside_its_tls() {
        let hashing = |text: &str| {
            let found = scan("postgresql.conf", text);
            let s: Vec<&Asset> = found
                .assets
                .iter()
                .filter(|a| a.name == "PostgreSQL password hashing")
                .collect();
            assert_eq!(s.len(), 1, "{text}");
            (
                s[0].properties.get("passwordHash.scheme").cloned(),
                at(&found, 1, Family::Md5),
                at(&found, 1, Family::Pbkdf2),
            )
        };
        let configured = || Some("configured".to_string());
        assert_eq!(
            hashing("password_encryption = md5\n"),
            (configured(), true, false)
        );
        assert_eq!(
            hashing("password_encryption = on # x\n"),
            (configured(), true, false)
        );
        assert_eq!(
            hashing("password_encryption 'scram-sha-256'\n"),
            (configured(), false, true)
        );
        assert_eq!(
            hashing("#password_encryption = md5\n"),
            (Some(DEFAULT.to_string()), false, false)
        );
        assert!(scan("postgresql.auto.conf", "wal_level = replica\n")
            .assets
            .is_empty());
    }

    #[test]
    fn passwords_that_postgresql_keeps_as_they_are_get_a_finding() {
        let scheme = |text: &str| {
            let found = scan("postgresql.conf", text);
            let scheme = property(&found, "passwordHash.scheme").concat();
            let rules: Vec<_> = rules(found)
                .into_iter()
                .filter(|rule| rule.starts_with("weak/"))
                .collect();
            (scheme, rules)
        };
        let clear = "none: passwords are kept as they are (PostgreSQL 9.6 and earlier; later ones do not take this word)";
        for text in [
            "password_encryption = off\t# old clients\n",
            "PASSWORD_ENCRYPTION='FALSE'\n",
            "password_encryption 0",
            "password_encryption = Of\n",
            "password_encryption = scram-sha-256\npassword_encryption = no\n",
        ] {
            let expected = (clear.to_string(), vec!["weak/password-hash"]);
            assert_eq!(scheme(text), expected, "{text}");
        }
        // Of two lines the last one counts, and a comment is none.
        for (text, expected) in [
            (
                "password_encryption = off\npassword_encryption = scram-sha-256\n",
                "configured",
            ),
            ("#password_encryption = off\n", DEFAULT),
        ] {
            assert_eq!(scheme(text), (expected.to_string(), vec![]), "{text}");
        }
        let md5 = vec!["weak/broken-hash", "weak/password-hash"];
        for text in ["password_encryption = 1\n", "password_encryption = tr\n"] {
            assert_eq!(scheme(text), ("configured".to_string(), md5.clone()));
        }
        // `o` can be both, and no release ever took `plain`.
        for word in ["o", "plain", "''", "md4"] {
            let text = format!("password_encryption = {word}\n");
            let found = scan("postgresql.conf", &text);
            let unknown = property(&found, "passwordHash.scheme.notRecognised");
            assert_eq!(unknown.len(), 1, "{word}");
        }
    }

    #[test]
    fn the_hashes_of_samba_are_counted_and_not_shown() {
        let (lm, nt) = ("0123456789ABCDEF".repeat(2), "FEDCBA9876543210".repeat(2));
        let text = format!("# filler\nfiller:500:{lm}:{nt}:[U          ]:LCT-3B9ACA00:\nfiller2:501:{}:{nt}:[U]:LCT-0:\nfiller3:502:AAD3B435B51404EEAAD3B435B51404EE:NO PASSWORDXXXXXXXXXXXXXXXXXXXXX:[N]:LCT-0:\n", "X".repeat(32));
        let found = scan("etc/samba/smbpasswd", &text);
        assert_eq!(property(&found, "passwordHash.scheme"), ["lm", "nt"]);
        assert_eq!(property(&found, "passwordHash.count"), ["1", "2"]);
        assert!(!found.partly_read);
        let shown = format!("{:?}", found.assets).to_ascii_uppercase();
        assert!(!shown.contains("0123456789") && !shown.contains("FEDCBA98"));
        assert!(rules(found).contains(&"weak/password-hash"));
        assert!(scan("smbpasswd", "filler:500:short:short:[U]:LCT-0:\n").partly_read);
        assert!(scan("smbpasswd", "filler\n").partly_read);
    }
}
