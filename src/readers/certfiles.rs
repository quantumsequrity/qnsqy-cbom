//! The settings of servers that name the file of a certificate or of a private
//! key.
//!
//! The names are those of the manuals: nginx (ngx_http_ssl_module), Apache
//! (mod_ssl), HAProxy 3.2 (configuration manual, `crt` and `crt-base`), Postfix
//! (postconf(5)), Dovecot 2.3 and 2.4 (its settings), PostgreSQL ("Connections
//! and Authentication"), MariaDB ("SSL/TLS System Variables"), Redis
//! (redis.conf), OpenVPN (openvpn(8)), lighttpd (Docs_SSL), stunnel (its
//! manual) and vsftpd (vsftpd.conf(5)).

use super::conftext::{self, Line, Sep};
use crate::model::{Holds, NamedFile};
use std::collections::HashMap;

/// A setting that names a file.
struct Row {
    /// The product, as [`super::tlsconf`] calls it, without what stands in
    /// parentheses
    product: &'static str,
    /// Which side of the product, for one that has settings for both
    side: &'static str,
    sep: Sep,
    certificate: &'static [&'static str],
    key: &'static [&'static str],
    /// A file with the certificate and its key in one
    both: &'static [&'static str],
}

const fn row(product: &'static str, side: &'static str, sep: Sep) -> Row {
    Row {
        product,
        side,
        sep,
        certificate: &[],
        key: &[],
        both: &[],
    }
}

const NGINX: &str = "nginx";
const HAPROXY: &str = "HAProxy";

static ROWS: &[Row] = &[
    Row {
        certificate: &["ssl_certificate"],
        key: &["ssl_certificate_key"],
        ..row(NGINX, "", Sep::Space)
    },
    Row {
        certificate: &["sslcertificatefile"],
        key: &["sslcertificatekeyfile"],
        ..row("Apache httpd", "", Sep::Space)
    },
    Row {
        certificate: &[
            "smtpd_tls_cert_file",
            "smtpd_tls_dcert_file",
            "smtpd_tls_eccert_file",
        ],
        key: &[
            "smtpd_tls_key_file",
            "smtpd_tls_dkey_file",
            "smtpd_tls_eckey_file",
        ],
        both: &["smtpd_tls_chain_files"],
        ..row("Postfix", "server", Sep::Assign)
    },
    Row {
        certificate: &[
            "smtp_tls_cert_file",
            "smtp_tls_dcert_file",
            "smtp_tls_eccert_file",
        ],
        key: &[
            "smtp_tls_key_file",
            "smtp_tls_dkey_file",
            "smtp_tls_eckey_file",
        ],
        both: &["smtp_tls_chain_files"],
        ..row("Postfix", "client", Sep::Assign)
    },
    Row {
        certificate: &[
            "ssl_cert",
            "ssl_alt_cert",
            "ssl_server_cert_file",
            "ssl_server_alt_cert_file",
        ],
        key: &[
            "ssl_key",
            "ssl_alt_key",
            "ssl_server_key_file",
            "ssl_server_alt_key_file",
        ],
        ..row("Dovecot", "", Sep::Assign)
    },
    Row {
        certificate: &["ssl_cert_file"],
        key: &["ssl_key_file"],
        ..row("PostgreSQL", "", Sep::Assign)
    },
    Row {
        certificate: &["ssl-cert", "ssl_cert"],
        key: &["ssl-key", "ssl_key"],
        ..row("MySQL or MariaDB", "", Sep::Assign)
    },
    Row {
        certificate: &["tls-cert-file", "tls-client-cert-file"],
        key: &["tls-key-file", "tls-client-key-file"],
        ..row("Redis", "", Sep::Space)
    },
    Row {
        certificate: &["cert"],
        key: &["key"],
        ..row("OpenVPN", "", Sep::Space)
    },
    Row {
        both: &["ssl.pemfile"],
        key: &["ssl.privkey"],
        ..row("lighttpd", "", Sep::Assign)
    },
    Row {
        certificate: &["cert"],
        key: &["key"],
        ..row("stunnel", "", Sep::Assign)
    },
    Row {
        certificate: &["rsa_cert_file", "dsa_cert_file"],
        key: &["rsa_private_key_file", "dsa_private_key_file"],
        ..row("vsftpd", "", Sep::Assign)
    },
];

/// The most files that one line may name.
const MOST_NAMED: usize = 32;
/// The longest path that is looked for.
const LONGEST: usize = 1024;
/// How many blocks around a setting are remembered, from the inside.
pub(super) const DEEPEST: usize = 32;

/// A file that a line names, for the products that have this setting.
#[derive(Debug, Clone)]
pub(super) struct Named {
    products: Vec<(&'static str, &'static str)>,
    /// The blocks around the line, the outermost first
    blocks: Vec<usize>,
    pub file: NamedFile,
}

impl Named {
    /// The file belongs to this line alone, as that of a listener does.
    pub(super) fn in_line(&mut self, number: usize) {
        self.blocks.push(number);
    }

    /// The file stands in a section that counts as an earlier one of the same
    /// name, which only some programs do.
    pub(super) fn in_section(&mut self, first: usize) {
        if self
            .products
            .iter()
            .any(|(of, _)| *of == "MySQL or MariaDB")
        {
            self.blocks = vec![first];
        }
    }
}

/// The path of a value, where it is one. A value that is made while the
/// program runs, or that names a key in a device, is no path.
fn path(value: &str) -> Option<String> {
    let value = conftext::unquote(value).trim();
    let no_path = value.is_empty()
        || value.len() > LONGEST
        || value.chars().any(char::is_control)
        || value.contains(['$', '%', '|', ';'])
        || ["pkcs11:", "engine:", "store:", "data:", "file:", "uri:"]
            .iter()
            .any(|start| {
                value
                    .get(..start.len())
                    .is_some_and(|s| s.eq_ignore_ascii_case(start))
            });
    (!no_path).then(|| value.to_string())
}

/// The files that a line names. `base` is the folder that a relative name of
/// HAProxy starts from, when one is set.
pub(super) fn named(line: &Line, blocks: &[usize], base: Option<&str>) -> Vec<Named> {
    let key = line.key_lower();
    let blocks = blocks
        .get(blocks.len().saturating_sub(DEEPEST)..)
        .unwrap_or(&[])
        .to_vec();
    if line.sep == Sep::Space && matches!(key.as_str(), "bind" | "server" | "default-server") {
        let side = if key == "bind" {
            ""
        } else {
            "connection to servers"
        };
        let mut words = line.value.split_whitespace();
        let mut out = Vec::new();
        while let Some(word) = words.next() {
            if word != "crt" || out.len() >= MOST_NAMED {
                continue;
            }
            let Some(path) = words.next().and_then(path) else {
                continue;
            };
            let path = match base {
                Some(base) if !path.starts_with('/') => format!("{base}/{path}"),
                _ => path,
            };
            out.push(Named {
                products: vec![(HAPROXY, side)],
                blocks: blocks.clone(),
                file: NamedFile {
                    holds: Holds::Both,
                    path,
                },
            });
        }
        return out;
    }
    let mut products: Vec<(&'static str, &'static str)> = Vec::new();
    let mut holds = None;
    for row in ROWS.iter().filter(|row| row.sep == line.sep) {
        let of = if row.certificate.contains(&key.as_str()) {
            Holds::Certificate
        } else if row.key.contains(&key.as_str()) {
            Holds::PrivateKey
        } else if row.both.contains(&key.as_str()) {
            Holds::Both
        } else {
            continue;
        };
        products.push((row.product, row.side));
        holds = Some(of);
    }
    let Some(holds) = holds else {
        return Vec::new();
    };
    // Dovecot 2.3 reads the content of the file that stands behind `<`.
    let value = conftext::unquote(&line.value);
    let value = match value.strip_prefix('<') {
        Some(file) => {
            products.retain(|(product, _)| *product == "Dovecot");
            file
        }
        None => {
            if matches!(
                key.as_str(),
                "ssl_cert" | "ssl_key" | "ssl_alt_cert" | "ssl_alt_key"
            ) {
                products.retain(|(product, _)| *product != "Dovecot");
            }
            value
        }
    };
    // Only Postfix has a list here.
    let list = key.ends_with("_chain_files");
    value
        .split(|c: char| list && (c == ',' || c.is_whitespace()))
        .filter_map(path)
        .take(MOST_NAMED)
        .map(|path| Named {
            products: products.clone(),
            blocks: blocks.clone(),
            file: NamedFile { holds, path },
        })
        .collect()
}

/// The most files that one group of settings is linked to.
const MOST_OF_ONE: usize = 64;
/// The most links in one file.
const MOST_LINKS: usize = 40_000;

/// The links that were found, up to a limit.
struct Links {
    of: Vec<Vec<usize>>,
    linked: Vec<bool>,
    left: usize,
    cut: bool,
}

impl Links {
    fn add(&mut self, entry: usize, file: usize) {
        if let Some(linked) = self.linked.get_mut(file) {
            *linked = true;
        }
        match self.of.get_mut(entry) {
            Some(list) if self.left > 0 && list.len() < MOST_OF_ONE => {
                list.push(file);
                self.left -= 1;
            }
            _ => self.cut = true,
        }
    }
}

/// Which settings each named file belongs to, as numbers of files for each
/// entry, and whether there are more links than are kept. `entries` has the
/// product and the blocks of each, and whether it stands in the section for all
/// the others.
///
/// What a block names holds for the settings of the same block, or else for
/// those of the nearest block around it, which hold inside it. A block that
/// has settings and names no file takes those that are named around it.
pub(super) fn belong(
    entries: &[(&str, &[usize], bool)],
    files: &[Named],
) -> (Vec<Vec<usize>>, bool) {
    let mut links = Links {
        of: vec![Vec::new(); entries.len()],
        linked: vec![false; files.len()],
        left: MOST_LINKS,
        cut: false,
    };
    // A block is known by its number, and 0 is the file itself.
    let innermost = |blocks: &[usize]| blocks.last().copied().unwrap_or(0);
    let product = |name: &str| {
        let (name, side) = name.split_once(" (").unwrap_or((name, ""));
        (name.to_string(), side.trim_end_matches(')').to_string())
    };
    // The entries and the files of each block and product. What Postfix names
    // for one side belongs also to its settings for both.
    let mut settings: HashMap<(usize, String, String), Vec<usize>> = HashMap::new();
    let mut for_all: HashMap<(String, String), Vec<usize>> = HashMap::new();
    for (index, (name, blocks, all)) in entries.iter().enumerate() {
        let (name, side) = product(name);
        if *all {
            let list = for_all.entry((name.clone(), side.clone())).or_default();
            if list.len() < MOST_OF_ONE {
                list.push(index);
            }
        }
        let place = (innermost(blocks), name, side);
        settings.entry(place).or_default().push(index);
    }
    type Place = (usize, &'static str, &'static str, Holds);
    let mut named: HashMap<Place, Vec<usize>> = HashMap::new();
    let sides = |file: &Named| {
        let mut sides = file.products.clone();
        for (of, side) in &file.products {
            if *of == "Postfix" && !side.is_empty() && !sides.contains(&(*of, "")) {
                sides.push((*of, ""));
            }
        }
        sides
    };
    for (number, file) in files.iter().enumerate() {
        let sides = sides(file);
        let block = innermost(&file.blocks);
        for (of, side) in &sides {
            let place = (block, *of, *side, file.file.holds);
            named.entry(place).or_default().push(number);
        }
        // The nearest block with settings, from the block of the file on
        // outwards.
        for block in file.blocks.iter().rev().copied().chain([0]) {
            let mut any = false;
            for (of, side) in &sides {
                let place = (block, (*of).to_string(), (*side).to_string());
                for index in settings.get(&place).into_iter().flatten() {
                    links.add(*index, number);
                    any = true;
                }
            }
            if any {
                break;
            }
        }
    }
    for (index, (name, blocks, _)) in entries.iter().enumerate() {
        let (name, side) = product(name);
        let own = innermost(blocks);
        for holds in [Holds::Certificate, Holds::PrivateKey, Holds::Both] {
            for block in blocks.iter().rev().copied().chain([0]) {
                let place = (block, name.as_str(), side.as_str(), holds);
                let Some(numbers) = named.get(&place) else {
                    continue;
                };
                // Those of its own block are linked already.
                if block != own {
                    for number in numbers.iter().take(MOST_OF_ONE + 1) {
                        links.add(index, *number);
                    }
                }
                break;
            }
        }
    }
    for (number, file) in files.iter().enumerate() {
        if links.linked.get(number).copied().unwrap_or(true) {
            continue;
        }
        for (of, side) in sides(file) {
            let product = (of.to_string(), side.to_string());
            for index in for_all.get(&product).into_iter().flatten() {
                links.add(*index, number);
            }
        }
    }
    (links.of, links.cut)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(text: &str) -> Line {
        conftext::lines(text, &crate::limits::Limits::default())
            .0
            .remove(0)
    }

    /// The products of whose certificate a policy takes the key are rows of
    /// this table, and not one of them is the side of a client.
    #[test]
    fn the_servers_whose_certificate_counts_stand_in_the_table() {
        for product in crate::link::files::SERVERS {
            let (name, side) = product.split_once(" (").unwrap_or((product, ""));
            let side = side.trim_end_matches(')');
            let mut rows = ROWS.iter().map(|row| (row.product, row.side));
            // The lines of HAProxy are read by themselves (`named`).
            let known = *product == HAPROXY || rows.any(|row| row == (name, side));
            assert!(known, "{product}");
            assert!(!side.contains("client"), "{product}");
        }
    }

    fn paths(text: &str) -> Vec<(Holds, String)> {
        named(&line(text), &[], None)
            .into_iter()
            .map(|named| (named.file.holds, named.file.path))
            .collect()
    }

    #[test]
    fn the_settings_of_each_product_name_their_files() {
        for (text, holds, path) in [
            (
                "ssl_certificate /etc/ssl/a.crt;",
                Holds::Certificate,
                "/etc/ssl/a.crt",
            ),
            ("ssl_certificate_key \"a.key\";", Holds::PrivateKey, "a.key"),
            (
                "SSLCertificateFile /etc/a.crt",
                Holds::Certificate,
                "/etc/a.crt",
            ),
            (
                "bind :443 ssl crt /etc/a.pem alpn h2",
                Holds::Both,
                "/etc/a.pem",
            ),
            ("ssl_cert = </etc/a.crt", Holds::Certificate, "/etc/a.crt"),
            (
                "ssl_key_file = 'server.key'",
                Holds::PrivateKey,
                "server.key",
            ),
            (
                "ssl-cert=/etc/mysql/a.pem",
                Holds::Certificate,
                "/etc/mysql/a.pem",
            ),
            ("tls-key-file redis.key", Holds::PrivateKey, "redis.key"),
            ("ssl.pemfile = \"/etc/a.pem\"", Holds::Both, "/etc/a.pem"),
        ] {
            assert_eq!(paths(text), [(holds, path.to_string())], "{text}");
        }
        assert_eq!(
            paths("smtpd_tls_chain_files = /etc/rsa.pem, /etc/ec.pem").len(),
            2
        );
    }

    #[test]
    fn what_is_no_path_is_not_taken_for_one() {
        for text in [
            "ssl_certificate $ssl_server_name.crt;",
            "ssl_certificate_key engine:pkcs11:id_1;",
            "ssl_certificate data:$certificate;",
            "SSLCertificateFile \"pkcs11:token=My%20Token\"",
            "smtpd_tls_key_file = $smtpd_tls_cert_file",
            "ssl_cert = $file",
            "ssl_certificate",
            "bind :443 ssl crt",
            "ssl_certificates /etc/a.crt;",
            "my_ssl_certificate /etc/a.crt;",
        ] {
            assert_eq!(paths(text), [], "{text}");
        }
        let long = format!("ssl_certificate {};", "a".repeat(5000));
        assert_eq!(paths(&long), []);
    }

    fn links(entries: &[(&str, &[usize], bool)], files: &[Named]) -> Vec<Vec<usize>> {
        let (links, cut) = belong(entries, files);
        assert!(!cut);
        links
    }

    #[test]
    fn a_file_belongs_to_the_settings_that_hold_for_it() {
        let file = |blocks: &[usize]| {
            let mut all = named(&line("ssl_certificate /a.crt;"), blocks, None);
            all.remove(0)
        };
        let nginx = "nginx";
        // The settings stand around the server that names the certificate.
        assert_eq!(links(&[(nginx, &[1], false)], &[file(&[1, 5])]), [vec![0]]);
        // One of two servers has settings of its own.
        assert_eq!(
            links(
                &[(nginx, &[1], false), (nginx, &[1, 5], false)],
                &[file(&[1, 5]), file(&[1, 9])]
            ),
            [vec![1], vec![0]]
        );
        // Named outside, and again inside for one of the two.
        assert_eq!(
            links(
                &[(nginx, &[1, 5], false), (nginx, &[1, 9], false)],
                &[file(&[1]), file(&[1, 9])]
            ),
            [vec![0], vec![1]]
        );
        // Another product, and another side of the same one.
        assert_eq!(
            links(
                &[
                    ("Apache httpd", &[], false),
                    ("nginx (connection to the upstream)", &[], false)
                ],
                &[file(&[])]
            ),
            [Vec::<usize>::new(), Vec::new()]
        );
        // A server beside the one with settings.
        assert_eq!(
            links(&[(nginx, &[5], false)], &[file(&[9])]),
            [Vec::<usize>::new()]
        );
    }

    #[test]
    fn a_server_with_settings_takes_the_certificate_that_is_named_around_it() {
        let named = |text: &str, blocks: &[usize]| named(&line(text), blocks, None).remove(0);
        let certificate = "ssl_certificate /a.crt;";
        let key = "ssl_certificate_key /a.key;";
        // Named beside the settings for all servers, and one server has
        // settings of its own; it names a key and no certificate.
        assert_eq!(
            links(
                &[("nginx", &[1], false), ("nginx", &[1, 5], false)],
                &[
                    named(certificate, &[1]),
                    named(key, &[1]),
                    named(key, &[1, 5])
                ]
            ),
            [vec![0, 1], vec![2, 0]]
        );
    }

    #[test]
    fn many_servers_and_many_files_are_linked_soon() {
        let certificate = line("ssl_certificate /a.crt;");
        let blocks: Vec<[usize; 2]> = (2..20_002).map(|n| [1, n]).collect();
        let entries: Vec<(&str, &[usize], bool)> = blocks
            .iter()
            .map(|blocks| ("nginx", blocks.as_slice(), false))
            .collect();
        let own: Vec<Named> = blocks
            .iter()
            .flat_map(|blocks| named(&certificate, blocks, None))
            .collect();
        let start = crate::worktime::used();
        let (each, cut) = belong(&entries, &own);
        assert!(!cut);
        assert!(each.iter().enumerate().all(|(n, files)| *files == [n]));
        // Named around all of them, and each of them would hold for all.
        let around: Vec<Named> = (0..20_000)
            .flat_map(|_| named(&certificate, &[1], None))
            .collect();
        let (each, cut) = belong(&entries, &around);
        assert!(cut);
        assert_eq!(each.iter().map(Vec::len).sum::<usize>(), MOST_LINKS);
        let took = crate::worktime::used() - start;
        assert!(took.as_secs() < 20, "{took:?}");
    }
}
