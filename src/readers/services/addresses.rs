//! Addresses of databases that switch TLS off, in the settings file of any
//! program: the address itself says it, whoever reads the file. Nothing of an
//! address is repeated, since it often holds a password.
//!
//! Sources: "Parameter Key Words" and "Environment Variables" of libpq in the
//! manual of PostgreSQL, "Security" in the connection properties of MySQL
//! Connector/J, the page of MariaDB Connector/J, and "Connection String
//! Options" in the manual of MongoDB.
use super::{lines, own_name, properties, spring, text, Ctx, FileView, Found, Result, Setting};
use crate::model::ProtocolType;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

pub(crate) const ABOUT: &str = "Database addresses that switch TLS off, in settings files of any program: PostgreSQL (sslmode=disable), MySQL Connector/J (useSSL=false, sslMode=DISABLED), MariaDB Connector/J (sslMode=disable), MongoDB (tls=false)";

const POSTGRESQL: &str = "PostgreSQL connection";
const MYSQL: &str = "MySQL connection";
const MARIADB: &str = "MariaDB connection";
const MONGODB: &str = "MongoDB connection";

/// How an address starts. A longer start stands before one that it holds.
const STARTS: &[(&str, &str)] = &[
    ("jdbc:postgresql:", POSTGRESQL),
    ("postgresql://", POSTGRESQL),
    ("postgres://", POSTGRESQL),
    ("jdbc:mysql:", MYSQL),
    ("jdbc:mariadb:", MARIADB),
    ("mongodb://", MONGODB),
    ("mongodb+srv://", MONGODB),
];

/// Where the connection goes. The first one counts most.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Server {
    /// To a server that has a name or a number
    Named,
    /// The setting stands alone
    Unknown,
    /// To the own computer only
    Here,
}

/// Files that hold settings, by their name. Documents and program code show
/// such addresses too.
fn holds_settings(name: &str) -> bool {
    let own = own_name(name);
    own == ".env"
        || own.starts_with(".env.")
        || own == "dockerfile"
        || own.rsplit_once('.').is_some_and(|(_, ending)| {
            matches!(
                ending,
                "properties"
                    | "yml"
                    | "yaml"
                    | "conf"
                    | "cfg"
                    | "cnf"
                    | "ini"
                    | "toml"
                    | "json"
                    | "xml"
                    | "config"
                    | "env"
                    | "service"
            )
        })
}

/// What of a line of XML stands outside of comments.
fn outside<'a>(mut line: &'a str, hidden: &mut bool) -> Vec<&'a str> {
    let mut parts = Vec::new();
    loop {
        if *hidden {
            let Some((_, after)) = line.split_once("-->") else {
                return parts;
            };
            line = after;
        } else {
            let Some((before, after)) = line.split_once("<!--") else {
                parts.push(line);
                return parts;
            };
            parts.push(before);
            line = after;
        }
        *hidden = !*hidden;
    }
}

/// Whether a server is the own computer: a socket, a local name, or nothing.
fn is_here(server: &str) -> bool {
    let server = server.trim();
    if server.is_empty() || server.starts_with('/') || server.starts_with("[::1]") {
        return true;
    }
    if server
        .get(..3)
        .is_some_and(|s| s.eq_ignore_ascii_case("%2f"))
    {
        return true;
    }
    let name = server.split(':').next().unwrap_or_default();
    name.eq_ignore_ascii_case("localhost")
        || name
            .parse::<std::net::Ipv4Addr>()
            .is_ok_and(|a| a.is_loopback())
}

/// Where an address leads, by the part before its parameters.
fn server(start: &str, place: &str) -> Server {
    let servers = if start.ends_with("//") {
        place
    } else {
        // An address of Java without a server: the own computer.
        match place.split_once("//") {
            Some((_, servers)) => servers,
            None => return Server::Here,
        }
    };
    let servers = servers.rsplit_once('@').map_or(servers, |(_, s)| s);
    let servers = if servers.starts_with('/') {
        ""
    } else {
        servers.split('/').next().unwrap_or_default()
    };
    if servers.split(',').all(is_here) {
        Server::Here
    } else {
        Server::Named
    }
}

/// The setting that switches TLS off in the parameters of an address, as its
/// manual writes it.
fn switched_off(product: &str, parameters: &str) -> Option<&'static str> {
    // Whether a parameter has this value wherever it stands. `None` when it
    // is not there.
    let says = |name: &str, off: &str| {
        let mut values = parameters
            .split('&')
            .filter_map(|p| p.split_once('='))
            .filter(|(key, _)| *key == name)
            .map(|(_, value)| {
                value
                    .split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '-' | '_' | '$'))
                    .next()
                    .unwrap_or_default()
            })
            .peekable();
        values.peek()?;
        Some(values.all(|v| v == off || (product == MYSQL && v.eq_ignore_ascii_case(off))))
    };
    match product {
        POSTGRESQL => says("sslmode", "disable")?.then_some("sslmode=disable"),
        // The old name only counts where the new one is not set.
        MYSQL => match says("sslMode", "DISABLED") {
            Some(off) => off.then_some("sslMode=DISABLED"),
            None => says("useSSL", "false")?.then_some("useSSL=false"),
        },
        MARIADB => says("sslMode", "disable")?.then_some("sslMode=disable"),
        _ => match says("tls", "false") {
            Some(off) => off.then_some("tls=false"),
            None => says("ssl", "false")?.then_some("ssl=false"),
        },
    }
}

/// The addresses in one line.
fn line_of(text: &str, found: &mut BTreeMap<&'static str, (Server, &'static str)>) {
    let words: Vec<&str> = text
        .split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '`' | '<' | '>'))
        .filter(|w| !w.is_empty())
        .collect();
    let mut add = |product, server, setting| {
        let entry = found.entry(product).or_insert((server, setting));
        *entry = (*entry).min((server, setting));
    };
    for word in &words {
        let Some((at, start, product)) = STARTS
            .iter()
            .find_map(|(start, product)| Some((word.find(start)?, *start, *product)))
        else {
            continue;
        };
        let (before, rest) = word.split_at(at);
        if before.ends_with(|c: char| c.is_ascii_alphanumeric()) {
            continue;
        }
        let rest = rest.strip_prefix(start).unwrap_or_default();
        let Some((place, parameters)) = rest.rsplit_once('?') else {
            continue;
        };
        // "&" as XML and JSON write it.
        let parameters = parameters.replace("&amp;", "&").replace("\\u0026", "&");
        if let Some(setting) = switched_off(product, &parameters) {
            add(product, server(start, place), setting);
        }
    }
    // The other form of libpq: words with a value each.
    if words.contains(&"sslmode=disable") {
        let place = words.iter().find_map(|w| {
            w.strip_prefix("host=")
                .or_else(|| w.strip_prefix("hostaddr="))
        });
        if let Some(place) = place {
            let here = place.split(',').all(is_here);
            let server = if here { Server::Here } else { Server::Named };
            add(POSTGRESQL, server, "sslmode=disable");
        } else if words.len() == 1 || words.iter().any(|w| w.starts_with("dbname=")) {
            add(POSTGRESQL, Server::Unknown, "sslmode=disable");
        }
    }
    // Set at the start of a line, or behind one word ("export", "-", "ENV").
    if words
        .iter()
        .take(2)
        .any(|w| w.trim_start_matches("Environment=") == "PGSSLMODE=disable")
    {
        add(POSTGRESQL, Server::Unknown, "PGSSLMODE=disable");
    }
}

pub(crate) fn read(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    let name = own_name(view.name()).to_string();
    if !holds_settings(&name) {
        return Ok(());
    }
    let rel = view.rel().to_string();
    // In a properties file a backslash can stand before the sign, the sign
    // can stand there by its number, and the line can end behind it.
    let words = [
        "sslmode=disable",
        "usessl=false",
        "tls=false",
        "ssl=false",
        "sslmode\\=disable",
        "usessl\\=false",
        "tls\\=false",
        "ssl\\=false",
        "sslmode\\u003ddisable",
        "usessl\\u003dfalse",
        "tls\\u003dfalse",
        "ssl\\u003dfalse",
        "sslmode=\\",
        "usessl=\\",
        "tls=\\",
        "ssl=\\",
    ];
    let Some(data) = text(view, cx, &words, out)? else {
        return Ok(());
    };
    let of_java = name.ends_with(".properties");
    let xml = name.ends_with(".xml") || name.ends_with(".config");
    // Of two lines of a properties file with one key the last one counts.
    let (data, dropped) = if of_java {
        let dropped = spring::overridden(data, spring::is_own(&name), out);
        (Cow::Owned(properties(data)), dropped)
    } else {
        (Cow::Borrowed(data), BTreeSet::new())
    };
    let mut hidden = false;
    for (n, line) in lines(&data) {
        let mut found = BTreeMap::new();
        if xml {
            for part in outside(line, &mut hidden) {
                line_of(part, &mut found);
            }
        } else if !line.starts_with(['#', '!', ';']) && !line.starts_with("//") {
            // A "#" behind a blank starts a comment, but not in properties.
            let line = if of_java {
                line
            } else {
                line.split(" #").next().unwrap_or_default()
            };
            if !dropped.contains(&n) {
                line_of(line, &mut found);
            }
        }
        for (product, (server, setting)) in found {
            let mut s = Setting::new(product, ProtocolType::Tls, n);
            s.note("database.tls", format!("off: {setting}"));
            match server {
                Server::Named => s.note(
                    "protocol.noEncryption",
                    format!("the address of a database switches TLS off ({setting})"),
                ),
                Server::Unknown => s.note("database.server", "not named beside the setting"),
                Server::Here => s.note(
                    "database.server",
                    "this computer: the connection does not leave it",
                ),
            }
            s.emit(&rel, out);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::readers::network::scan;

    /// The entries of a file: name, line, setting, and whether it is said
    /// that the traffic is not encrypted.
    fn entries(name: &str, text: &str) -> Vec<(String, u32, String, bool)> {
        let found = scan(name, text);
        assert!(!found.partly_read, "{name}");
        let shown = format!("{found:?}");
        assert!(!shown.contains("s3cret") && !shown.contains("db.example"));
        found
            .assets
            .iter()
            .filter(|a| a.properties.contains_key("database.tls"))
            .map(|a| {
                (
                    a.name.clone(),
                    a.occurrences[0].line.unwrap(),
                    a.properties["database.tls"].clone(),
                    a.properties.contains_key("protocol.noEncryption"),
                )
            })
            .collect()
    }

    fn one(name: &str, text: &str) -> Option<(String, u32, String, bool)> {
        let mut all = entries(name, text);
        assert!(all.len() < 2, "{name}: {all:?}");
        all.pop()
    }

    #[test]
    fn an_address_that_switches_tls_off_is_a_finding() {
        for (name, text, product, line, setting) in [
            ("application.properties", "a=1\nspring.datasource.url=jdbc:mysql://db.example.com/app?useSSL=false\n", "MySQL", 2, "useSSL=false"),
            ("application.yml", "spring:\n  datasource:\n    url: jdbc:mysql:loadbalance://a.db.example,b.db.example/app?user=x&sslMode=disabled # old\n", "MySQL", 3, "sslMode=DISABLED"),
            ("context.xml", "<Context>\n<Resource url=\"jdbc:mysql://db.example/a?useUnicode=true&amp;useSSL=false&amp;x=1\"/>\n</Context>\n", "MySQL", 2, "useSSL=false"),
            ("settings.json", "{\"url\": \"postgres://u:s3cret@db.example/app?a=1\\u0026sslmode=disable\"}", "PostgreSQL", 1, "sslmode=disable"),
            (".env.production", "\nexport DATABASE_URL='postgresql://u:s3cret?/x@db.example:5432/app?sslmode=disable'\n", "PostgreSQL", 2, "sslmode=disable"),
            ("docker-compose.yml", "    environment:\n      - DATABASE_URL=postgres://u:s3cret@db.example/app?sslmode=disable\n", "PostgreSQL", 2, "sslmode=disable"),
            ("app.toml", "dsn = \"host=db.example user=u password=s3cret dbname=app sslmode=disable\"\n", "PostgreSQL", 1, "sslmode=disable"),
            ("db.conf.example", "url jdbc:mariadb://db.example/a?sslMode=disable;\n", "MariaDB", 1, "sslMode=disable"),
            ("app.ini", "url = mongodb://u:s3cret@db.example,localhost/?replicaSet=r&tls=false\n", "MongoDB", 1, "tls=false"),
            ("app.ini", "url = mongodb+srv://db.example/?ssl=false\n", "MongoDB", 1, "ssl=false"),
        ] {
            assert_eq!(
                one(name, text),
                Some((format!("{product} connection"), line, format!("off: {setting}"), true)),
                "{name}: {text}"
            );
        }
    }

    #[test]
    fn the_own_computer_and_an_unknown_server_are_facts_only() {
        for text in [
            "url = postgres://u:s3cret@localhost:5432/app?sslmode=disable",
            "url = postgres://u:s3cret@127.0.0.1/app?sslmode=disable",
            "url = postgres://[::1]:5432/app?sslmode=disable",
            "url = postgres:///app?sslmode=disable",
            "url = postgres://%2Fvar%2Frun/app?sslmode=disable",
            "url = jdbc:postgresql:app?sslmode=disable",
            "url = jdbc:mysql://LOCALHOST/app?useSSL=false",
            "dsn = host=/run/postgresql dbname=app sslmode=disable",
            "dsn = dbname=app sslmode=disable",
            "sslmode=disable",
            "export PGSSLMODE=disable",
        ] {
            let entry = one("app.conf", text).unwrap();
            assert!(!entry.3, "{text}");
        }
        for text in [
            "postgres://127.db.example/a?sslmode=disable",
            "postgres://localhost.db.example/a?sslmode=disable",
        ] {
            assert!(one("app.conf", text).unwrap().3, "{text}");
        }
    }

    #[test]
    fn what_does_not_switch_tls_off_is_left_alone() {
        for (name, text) in [
            // The new name counts, not the old one.
            (
                "a.properties",
                "u=jdbc:mysql://db.example/a?useSSL=false&sslMode=REQUIRED",
            ),
            (
                "a.properties",
                "u=jdbc:mysql://db.example/a?useSSL=${TLS:false}",
            ),
            ("a.properties", "u=jdbc:mysql://db.example/a?xuseSSL=false"),
            // Another driver, whose words are not known.
            ("a.properties", "u=mysql://db.example/a?useSSL=false"),
            ("a.conf", "u=postgres://db.example/a?sslmode=disable-not"),
            (
                "a.conf",
                "u=postgres://db.example/a?sslmode=require&note=sslmode=disable",
            ),
            (
                "a.conf",
                "u=postgres://db.example/a?sslmode=disable&sslmode=require",
            ),
            ("a.conf", "u=xpostgres://db.example/a?sslmode=disable"),
            // Comments, words about it, documents and code.
            ("a.conf", "# u=postgres://db.example/a?sslmode=disable"),
            ("a.yaml", "u: b # postgres://db.example/a?sslmode=disable"),
            (
                "a.xml",
                "<a><!-- \n<b u='postgres://db.example/a?sslmode=disable'/>\n --></a>",
            ),
            (
                "a.yaml",
                "about: never write sslmode=disable or PGSSLMODE=disable here",
            ),
            ("README.md", "u=postgres://db.example/a?sslmode=disable"),
            ("a.go", "u := \"postgres://db.example/a?sslmode=disable\""),
        ] {
            assert_eq!(entries(name, text), Vec::new(), "{name}: {text}");
        }
        // Behind a comment of XML the file goes on.
        let text = "<a><!-- x --><b u='postgres://db.example/a?sslmode=disable'/></a>";
        assert!(one("a.xml", text).unwrap().3);
    }

    #[test]
    fn the_last_line_of_a_key_counts_in_properties() {
        let off = "u=jdbc:mysql://db.example/a?useSSL=false\n";
        let on = "u=jdbc:mysql://db.example/a?useSSL=true\n";
        assert_eq!(one("a.properties", &format!("{off}{on}")), None);
        assert_eq!(one("a.properties", &format!("{on}{off}")).unwrap().1, 2);
        // Another document of Spring Boot, which can count for some profiles
        // only. In other files the line between them is a comment.
        let profile = "#---\nspring.config.activate.on-profile=prod\n";
        let name = "application.properties";
        let line = |name: &str, text: String| one(name, &text).map(|entry| entry.1);
        assert_eq!(line(name, format!("{off}{profile}{on}")), Some(1));
        assert_eq!(line(name, format!("{on}{profile}{off}")), Some(4));
        assert_eq!(line(name, format!("{off}#---\n{on}")), None);
        assert_eq!(line(name, format!("{profile}{off}#---\n{on}")), None);
        assert_eq!(line("a.properties", format!("{off}{profile}{on}")), None);
        // Twice in one document, and in both.
        let both = format!("{off}{profile}{on}{off}");
        assert_eq!(entries(name, &both).len(), 2);
        assert_eq!(line(name, format!("{on}{profile}{off}{on}")), None);
    }

    #[test]
    fn an_address_in_properties_is_read_in_every_form() {
        for text in [
            "u: jdbc:mysql://db.example/a?useSSL=false",
            "u jdbc:mysql://db.example/a?useSSL=false",
            "u=jdbc\\:mysql\\://db.example/a?useSSL\\=false",
            "u=jdbc\\:mysql\\://db.example/a?b=c\\u0026useSSL=false",
            "u=jdbc:mysql://db.example/a\\\n    ?useSSL=false",
            "u=jdbc:mysql://db.example/a?useSSL\\u003Dfalse",
            "u=jdbc:mysql://db.example/a?useSSL=\\\n    false",
        ] {
            assert_eq!(one("a.properties", text).unwrap().1, 1, "{text}");
        }
    }

    #[test]
    fn many_addresses_in_one_line_or_many_lines_end() {
        let count = |name: &str, text: &str| {
            let found = scan(name, text);
            let entries = found.assets.iter();
            let entries = entries.filter(|a| a.properties.contains_key("database.tls"));
            (entries.count(), found.partly_read)
        };
        let address = "postgres://db.example/a?sslmode=disable ";
        assert_eq!(count("a.conf", &address.repeat(1_500)).0, 1);
        // Too long for a line of settings: not read, and said.
        assert_eq!(count("a.conf", &address.repeat(50_000)), (0, true));
        let (entries, partly) = count("a.conf", &address.replace(' ', "\n").repeat(5_000));
        assert!(entries >= 1_000 && partly);
        let hidden = "<!-- -->".repeat(7_000);
        assert_eq!(count("a.xml", &format!("{hidden}sslmode=disable")).0, 1);
    }
}
