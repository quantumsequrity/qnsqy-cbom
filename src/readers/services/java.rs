//! TLS settings in Java server descriptors and JVM arguments.
use super::{
    items, lines, only_what_is_left_to_the_default, spring, suites, text, tls, trim, versions, xml,
    Ctx, FileView, Found, Result, Version,
};
use crate::model::Basis;
use crate::readers::tlsoff::{Off, Reach};
use std::collections::BTreeSet;

/// What one place says of TLS: an element of a descriptor, or a command line.
/// Each value stands with its line.
#[derive(Default)]
struct Said<'a> {
    versions: Vec<(u32, &'a str)>,
    /// `sslProtocol`, the kind of context that Java makes
    context: Vec<(u32, &'a str)>,
    ciphers: Vec<(u32, &'a str)>,
}

/// Words that stand where versions do and name none: a context whose versions
/// Java chooses ("Java Security Standard Algorithm Names", SSLContext), and the
/// form of the first message.
pub(super) fn is_no_version(word: &str) -> bool {
    let word = word.trim_start_matches(['-', '!']);
    ["TLS", "SSL", "Default", "SSLv2Hello"]
        .iter()
        .any(|known| word.eq_ignore_ascii_case(known))
}

impl Said<'_> {
    fn emit(self, product: &'static str, only_old: bool, rel: &str, out: &mut Found) {
        // The list decides. The kind of context does where no list stands
        // beside it.
        let lists = if self.versions.is_empty() {
            self.context
        } else {
            self.versions
        };
        let mut words: Vec<(u32, &str)> = Vec::new();
        for &(line, list) in &lists {
            for word in items(list) {
                if product == "Tomcat" && word.eq_ignore_ascii_case("all") {
                    // "The HTTP Connector", SSLHostConfig, `protocols`.
                    words.extend(["TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"].map(|v| (line, v)));
                } else if !is_no_version(word) {
                    words.push((line, word));
                }
            }
        }
        // The entry stands where the version is that must not be offered.
        let is_weak =
            |(_, word): &&(u32, &str)| Version::parse(word).is_some_and(|v| v.weak().is_some());
        let place = words.iter().find(is_weak).or(words.first());
        let Some(&(line, _)) = place.or(lists.first()).or(self.ciphers.first()) else {
            return;
        };
        let mut s = tls(product, line);
        if !words.is_empty() {
            let list: Vec<&str> = words.iter().map(|(_, word)| *word).collect();
            versions(&mut s, &list.join(","));
        }
        for (line, list) in self.ciphers {
            suites(&mut s, line, list);
        }
        if only_old {
            s.note(
                "tls.setting.SSLEnabled",
                "not set: only Tomcat 5.5 and earlier use TLS here",
            );
        }
        s.emit(rel, out);
    }
}

/// The versions from the lowest that is allowed: "Specifies TLS V1.0 as the
/// minimum protocol version", with those above it (Oracle WebLogic Server,
/// "Specifying the Version of the SSL/TLS Protocol").
fn from_the_lowest(line: u32, lowest: &str) -> Vec<(u32, &str)> {
    let known = ["SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"];
    match Version::parse(lowest) {
        Some(lowest) => known
            .into_iter()
            .filter(|word| Version::parse(word) >= Some(lowest))
            .map(|word| (line, word))
            .collect(),
        None => vec![(line, lowest)],
    }
}

/// What stands behind the name of a variable that start scripts hand to Java.
fn options_of_java(word: &str) -> Option<&str> {
    [
        "JAVA_OPTS=",
        "JAVA_TOOL_OPTIONS=",
        "JAVA_OPTIONS=",
        "CATALINA_OPTS=",
        "EXTRA_JAVA_PROPERTIES=",
    ]
    .iter()
    .find_map(|name| word.strip_prefix(name))
}

/// Whether an element of this product carries settings of TLS, for itself and
/// for what stands in it.
fn has_tls(product: &str, node: &xml::Element<'_>) -> bool {
    matches!(
        (product, node.name),
        ("Tomcat", "Connector")
            | ("WebLogic", "ssl")
            | ("WebSphere", "repertoire")
            | (
                "WildFly",
                "https-listener" | "server-ssl-context" | "client-ssl-context" | "ssl"
            )
    )
}

/// What one element says of TLS, without those below it.
fn settings<'a>(node: &xml::Element<'a>, product: &str, scope: bool) -> Said<'a> {
    let mut said = Said::default();
    if scope {
        for &(key, value, line) in &node.attrs {
            match key {
                "sslProtocol" => said.context.push((line, value)),
                "protocols" | "sslEnabledProtocols" | "enabled-protocols" => {
                    said.versions.push((line, value));
                }
                "ciphers"
                | "enabledCiphers"
                | "enabled-cipher-suites"
                | "cipher-suite-names"
                | "cipher-suite-filter" => said.ciphers.push((line, value)),
                _ => {}
            }
        }
        for child in node.children.iter().filter(|_| product == "WebLogic") {
            match child.name {
                "minimum-tls-protocol-version" => {
                    said.versions
                        .extend(from_the_lowest(child.line, trim(child.text)));
                }
                "ciphersuite" => said.ciphers.push((child.line, child.text)),
                _ => {}
            }
        }
    }
    if product == "Jetty" && node.name == "Set" {
        let list = node.child("Array").unwrap_or(node);
        let items = list.children.iter().filter(|e| e.name == "Item");
        let items = items.map(|item| (item.line, item.text));
        match node.attr("name") {
            Some("IncludeProtocols") => said.versions.extend(items),
            Some("IncludeCipherSuites") => said.ciphers.extend(items),
            _ => {}
        }
    }
    said
}

/// The lines of all settings of TLS in an element and below it.
fn lines_below(
    node: &xml::Element<'_>,
    product: &'static str,
    scope: bool,
    lines: &mut BTreeSet<u32>,
) {
    let scope = scope || has_tls(product, node);
    let said = settings(node, product, scope);
    let all = said
        .versions
        .iter()
        .chain(&said.context)
        .chain(&said.ciphers);
    lines.extend(all.map(|(line, _)| *line));
    for child in &node.children {
        lines_below(child, product, scope, lines);
    }
}

/// How an element is switched.
enum Switch {
    On,
    /// This line switches it off, with the setting in words of this program.
    Off(u32, &'static str),
    /// The setting that would switch it on is not in the file.
    NotSet,
    /// Only an old release has TLS here.
    OldTomcat,
}

/// The switch of an element.
///
/// - Tomcat, "The HTTP Connector", `SSLEnabled`: "To turn on SSL
///   handshake/encryption/decryption on a connector set this value to `true`.
///   The default value is `false`." Every other word is no (`Boolean.valueOf`
///   in `IntrospectionUtils.java`). A value from a property (`${...}`) is not
///   in the file. Tomcat 5.5 has no such setting: `secure="true"` switches TLS
///   on there. It has no `SSLHostConfig` either.
/// - WildFly, model reference, `https-listener`, `enabled`; WebLogic,
///   "SSLMBean", `Enabled`.
fn switch(node: &xml::Element<'_>, product: &str) -> Switch {
    if (product, node.name) == ("Tomcat", "Connector") {
        let is = |name: &str, word: &str| {
            node.attr(name)
                .is_some_and(|value| value.eq_ignore_ascii_case(word))
        };
        let written = node
            .attrs
            .iter()
            .find(|(name, _, _)| name.eq_ignore_ascii_case("SSLEnabled"));
        return match written {
            Some((_, value, _)) if value.eq_ignore_ascii_case("true") || value.contains("${") => {
                Switch::On
            }
            Some((_, _, line)) => Switch::Off(*line, "SSLEnabled is not true"),
            None if (is("secure", "true") || is("scheme", "https"))
                && node.child("SSLHostConfig").is_none() =>
            {
                Switch::OldTomcat
            }
            None => Switch::NotSet,
        };
    }
    if !node.disabled() {
        return Switch::On;
    }
    let attribute = node
        .attrs
        .iter()
        .find(|(name, _, _)| name.eq_ignore_ascii_case("enabled"))
        .map(|(_, _, line)| *line);
    let line = attribute
        .or_else(|| node.child("enabled").map(|child| child.line))
        .unwrap_or(node.line);
    Switch::Off(line, "enabled is false")
}

/// The entry for an element that is switched off, where it or something in it
/// sets something for TLS. Another element can have TLS, so there is no
/// finding.
fn say_off(
    node: &xml::Element<'_>,
    product: &'static str,
    by: Option<(u32, &'static str)>,
    scope: bool,
    rel: &str,
    out: &mut Found,
) {
    let mut lines = BTreeSet::new();
    lines_below(node, product, scope, &mut lines);
    let Some(first) = lines.first().copied() else {
        return;
    };
    let mut entry = match by {
        Some((line, setting)) => Off::new(product, line, setting, Reach::Part),
        None => Off::by_default(product, first, "SSLEnabled is not set"),
    };
    let port = node
        .attr("port")
        .filter(|port| port.len() < 6 && port.bytes().all(|b| b.is_ascii_digit()));
    entry.context = match port {
        Some(port) => format!("{}, port {port}", node.name),
        None => node.name.to_string(),
    };
    entry.lines = lines;
    entry.emit(rel, Basis::Read, out);
}

fn visit(node: &xml::Element<'_>, product: &'static str, scope: bool, rel: &str, out: &mut Found) {
    // In `security.xml` it is the switch for administrative security. What of
    // TLS goes with it IBM does not say for each port: nothing is concluded,
    // and the file counts as one that was not understood.
    if product == "WebSphere" && node.disabled() {
        return;
    }
    let switch = switch(node, product);
    match switch {
        Switch::Off(line, setting) => {
            return say_off(node, product, Some((line, setting)), scope, rel, out);
        }
        Switch::NotSet => return say_off(node, product, None, scope, rel, out),
        Switch::On | Switch::OldTomcat => {}
    }
    let scope = scope || has_tls(product, node);
    let said = settings(node, product, scope);
    said.emit(product, matches!(switch, Switch::OldTomcat), rel, out);
    for child in &node.children {
        visit(child, product, scope, rel, out);
    }
}

pub(crate) fn read(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    let before = out.assets.len();
    read_settings(view, cx, out)?;
    only_what_is_left_to_the_default(out, before);
    Ok(())
}

fn read_settings(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    let name = view.name().to_string();
    let product = match name.as_str() {
        "server.xml" => "Tomcat",
        "standalone.xml" | "domain.xml" | "standalone-full.xml" => "WildFly",
        "security.xml" => "WebSphere",
        "config.xml" => "WebLogic",
        n if n.starts_with("jetty") && n.ends_with(".xml") => "Jetty",
        n if spring::is_own(n) && matches!(view.ext(), "properties" | "yml" | "yaml") => {
            "Spring Boot"
        }
        _ if matches!(view.ext(), "sh" | "cmd" | "bat" | "ps1" | "options")
            || name == "jvm.options" =>
        {
            "Java VM"
        }
        _ => return Ok(()),
    };
    let rel = view.rel().to_string();
    let words: &[&str] = match product {
        "Spring Boot" => &["ssl"],
        "Java VM" => &["-dhttps.", "-djdk.tls.", "-dweblogic.security.ssl."],
        "WebLogic" => &["minimum-tls-protocol-version", "ciphersuite"],
        "Jetty" => &["includeprotocols", "includeciphersuites"],
        _ => &[
            "protocols",
            "sslprotocol",
            "ciphers",
            "enabled-cipher-suites",
            "cipher-suite-names",
            "cipher-suite-filter",
        ],
    };
    let Some(data) = text(view, cx, words, out)? else {
        return Ok(());
    };
    match product {
        "Spring Boot" => spring::read(data, name.ends_with(".properties"), &rel, out),
        "Java VM" => {
            for (n, line) in lines(data) {
                let line = line.split('#').next().unwrap_or_default().trim();
                let mut args = line.split_ascii_whitespace().peekable();
                if matches!(
                    args.peek(),
                    Some(&"exec" | &"call" | &"@echo" | &"export" | &"set")
                ) {
                    args.next();
                }
                let Some(first) = args.peek() else {
                    continue;
                };
                if !matches!(
                    trim(first).rsplit(['/', '\\']).next(),
                    Some("java" | "java.exe")
                ) && options_of_java(first).is_none()
                    && !name.ends_with(".options")
                {
                    continue;
                }
                let mut said = Said::default();
                for arg in args {
                    let arg = options_of_java(arg).unwrap_or(arg);
                    let Some((key, v)) = trim(arg).split_once('=') else {
                        continue;
                    };
                    if key == "-Djdk.tls.namedGroups" {
                        // The groups in the order of preference, with commas
                        // (`NamedGroup.java` of the JDK).
                        let mut s = tls(product, n);
                        for word in items(trim(v)) {
                            match crate::knowledge::tls_names::group(word) {
                                Some(spec) => s.algorithm(n, "keyExchange", spec),
                                None => s.unknown("tls.groups.notRecognised"),
                            }
                        }
                        s.emit(&rel, out);
                        continue;
                    }
                    match key {
                        "-Dhttps.protocols"
                        | "-Djdk.tls.client.protocols"
                        | "-Djdk.tls.server.protocols" => said.versions.push((n, trim(v))),
                        "-Dhttps.cipherSuites"
                        | "-Djdk.tls.client.cipherSuites"
                        | "-Djdk.tls.server.cipherSuites" => said.ciphers.push((n, trim(v))),
                        "-Dweblogic.security.SSL.minimumProtocolVersion" => {
                            said.versions.extend(from_the_lowest(n, trim(v)));
                        }
                        _ => {}
                    }
                }
                said.emit(product, false, &rel, out);
            }
        }
        _ => {
            for root in xml::roots(data, out) {
                if matches!(
                    (product, root.name),
                    ("Tomcat", "Server" | "Connector")
                        | ("WebLogic", "domain")
                        | ("WebSphere", "security:Security" | "Security")
                        | ("WildFly", "server" | "domain")
                        | ("Jetty", "Configure")
                ) {
                    visit(&root, product, false, &rel, out);
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn disabled_endpoints_comments_and_examples_have_no_tls_evidence() {
        for (name,text) in [
            ("server.xml","<Server><!-- <Connector ciphers='RC4-MD5'/> --><Connector SSLEnabled='false'/><Connector port='8080'/></Server>"),
            ("start.sh","echo java -Dhttps.protocols=SSLv3\n# java -Dhttps.protocols=TLSv1"),
            ("readme.xml","<Server><Connector sslProtocol='SSLv3'/></Server>"),
        ]{assert!(scan(name,text).assets.is_empty(),"{name}");}
    }
    use crate::model::Family;
    use crate::readers::network::{at, scan};

    #[test]
    fn a_server_with_tls_switched_off_says_so_and_nothing_of_its_suites() {
        for (name, text, line) in [
            (
                "application.yml",
                "server:\n  ssl:\n    ciphers: TLS_RSA_WITH_RC4_128_SHA\n    enabled: false",
                4,
            ),
            (
                "application.properties",
                "server.ssl.ciphers=TLS_RSA_WITH_RC4_128_SHA\nserver.ssl.enabled=false\n",
                2,
            ),
        ] {
            let found = scan(name, text);
            let [asset] = found.assets.as_slice() else {
                panic!("{name}: {:?}", found.assets);
            };
            assert!(
                asset.properties.contains_key("protocol.noEncryption"),
                "{name}"
            );
            assert_eq!(asset.occurrences[0].line, Some(line), "{name}");
            assert!(found.not_understood.is_none(), "{name}");
        }
        assert!(scan("application.properties", "server.ssl.enabled=true\n")
            .assets
            .iter()
            .all(|asset| !asset.properties.contains_key("protocol.noEncryption")));
    }

    /// The entries of a file that say that TLS is off: the setting, the
    /// lines that are not in use, and the place.
    fn offs(found: &crate::model::Found) -> Vec<(String, String, String)> {
        let get = |a: &crate::model::Asset, name: &str| {
            a.properties.get(name).cloned().unwrap_or_default()
        };
        found
            .assets
            .iter()
            .filter(|a| a.properties.contains_key("tls.switchedOff"))
            .map(|a| {
                assert!(!a.properties.contains_key("tls.versions"));
                assert!(!a.properties.contains_key("protocol.noEncryption"));
                (
                    get(a, "tls.switchedOff"),
                    get(a, "tls.setting.notInEffect"),
                    get(a, "tls.context"),
                )
            })
            .collect()
    }

    #[test]
    fn an_element_that_is_switched_off_says_so_and_names_no_version() {
        for (file, text, setting, lines, context) in [
            ("server.xml", "<Server>\n<Connector port='8443'\nSSLEnabled='false'\nsslEnabledProtocols='SSLv3'/></Server>", "SSLEnabled is not true, line 3", "line 4: line 3 switches TLS off", "Connector, port 8443"),
            ("server.xml", "<Server><Connector SSLEnabled='yes'>\n<SSLHostConfig protocols='SSLv3'\nciphers='RC4-MD5'/></Connector></Server>", "SSLEnabled is not true, line 1", "line 2, line 3: line 1 switches TLS off", "Connector"),
            ("server.xml", "<Server>\n<Connector port='8080' sslEnabledProtocols='TLSv1,TLSv1.1' ciphers='SSL_RSA_WITH_RC4_128_MD5'/></Server>", "SSLEnabled is not set", "line 2: nothing in this file switches TLS on for them", "Connector, port 8080"),
            ("server.xml", "<Server><Connector scheme='https' secure='true'>\n<SSLHostConfig protocols='SSLv3'/></Connector></Server>", "SSLEnabled is not set", "line 2: nothing in this file switches TLS on for them", "Connector"),
            ("standalone.xml", "<server><https-listener enabled='false'\nenabled-protocols='TLSv1'/></server>", "enabled is false, line 1", "line 2: line 1 switches TLS off", "https-listener"),
            ("config.xml", "<domain><server><ssl>\n<enabled>false</enabled>\n<minimum-tls-protocol-version>SSLv3</minimum-tls-protocol-version>\n<ciphersuite>TLS_RSA_WITH_RC4_128_SHA</ciphersuite></ssl></server></domain>", "enabled is false, line 2", "line 3, line 4: line 2 switches TLS off", "ssl"),
        ] {
            let found = scan(file, text);
            let wanted = (setting.to_string(), lines.to_string(), context.to_string());
            assert_eq!(offs(&found), [wanted], "{text}");
            assert_eq!(found.assets.len(), 1, "{text}");
            assert!(found.not_understood.is_none(), "{text}");
        }
    }

    /// In `security.xml` of WebSphere it switches administrative security, and
    /// not TLS.
    #[test]
    fn the_switch_of_websphere_is_none_for_tls() {
        let text = "<security:Security enabled=\"true\">\n<repertoire><setting \
                    sslProtocol=\"TLSv1\"/></repertoire></security:Security>";
        let found = scan("security.xml", text);
        assert_eq!(all(&found, "tls.versions"), ["TLS 1.0"]);
        let found = scan("security.xml", &text.replace("true", "false"));
        assert!(found.assets.is_empty(), "{:?}", found.assets);
        assert!(found.not_understood.is_some());
    }

    #[test]
    fn each_connector_and_each_server_has_a_switch_of_its_own() {
        let found = scan(
            "server.xml",
            "<Server>\n<Connector port='8080' connectionTimeout='20000'/>\n\
             <Connector SSLEnabled='false' sslEnabledProtocols='SSLv3'/>\n\
             <Connector SSLEnabled='TRUE' sslEnabledProtocols='TLSv1.1'/>\n\
             <Connector SSLEnabled='${tls.on}' sslEnabledProtocols='TLSv1.2'/>\n\
             <Connector secure='true' scheme='https' sslProtocol='SSLv3'/>\n</Server>\n",
        );
        assert_eq!(
            all(&found, "tls.switchedOff"),
            ["SSLEnabled is not true, line 3"]
        );
        assert_eq!(
            all(&found, "tls.versions"),
            ["TLS 1.1", "TLS 1.2", "SSL 3.0"]
        );
        assert_eq!(
            all(&found, "tls.setting.SSLEnabled"),
            ["not set: only Tomcat 5.5 and earlier use TLS here"]
        );
        let found = scan(
            "config.xml",
            "<domain>\n<server><ssl><enabled>false</enabled><minimum-tls-protocol-version>\
             TLSv1.0</minimum-tls-protocol-version></ssl></server>\n\
             <server><ssl><enabled>true</enabled><minimum-tls-protocol-version>\
             TLSv1.2</minimum-tls-protocol-version></ssl></server>\n</domain>\n",
        );
        assert_eq!(all(&found, "tls.switchedOff"), ["enabled is false, line 2"]);
        assert_eq!(all(&found, "tls.versions"), ["TLS 1.2, TLS 1.3"]);
        // Where the file ends before the switch, nothing is said of it.
        let text =
            "<Server>\n<Connector sslEnabledProtocols='TLSv1' SSLEnabled='true'/>\n</Server>\n";
        for end in 0..text.len() {
            let found = scan("server.xml", &text[..end]);
            assert!(
                all(&found, "tls.switchedOff").is_empty(),
                "{}",
                &text[..end]
            );
        }
    }

    #[test]
    fn a_connector_that_is_switched_on_stays_beside_one_that_is_off() {
        let text = "<Server>\n<Connector port='1' SSLEnabled='false' sslEnabledProtocols='SSLv3'/>\n\
            <Connector port='2' SSLEnabled='TRUE' sslEnabledProtocols='TLSv1.2'/>\n\
            <!-- <Connector port='3' SSLEnabled='true' sslEnabledProtocols='TLSv1'/> -->\n</Server>";
        let found = scan("server.xml", text);
        assert_eq!(offs(&found).len(), 1);
        assert_eq!(all(&found, "tls.versions"), ["TLS 1.2"]);
        // The value of a property is not in the file.
        let open =
            "<Server><Connector SSLEnabled='${tls.on}' sslEnabledProtocols='TLSv1'/></Server>";
        let found = scan("server.xml", open);
        assert!(offs(&found).is_empty());
        assert_eq!(all(&found, "tls.versions"), ["TLS 1.0"]);
        // Tomcat 5.5 has no `SSLEnabled`.
        for old in ["secure='true'", "scheme='https'"] {
            let text = format!("<Server><Connector {old} sslProtocol='TLS' ciphers='SSL_RSA_WITH_RC4_128_MD5'/></Server>");
            let found = scan("server.xml", &text);
            assert!(
                offs(&found).is_empty() && at(&found, 1, Family::Rc4),
                "{old}"
            );
            assert_eq!(
                all(&found, "tls.setting.SSLEnabled"),
                ["not set: only Tomcat 5.5 and earlier use TLS here"]
            );
        }
        // WebLogic: one server of two
        let text = "<domain><server><ssl><enabled>false</enabled><ciphersuite>TLS_RSA_WITH_RC4_128_SHA</ciphersuite></ssl></server>\n\
            <server><ssl><enabled>true</enabled><minimum-tls-protocol-version>TLSv1.2</minimum-tls-protocol-version></ssl></server></domain>";
        let found = scan("config.xml", text);
        assert_eq!(offs(&found).len(), 1);
        assert!(!at(&found, 1, Family::Rc4));
        assert_eq!(all(&found, "tls.versions"), ["TLS 1.2, TLS 1.3"]);
    }

    #[test]
    fn java_xml_servers_report_only_their_tls_fields() {
        for (file,text) in [
            ("server.xml","<Server><Service><Connector SSLEnabled=\"true\" sslEnabledProtocols=\"SSLv3,TLSv1\" ciphers=\"SSL_RSA_WITH_RC4_128_MD5\"/></Service></Server>"),
            ("server.xml","<Server><Connector SSLEnabled=\"true\"><SSLHostConfig protocols=\"TLSv1+TLSv1.2\" ciphers=\"TLS_RSA_WITH_RC4_128_SHA\"/></Connector></Server>"),
            ("standalone.xml","<server><subsystem><https-listener enabled-protocols='TLSv1' enabled-cipher-suites='TLS_RSA_WITH_RC4_128_SHA'/></subsystem></server>"),
            ("config.xml","<domain><server><ssl><enabled>true</enabled><minimum-tls-protocol-version>TLSv1.0</minimum-tls-protocol-version><ciphersuite>TLS_RSA_WITH_RC4_128_SHA</ciphersuite></ssl></server></domain>"),
            ("security.xml","<security:Security><repertoire><setting sslProtocol='SSLv3' enabledCiphers='SSL_RSA_WITH_RC4_128_MD5'/></repertoire></security:Security>"),
            ("jetty-ssl.xml","<Configure class='org.eclipse.jetty.util.ssl.SslContextFactory'><Set name='IncludeProtocols'><Array><Item>TLSv1</Item></Array></Set><Set name='IncludeCipherSuites'><Array><Item>SSL_RSA_WITH_RC4_128_MD5</Item></Array></Set></Configure>"),
        ] {
            let found=scan(file,text);
            assert!(at(&found,1,Family::Rc4),"{file}");
            assert!(found.assets.iter().any(|a|a.properties.contains_key("protocol.weakVersion")),"{file}");
        }
    }
    fn all(found: &crate::model::Found, name: &str) -> Vec<String> {
        let values = found.assets.iter().filter_map(|a| a.properties.get(name));
        values.cloned().collect()
    }

    /// Two settings of one element stand on one line in most files. Each of
    /// them is said, and the entry does not speak of a default beside it.
    #[test]
    fn every_setting_of_an_element_is_said() {
        for (file, text, versions) in [
            ("server.xml", "<Server><Connector SSLEnabled='true' sslProtocol='SSLv3' sslEnabledProtocols='SSLv3,TLSv1' ciphers='SSL_RSA_WITH_RC4_128_MD5'/></Server>", "SSL 3.0, TLS 1.0"),
            ("server.xml", "<Server><Connector SSLEnabled='true' sslProtocol='TLS' sslEnabledProtocols='TLSv1.2' ciphers='SSL_RSA_WITH_RC4_128_MD5'/></Server>", "TLS 1.2"),
            ("server.xml", "<Server><Connector SSLEnabled='true' sslProtocol='TLS' ciphers='SSL_RSA_WITH_RC4_128_MD5'/></Server>", "left to the default"),
            ("server.xml", "<Server><Connector SSLEnabled='true'>\n<SSLHostConfig protocols='all,-TLSv1'\nciphers='SSL_RSA_WITH_RC4_128_MD5'/></Connector></Server>", "TLS 1.1, TLS 1.2, TLS 1.3"),
            ("server.xml", "<Server><Connector SSLEnabled='true' sslEnabledProtocols='SSLv2Hello,TLSv1.1' ciphers='SSL_RSA_WITH_RC4_128_MD5'/></Server>", "TLS 1.1"),
            ("standalone.xml", "<server><https-listener enabled-cipher-suites='SSL_RSA_WITH_RC4_128_MD5' enabled-protocols='TLSv1,TLSv1.1'/></server>", "TLS 1.0, TLS 1.1"),
            ("config.xml", "<domain><ssl><ciphersuite>SSL_RSA_WITH_RC4_128_MD5</ciphersuite><minimum-tls-protocol-version>TLSv1.1</minimum-tls-protocol-version></ssl></domain>", "TLS 1.1, TLS 1.2, TLS 1.3"),
            ("start.sh", "java -Dhttps.protocols=TLSv1 -Djdk.tls.client.protocols=TLSv1.1 -Dhttps.cipherSuites=SSL_RSA_WITH_RC4_128_MD5 -jar FILLER", "TLS 1.0, TLS 1.1"),
        ] {
            let found = scan(file, text);
            assert_eq!(all(&found, "tls.versions"), [versions], "{text}");
            assert_eq!(all(&found, "tls.cipherList"), ["configured"], "{text}");
            assert!(all(&found, "tls.versions.notRecognised").is_empty(), "{text}");
        }
    }

    /// "Specifying the Version of the SSL/TLS Protocol" of WebLogic: the
    /// lowest version, and all above it.
    #[test]
    fn weblogic_takes_its_lowest_version_from_the_start_options() {
        for line in [
            "JAVA_OPTIONS=\"-Dweblogic.security.SSL.minimumProtocolVersion=TLSv1.1\"\n",
            "export JAVA_OPTIONS=\"${JAVA_OPTIONS} -Dweblogic.security.SSL.minimumProtocolVersion=TLSv1.1\"\n",
            "set EXTRA_JAVA_PROPERTIES=-Dweblogic.security.SSL.minimumProtocolVersion=TLSv1.1\n",
        ] {
            let found = scan("setDomainEnv.sh", line);
            assert_eq!(all(&found, "tls.versions"), ["TLS 1.1, TLS 1.2, TLS 1.3"], "{line}");
        }
    }

    /// Settings that are entries of their own: what one says is not a default
    /// in the other. A default that nothing sets is said.
    #[test]
    fn a_default_is_said_only_where_nothing_sets_it() {
        let versions = "<Set name='IncludeProtocols'><Array><Item>TLSv1.2</Item><Item>TLSv1</Item></Array></Set>";
        let ciphers = "<Set name='IncludeCipherSuites'><Array><Item>SSL_RSA_WITH_RC4_128_MD5</Item></Array></Set>";
        for (file, text, wanted) in [
            ("jetty-ssl.xml", format!("<Configure>{versions}{ciphers}</Configure>"), "TLS 1.2, TLS 1.0"),
            ("jetty-ssl.xml", format!("<Configure>{ciphers}</Configure>"), "left to the default"),
            ("application.properties", "server.ssl.protocol=TLS\nserver.ssl.enabled-protocols=TLSv1,TLSv1.2\nserver.ssl.ciphers=TLS_RSA_WITH_3DES_EDE_CBC_SHA\n".to_string(), "TLS 1.0, TLS 1.2"),
            ("application.properties", "server.ssl.protocol=TLSv1.1\nserver.ssl.ciphers=TLS_RSA_WITH_3DES_EDE_CBC_SHA\n".to_string(), "TLS 1.1"),
            ("application.properties", "server.ssl.protocol=TLS\nserver.ssl.ciphers=TLS_RSA_WITH_3DES_EDE_CBC_SHA\n".to_string(), "left to the default"),
        ] {
            let found = scan(file, &text);
            assert_eq!(all(&found, "tls.versions"), [wanted], "{text}");
            assert_eq!(all(&found, "tls.cipherList"), ["configured"], "{text}");
            // Two entries of one line stay two.
            let mut inv = crate::model::Inventory::new(9);
            let entries = found.assets.iter().filter(|a| a.properties.contains_key("tls.product")).count();
            inv.absorb(found);
            assert_eq!(inv.assets().filter(|a| a.properties.contains_key("tls.product")).count(), entries, "{text}");
        }
    }

    #[test]
    fn the_groups_on_a_command_line_of_java_are_read() {
        let found = scan(
            "start.sh",
            "#!/bin/sh\nexec java -Djdk.tls.namedGroups=\"X25519MLKEM768,secp256r1\" -jar FILLER\n",
        );
        let names: Vec<&str> = found.assets.iter().map(|a| a.name.as_str()).collect();
        assert!(names.contains(&"X25519MLKEM768"), "{names:?}");
        assert!(
            at(&found, 2, Family::Ecdh) || at(&found, 2, Family::Ec),
            "{names:?}"
        );
        assert!(scan("start.sh", "echo java -Djdk.tls.namedGroups=x25519\n")
            .assets
            .is_empty());
    }

    #[test]
    fn the_last_line_of_a_key_in_a_properties_file_counts() {
        for (file, text) in [
            ("application.properties", "server.ssl.enabled=true\nserver.ssl.enabled-protocols=TLSv1\nserver.ssl.ciphers=SSL_RSA_WITH_RC4_128_MD5\nserver.ssl.enabled-protocols=TLSv1.3\nserver.ssl.ciphers=TLS_AES_256_GCM_SHA384\n"),
            ("server.properties", "listeners=SSL://:9093\nssl.enabled.protocols=TLSv1\nssl.cipher.suites=SSL_RSA_WITH_RC4_128_MD5\nssl.enabled.protocols=TLSv1.3\nssl.cipher.suites=TLS_AES_256_GCM_SHA384\n"),
        ] {
            let found = scan(file, text);
            assert!(!at(&found, 3, Family::Rc4), "{file}");
            assert!(at(&found, 5, Family::Aes), "{file}");
            assert!(!found.assets.iter().any(|a| a.properties.contains_key("protocol.weakVersion")), "{file}");
            let said: Vec<&String> = found
                .assets
                .iter()
                .filter_map(|a| a.properties.get("tls.setting.notInEffect"))
                .collect();
            assert_eq!(said, ["line 2: line 4 sets it again, and the last one counts", "line 3: line 5 sets it again, and the last one counts"], "{file}");
        }
        // The other way round the old version is found.
        let found = scan(
            "application.properties",
            "server.ssl.enabled-protocols=TLSv1.3\nserver.ssl.enabled-protocols=TLSv1\n",
        );
        assert!(found
            .assets
            .iter()
            .any(|a| a.properties.contains_key("protocol.weakVersion")));
    }

    #[test]
    fn a_text_in_the_yaml_of_spring_boot_is_no_setting() {
        let settings = "server:\n  ssl:\n    enabled-protocols: TLSv1.3\n    ciphers: TLS_AES_256_GCM_SHA384\n";
        let old = "server:\n    ssl:\n      enabled-protocols: TLSv1\n      ciphers: SSL_RSA_WITH_RC4_128_MD5\n";
        for text in [
            format!("{settings}note: |\n  {old}"),
            format!("note: >-\n  {old}{settings}"),
            format!("note: \"{}\"\n{settings}", old.replace('\n', "\n  ")),
        ] {
            let found = scan("application.yml", &text);
            assert_eq!(all(&found, "tls.versions"), ["TLS 1.3"], "{text}");
            assert!(!format!("{:?}", found.assets).contains("RC4"), "{text}");
        }
        // The same lines outside of a text are settings, in each form.
        for (text, line, wanted) in [
            (
                "server:\n  ssl:\n    enabled-protocols: [TLSv1,\n      TLSv1.3]\n    ciphers:\n      SSL_RSA_WITH_RC4_128_MD5\n",
                6,
                vec!["TLS 1.0, TLS 1.3"],
            ),
            (
                "server:\n  ssl:\n    enabled-protocols: TLSv1,\n      TLSv1.3\n\n    ciphers: [ # none\n      SSL_RSA_WITH_RC4_128_MD5 ]\n",
                7,
                vec!["TLS 1.0, TLS 1.3"],
            ),
            (
                "server: {ssl: {enabled-protocols: \"TLSv1,TLSv1.3\",\n  ciphers: [SSL_RSA_WITH_RC4_128_MD5]}}\n",
                2,
                vec!["TLS 1.0, TLS 1.3"],
            ),
        ] {
            let found = scan("application.yml", text);
            assert_eq!(all(&found, "tls.versions"), wanted, "{text}");
            assert!(at(&found, line, Family::Rc4), "{text}");
        }
    }

    #[test]
    fn boot_and_jvm_select_explicit_versions_and_cipher_suites() {
        for (file,text,n) in [
            ("application.properties","server.ssl.enabled=true\nserver.ssl.enabled-protocols=TLSv1,TLSv1.2\nserver.ssl.ciphers=TLS_RSA_WITH_3DES_EDE_CBC_SHA",3),
            ("application.yml","server:\n  ssl:\n    enabled: true\n    enabled-protocols: TLSv1,TLSv1.1\n    ciphers: TLS_RSA_WITH_3DES_EDE_CBC_SHA",5),
            ("start.sh","exec java -Dhttps.protocols=TLSv1 -Djdk.tls.client.protocols=TLSv1.1 -Dhttps.cipherSuites=SSL_RSA_WITH_3DES_EDE_CBC_SHA -jar FILLER",1),
        ] {
            let found=scan(file,text);
            assert!(at(&found,n,Family::TripleDes),"{file}");
            assert!(found.assets.iter().any(|a|a.properties.contains_key("protocol.weakVersion")),"{file}");
        }
    }
}
