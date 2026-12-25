//! The security policies of AWS for load balancers and CloudFront. A setting
//! gives the name of one. What it stands for is what the documentation of AWS
//! gives for that name (`aws_table.rs`). A name that is not there is said, and
//! nothing is said of its content.

use super::aws_table::{CLASSIC, CLOUDFRONT, LISTENER};
use super::{off, suites, tls, versions, Found, Setting};
use crate::knowledge::tls_names;
use crate::model::Basis;
use crate::readers::keylists::Planned;
use crate::readers::tlsoff::{Off, Reach};
use serde_json::Value;

/// A policy and what AWS says it holds.
pub(super) struct Policy {
    pub(super) name: &'static str,
    pub(super) versions: &'static str,
    pub(super) suites: &'static str,
    /// Empty where the page gives none
    pub(super) groups: &'static str,
}

/// What a policy is set for. One name can hold other suites elsewhere:
/// `ELBSecurityPolicy-2015-05` has Triple DES on a Classic Load Balancer only.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum For {
    /// A listener of an Application or a Network Load Balancer
    Listener,
    /// A Classic Load Balancer
    Classic,
    /// A load balancer whose kind the setting does not say
    Balancer,
    /// A distribution of CloudFront
    CloudFront,
}

const NAME: &str = "aws.securityPolicy";
const NOT_READ: &str = "aws.securityPolicy.notRecognised";
/// CloudFormation takes a template of 1 MB with 500 resources at most (its
/// page of quotas, 22 December 2026).
const LARGEST_TEMPLATE: usize = 1024 * 1024;
const MOST_RESOURCES: usize = 500;

/// The words of a template that has something for this reader, in lower case.
pub(super) const IN_A_TEMPLATE: [&str; 3] = [
    "aws::elasticloadbalancing",
    "aws::cloudfront::distribution",
    "aws::kms::key",
];

fn known(name: &str, what: For) -> Option<&'static Policy> {
    let held = |table: &'static [Policy]| table.iter().find(|policy| policy.name == name);
    match what {
        For::Listener => held(LISTENER),
        For::Classic => held(CLASSIC),
        For::CloudFront => held(CLOUDFRONT),
        For::Balancer => match (held(LISTENER), held(CLASSIC)) {
            (Some(one), Some(other)) if one.suites != other.suites => None,
            (one, other) => one.or(other),
        },
    }
}

/// Whether a name is made as AWS makes the names of its policies: of these
/// words and of numbers only. No other text of a file is repeated.
fn made_as_aws_does(name: &str, what: For) -> bool {
    let number = |word: &str| word.len() <= 4 && word.bytes().all(|b| b.is_ascii_digit());
    if what == For::CloudFront {
        return name
            .strip_prefix("TLSv1.")
            .and_then(|rest| rest.split_once('_'))
            .is_some_and(|(minor, year)| {
                minor.len() == 1 && number(minor) && year.len() == 4 && number(year)
            });
    }
    let numbered = |word: &str| {
        ["Ext", "INTEROP"]
            .iter()
            .any(|start| word.strip_prefix(start).is_some_and(number))
    };
    name.strip_prefix("ELBSecurityPolicy-").is_some_and(|rest| {
        rest.split('-').all(|word| {
            let named = matches!(
                word,
                "TLS" | "TLS13" | "FS" | "Res" | "PQ" | "FIPS" | "RFC9151" | "CNSA2"
            );
            named || numbered(word) || (!word.is_empty() && number(word))
        })
    })
}

/// Write what a policy stands for into a setting.
pub(super) fn policy(s: &mut Setting, line: u32, name: &str, what: For) {
    if let Some(policy) = known(name, what) {
        s.note(NAME, policy.name);
        s.note(
            "aws.securityPolicy.content",
            "as the documentation of AWS gave it on 22 December 2026",
        );
        versions(s, policy.versions);
        suites(s, line, policy.suites);
        let groups = policy.groups.split(':').filter(|group| !group.is_empty());
        for spec in groups.filter_map(tls_names::group) {
            s.algorithm(line, "keyExchange", spec);
        }
        if !policy.groups.is_empty() {
            s.note("tls.groups", policy.groups.replace(':', ", "));
        }
        return;
    }
    // The policy sets both, whatever is in it.
    s.leave_out("tls.versions");
    s.leave_out("tls.cipherList");
    if !made_as_aws_does(name, what) {
        s.unknown(NOT_READ);
        return;
    }
    s.note(NAME, name);
    s.note(NOT_READ, "a policy of AWS, its content is not in this tool");
    let old = [
        "TLS-1-0-",
        "TLS-1-1-",
        "TLS13-1-0-",
        "TLS13-1-1-",
        "FS-1-1-",
    ];
    if name
        .strip_prefix("ELBSecurityPolicy-")
        .is_some_and(|rest| old.iter().any(|start| rest.starts_with(start)))
    {
        s.note(
            "protocol.weakVersion",
            "the configured policy names TLS 1.0 or 1.1",
        );
    }
}

/// A distribution of CloudFront: the policy written in it, or the one that AWS
/// sets with its own certificate, whatever is written.
///
/// "Whenever a distribution is disabled, CloudFront doesn't accept any end-user
/// requests" (CloudFront Developer Guide, "Distribution state").
pub(super) fn distribution(
    product: &'static str,
    enabled: Option<(u32, &str)>,
    minimum: Option<(u32, &str)>,
    own_certificate: Option<(u32, &str)>,
    rel: &str,
    out: &mut Found,
) {
    if let Some((switch, _)) = enabled.filter(|(_, value)| off(value)) {
        let lines = [minimum, own_certificate].into_iter().flatten();
        let mut entry = Off::new(product, switch, "enabled is false", Reach::Part);
        entry.lines = lines.map(|(line, _)| line).collect();
        entry.remark = "The distribution as a whole accepts no requests.";
        if !entry.lines.is_empty() {
            entry.emit(rel, Basis::Read, out);
        }
        return;
    }
    let own = own_certificate.filter(|(_, value)| value.eq_ignore_ascii_case("true"));
    let Some((line, name)) = own.map(|(line, _)| (line, "TLSv1")).or(minimum) else {
        return;
    };
    let mut s = tls(product, line);
    policy(&mut s, line, name, For::CloudFront);
    if own.is_some() {
        s.note(
            "aws.securityPolicy.reason",
            "AWS sets it with the certificate of CloudFront, whatever is written",
        );
    }
    s.emit(rel, out);
}

const LISTENER_V2: &str = "AWS::ElasticLoadBalancingV2::Listener";
const LOAD_BALANCER: &str = "AWS::ElasticLoadBalancing::LoadBalancer";
const DISTRIBUTION: &str = "AWS::CloudFront::Distribution";
const KEY: &str = "AWS::KMS::Key";

fn is_read(kind: &str) -> bool {
    matches!(kind, LISTENER_V2 | LOAD_BALANCER | DISTRIBUTION | KEY)
}

/// The settings of a key of AWS KMS, each with its line. Terraform and
/// CloudFormation have the same ones under names of their own.
pub(super) struct Kms<'a> {
    /// The line of the resource
    pub(super) line: u32,
    pub(super) spec: Option<(u32, &'a str)>,
    pub(super) usage: Option<(u32, &'a str)>,
    pub(super) enabled: Option<(u32, &'a str)>,
    pub(super) rotated: Option<(u32, &'a str)>,
}

impl Kms<'_> {
    /// Both documents give the same defaults (22 December 2026): "Defaults to
    /// `SYMMETRIC_DEFAULT`" and "Defaults to `ENCRYPT_DECRYPT`" (the pages
    /// `aws_kms_key` of the provider and `AWS::KMS::Key` of CloudFormation).
    ///
    /// A key on a curve and a key for a code or for ML-DSA cannot encrypt, and
    /// AWS refuses them with that default: "optional when you are creating a
    /// symmetric encryption KMS key; otherwise, it is required" (`CreateKey`).
    /// Without a usage in the file their use is not stated, and neither is
    /// that of a key whose kind the file leaves open.
    pub(super) fn emit(&self, source: &'static str, rel: &str, out: &mut Found) {
        let says = |setting: Option<(u32, &str)>, word: &str| {
            setting.is_some_and(|(_, value)| value.eq_ignore_ascii_case(word))
        };
        let kind = self.spec.map_or("SYMMETRIC_DEFAULT", |(_, name)| name);
        let can_encrypt = matches!(kind, "SYMMETRIC_DEFAULT" | "SM2") || kind.starts_with("RSA_");
        let default = can_encrypt.then_some("ENCRYPT_DECRYPT");
        Planned {
            provider: "AWS KMS",
            source,
            line: self.spec.map_or(self.line, |(line, _)| line),
            kind: Some(kind),
            spec: None,
            uses: self
                .usage
                .map(|(_, usage)| usage)
                .or(default)
                .into_iter()
                .collect(),
            hardware: None,
            rotated: says(self.rotated, "true"),
            switched_off: says(self.enabled, "false"),
        }
        .emit(rel, out);
    }
}

/// The settings of a resource of CloudFormation that name a policy, each with
/// its line. A value that a function gives (`Ref`, `Fn::If`) is not in the
/// file: it is held as an empty text.
struct Resource<'a> {
    kind: &'a str,
    /// Of a listener or a load balancer
    policies: Vec<(u32, &'a str)>,
    minimum: Option<(u32, &'a str)>,
    own_certificate: Option<(u32, &'a str)>,
    enabled: Option<(u32, &'a str)>,
}

impl Resource<'_> {
    fn emit(&self, rel: &str, out: &mut Found) {
        let (product, what) = match self.kind {
            LISTENER_V2 => ("CloudFormation listener", For::Listener),
            LOAD_BALANCER => ("CloudFormation load balancer", For::Classic),
            _ => {
                let product = "CloudFormation distribution of CloudFront";
                let own = self.own_certificate;
                return distribution(product, self.enabled, self.minimum, own, rel, out);
            }
        };
        for (line, name) in &self.policies {
            let mut s = tls(product, *line);
            policy(&mut s, *line, name, what);
            s.emit(rel, out);
        }
    }
}

/// The policies in a template of CloudFormation in YAML, from its settings
/// with their paths in lower case.
pub(super) fn yaml(rows: &[(u32, String, &str)], offset: u32, rel: &str, out: &mut Found) {
    let mut last = "";
    for (i, (line, path, kind)) in rows.iter().enumerate() {
        let Some(resource) = path.strip_suffix(".type").filter(|_| is_read(kind)) else {
            continue;
        };
        if resource == last {
            continue;
        }
        last = resource;
        // The settings of a resource stand together.
        let own = |row: &&(u32, String, &str)| row.1.starts_with(resource);
        let mut block: Vec<_> = rows.iter().take(i).rev().take_while(own).collect();
        block.reverse();
        block.extend(rows.iter().skip(i).take_while(own));
        let all = |setting: &'static str| {
            block.iter().filter_map(move |(line, path, value)| {
                let below = path.strip_prefix(resource)?.strip_prefix(setting)?;
                let line = offset.saturating_add(*line);
                match below {
                    "" => Some((line, *value)),
                    _ if below.starts_with('.') => Some((line, "")),
                    _ => None,
                }
            })
        };
        if *kind == KEY {
            Kms {
                line: offset.saturating_add(*line),
                spec: all(".properties.keyspec").next(),
                usage: all(".properties.keyusage").next(),
                enabled: all(".properties.enabled").next(),
                rotated: all(".properties.enablekeyrotation").next(),
            }
            .emit("CloudFormation", rel, out);
            continue;
        }
        let policies = if *kind == LISTENER_V2 {
            all(".properties.sslpolicy").take(1).collect()
        } else {
            all(".properties.policies.attributes.value")
                .filter(|(_, value)| value.starts_with("ELBSecurityPolicy-"))
                .collect()
        };
        Resource {
            kind,
            policies,
            minimum: all(".properties.distributionconfig.viewercertificate.minimumprotocolversion")
                .next(),
            own_certificate: all(
                ".properties.distributionconfig.viewercertificate.cloudfrontdefaultcertificate",
            )
            .next(),
            enabled: all(".properties.distributionconfig.enabled").next(),
        }
        .emit(rel, out);
    }
}

/// Where a resource stands in a template in JSON.
struct Place<'a> {
    data: &'a str,
    /// Where each line ends
    ends: &'a [usize],
    /// Behind the name that opens the resource
    start: Option<usize>,
}

impl Place<'_> {
    /// The line of a text of this resource.
    fn line(&self, text: &str) -> u32 {
        let at = self.start.and_then(|start| {
            let rest = self.data.get(start..)?;
            Some(start + rest.find(text)?)
        });
        let line = at.map_or(0, |at| self.ends.partition_point(|end| *end < at));
        u32::try_from(line).unwrap_or(u32::MAX).saturating_add(1)
    }

    fn setting<'v>(&self, object: Option<&'v Value>, name: &str) -> Option<(u32, &'v str)> {
        let written = match object?.get(name)? {
            Value::Bool(true) => "true",
            Value::Bool(false) => "false",
            other => other.as_str().unwrap_or_default(),
        };
        Some((self.line(&format!("\"{name}\"")), written))
    }
}

/// Behind the name that opens an object, from a place on.
fn behind(data: &str, from: usize, name: &str) -> Option<usize> {
    let quoted = format!("\"{name}\"");
    data.get(from..)?
        .match_indices(&quoted)
        .map(|(at, _)| from + at + quoted.len())
        .find(|at| {
            data.get(*at..)
                .is_some_and(|rest| rest.trim_start().starts_with(':'))
        })
}

fn items<'a>(object: Option<&'a Value>, name: &str) -> impl Iterator<Item = &'a Value> {
    object
        .and_then(|object| object.get(name))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
}

/// The policies in a template of CloudFormation in JSON.
pub(super) fn json(data: &str, rel: &str, out: &mut Found) {
    if data.len() > LARGEST_TEMPLATE {
        out.partly_read = true;
        return;
    }
    let Ok(template) = serde_json::from_str::<Value>(data) else {
        out.partly_read = true;
        return;
    };
    let Some(resources) = template.get("Resources").and_then(Value::as_object) else {
        return;
    };
    let ends: Vec<usize> = data.match_indices('\n').map(|(at, _)| at).collect();
    let first = behind(data, 0, "Resources");
    let mut left = MOST_RESOURCES;
    for (name, body) in resources {
        let kind = body.get("Type").and_then(Value::as_str);
        let Some(kind) = kind.filter(|kind| is_read(kind)) else {
            continue;
        };
        if left == 0 {
            out.partly_read = true;
            return;
        }
        let place = Place {
            data,
            ends: &ends,
            start: first.and_then(|from| behind(data, from, name)),
        };
        let properties = body.get("Properties");
        let config = properties.and_then(|p| p.get("DistributionConfig"));
        let viewer = config.and_then(|c| c.get("ViewerCertificate"));
        if kind == KEY {
            left = left.saturating_sub(1);
            Kms {
                line: place.line(KEY),
                spec: place.setting(properties, "KeySpec"),
                usage: place.setting(properties, "KeyUsage"),
                enabled: place.setting(properties, "Enabled"),
                rotated: place.setting(properties, "EnableKeyRotation"),
            }
            .emit("CloudFormation", rel, out);
            continue;
        }
        let policies: Vec<_> = if kind == LISTENER_V2 {
            place.setting(properties, "SslPolicy").into_iter().collect()
        } else {
            items(properties, "Policies")
                .flat_map(|policy| items(Some(policy), "Attributes"))
                .filter_map(|attribute| attribute.get("Value")?.as_str())
                .filter(|value| value.starts_with("ELBSecurityPolicy-"))
                .take(left)
                .map(|value| (place.line(value), value))
                .collect()
        };
        left = left.saturating_sub(policies.len().max(1));
        Resource {
            kind,
            policies,
            minimum: place.setting(viewer, "MinimumProtocolVersion"),
            own_certificate: place.setting(viewer, "CloudFrontDefaultCertificate"),
            enabled: place.setting(config, "Enabled"),
        }
        .emit(rel, out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Asset, AssetKind, Family};
    use crate::readers::network::{at, scan};
    use crate::readers::tlsconf::Version;

    /// The one setting of a file that names a policy.
    fn only(found: &crate::model::Found) -> &Asset {
        let mut named = found
            .assets
            .iter()
            .filter(|a| a.properties.keys().any(|name| name.starts_with(NAME)));
        let first = named.next().unwrap();
        assert!(named.next().is_none());
        first
    }

    fn suites_of(asset: &Asset) -> usize {
        match &asset.kind {
            AssetKind::Protocol(protocol) => protocol.cipher_suites.len(),
            _ => 0,
        }
    }

    fn listener(name: &str) -> crate::model::Found {
        let text =
            format!("resource \"aws_lb_listener\" \"a\" {{\n  ssl_policy = \"{name}\"\n}}\n");
        scan("main.tf", &text)
    }

    #[test]
    fn every_name_version_suite_and_group_of_the_tables_is_read() {
        for (table, count) in [(LISTENER, 47), (CLASSIC, 6), (CLOUDFRONT, 9)] {
            assert_eq!(table.len(), count);
            let mut names = std::collections::BTreeSet::new();
            for policy in table {
                assert!(names.insert(policy.name), "{} twice", policy.name);
                for version in policy.versions.split(", ") {
                    assert!(Version::parse(version).is_some(), "{version}");
                }
                for suite in policy.suites.split(':') {
                    assert!(tls_names::suite(suite).is_some(), "{suite}");
                }
                for group in policy.groups.split(':').filter(|g| !g.is_empty()) {
                    assert!(tls_names::group(group).is_some(), "{group}");
                }
            }
        }
        assert!(LISTENER
            .iter()
            .chain(CLASSIC)
            .all(|policy| made_as_aws_does(policy.name, For::Listener)));
    }

    #[test]
    fn every_policy_of_cloudfront_has_its_groups() {
        // Those that a quantum computer does not break need TLS 1.3.
        for policy in super::CLOUDFRONT {
            let groups: Vec<&str> = policy.groups.split(':').collect();
            for group in ["prime256v1", "X25519", "secp384r1"] {
                assert!(groups.contains(&group), "{}: {group}", policy.name);
                assert!(crate::knowledge::tls_names::group(group).is_some());
            }
            assert_eq!(
                groups.contains(&"X25519MLKEM768") && groups.contains(&"SecP256r1MLKEM768"),
                policy.versions.contains("TLSv1.3"),
                "{}",
                policy.name
            );
        }
        let newest = super::CLOUDFRONT.last().unwrap();
        assert_eq!(newest.name, "TLSv1.3_2025");
        assert!(newest.groups.starts_with("X25519MLKEM768:"));
    }

    #[test]
    fn a_policy_of_a_listener_gives_its_versions_suites_and_groups() {
        let found = listener("ELBSecurityPolicy-2016-08");
        let old = only(&found);
        assert_eq!(old.properties["tls.versions"], "TLS 1.2, TLS 1.1, TLS 1.0");
        assert_eq!(
            old.properties["protocol.weakVersion"],
            "TLS 1.0 and TLS 1.1 are enabled"
        );
        assert_eq!(suites_of(old), 18);
        assert!(at(&found, 2, Family::Aes));
        assert!(!at(&found, 2, Family::TripleDes));

        let found = listener("ELBSecurityPolicy-TLS13-1-3-CNSA2-INTEROP1-FIPS-PQ-2026-07");
        let new = only(&found);
        assert_eq!(new.properties["tls.versions"], "TLS 1.3");
        assert_eq!(new.properties["tls.groups"], "MLKEM1024, secp384r1");
        assert!(!new.properties.contains_key("protocol.weakVersion"));
        assert!(at(&found, 2, Family::MlKem));

        let found = listener("ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09");
        assert!(found
            .assets
            .iter()
            .any(|a| a.name.contains("X25519MLKEM768")));
    }

    #[test]
    fn one_name_holds_triple_des_on_a_classic_load_balancer_only() {
        let name = "ELBSecurityPolicy-2015-05";
        let classic = format!(
            "resource \"aws_load_balancer_policy\" \"a\" {{\n  policy_attribute {{\n    \
             name  = \"Reference-Security-Policy\"\n    value = \"{name}\"\n  }}\n}}\n"
        );
        let found = scan("elb.tf", &classic);
        assert!(at(&found, 4, Family::TripleDes));
        assert_eq!(suites_of(only(&found)), 19);
        let found = listener(name);
        assert!(!at(&found, 2, Family::TripleDes));
        assert_eq!(suites_of(only(&found)), 18);
        // Where the setting does not say which kind it is, neither is said.
        let service = format!(
            "apiVersion: v1\nkind: Service\nmetadata:\n  annotations:\n    \
             service.beta.kubernetes.io/aws-load-balancer-ssl-negotiation-policy: {name}\n"
        );
        let found = scan("service.yaml", &service);
        assert_eq!(suites_of(only(&found)), 0);
        assert!(only(&found).properties.contains_key(NOT_READ));
        // Another attribute of a policy names none.
        let other = classic.replace("Reference-Security-Policy", "PublicKeyPolicyName");
        assert!(scan("elb.tf", &other).assets.is_empty());
    }

    #[test]
    fn a_distribution_has_the_policy_that_is_written_or_that_aws_sets() {
        let terraform = |inside: &str| {
            let text = format!(
                "resource \"aws_cloudfront_distribution\" \"a\" {{\n  enabled = true\n  \
                 viewer_certificate {{\n{inside}\n  }}\n}}\n"
            );
            scan("cdn.tf", &text)
        };
        let found = terraform("    minimum_protocol_version = \"TLSv1.2_2021\"");
        let new = only(&found);
        assert_eq!(new.properties["tls.versions"], "TLS 1.3, TLS 1.2");
        assert_eq!(suites_of(new), 9);
        // The policy of 2018 has RSA key exchange, SSLv3 has RC4 with MD5.
        assert!(at(
            &terraform("    minimum_protocol_version = \"SSLv3\""),
            4,
            Family::Rc4
        ));
        let found = terraform(
            "    minimum_protocol_version = \"TLSv1.2_2021\"\n    \
             cloudfront_default_certificate = true",
        );
        let own = only(&found);
        assert_eq!(own.properties[NAME], "TLSv1");
        assert!(own.properties.contains_key("aws.securityPolicy.reason"));
        assert!(at(&found, 5, Family::TripleDes));
        let found = terraform("    acm_certificate_arn = var.arn");
        assert!(found.assets.is_empty());
        let off = "resource \"aws_cloudfront_distribution\" \"a\" {\n enabled = false\n \
                   viewer_certificate { minimum_protocol_version = \"TLSv1\" }\n}\n";
        let found = scan("cdn.tf", off);
        let [entry] = found.assets.as_slice() else {
            panic!("{:?}", found.assets);
        };
        assert_eq!(
            entry.properties["tls.switchedOff"],
            "enabled is false, line 2"
        );
        assert_eq!(
            entry.properties["tls.setting.notInEffect"],
            "line 3: line 2 switches TLS off"
        );
        assert!(!entry.properties.contains_key("protocol.noEncryption"));
        assert!(!entry.properties.contains_key("tls.versions"));
        assert!(found.not_understood.is_none());
        // Nothing of TLS is written, or the switch is a variable.
        let bare = "resource \"aws_cloudfront_distribution\" \"a\" {\n enabled = false\n}\n";
        assert!(scan("cdn.tf", bare).assets.is_empty());
        let open = off.replace("false", "var.on");
        assert_eq!(only(&scan("cdn.tf", &open)).properties[NAME], "TLSv1");
        // The same in CloudFormation, beside one that is in use.
        let on = "  B:\n    Type: AWS::CloudFront::Distribution\n    Properties:\n      \
            DistributionConfig:\n        Enabled: true\n        ViewerCertificate:\n          \
            MinimumProtocolVersion: TLSv1.2_2021\n";
        let two = format!(
            "Resources:\n{}{on}",
            on.replace("  B:", "  A:")
                .replace("true", "false")
                .replace("TLSv1.2_2021", "SSLv3")
        );
        let found = scan("template.yaml", &two);
        let said: Vec<_> = found
            .assets
            .iter()
            .filter_map(|a| a.properties.get("tls.switchedOff"))
            .collect();
        assert_eq!(said, ["enabled is false, line 6"]);
        assert_eq!(named(&found), [("TLSv1.2_2021".to_string(), 15)]);
        assert!(!at(&found, 8, Family::Rc4));
    }

    /// The policy of a distribution that is switched off is not in use, and
    /// the file is one that was understood.
    #[test]
    fn a_distribution_that_is_switched_off_says_so_and_gives_no_policy() {
        let yaml = "Resources:\n  Cdn:\n    Type: AWS::CloudFront::Distribution\n    Properties:\n      \
                    DistributionConfig:\n        Enabled: false\n        ViewerCertificate:\n          \
                    MinimumProtocolVersion: SSLv3\n";
        let json = "{\"Resources\": {\"Cdn\": {\n\"Type\": \"AWS::CloudFront::Distribution\",\n\
                    \"Properties\": {\"DistributionConfig\": {\n\"ViewerCertificate\": {\n\
                    \"MinimumProtocolVersion\": \"SSLv3\"},\n\"Enabled\": false}}}}}\n";
        let terraform = "resource \"aws_cloudfront_distribution\" \"a\" {\n  enabled = false\n  \
                         viewer_certificate {\n    cloudfront_default_certificate = true\n    \
                         minimum_protocol_version = \"TLSv1\"\n  }\n}\n";
        for (file, text, line, unused) in [
            ("template.yaml", yaml, 6, "line 8"),
            ("template.json", json, 6, "line 5"),
            ("cdn.tf", terraform, 2, "line 4, line 5"),
        ] {
            let found = scan(file, text);
            let [asset] = found.assets.as_slice() else {
                panic!("{file}: {:?}", found.assets);
            };
            assert_eq!(asset.occurrences[0].line, Some(line), "{file}");
            assert_eq!(
                asset.properties["tls.switchedOff"],
                format!("enabled is false, line {line}")
            );
            assert_eq!(
                asset.properties["tls.setting.notInEffect"],
                format!("{unused}: line {line} switches TLS off")
            );
            assert!(!asset.properties.contains_key("protocol.noEncryption"));
            assert!(!asset.properties.contains_key(NAME), "{file}");
            assert!(found.not_understood.is_none(), "{file}");
            // Switched on, or left to something outside of the file, it gives
            // its policy.
            for on in ["true", "\"\"", "!Ref On"] {
                let text = text.replacen("false", on, 1);
                if file == "template.json" && on == "!Ref On" {
                    continue;
                }
                let found = scan(file, &text);
                assert!(!only(&found).properties.contains_key("tls.switchedOff"));
            }
        }
        // A resource that is not made at all is not there.
        let none = terraform.replacen("enabled = false", "count = 0", 1);
        assert!(scan("cdn.tf", &none).assets.is_empty());
    }

    const TEMPLATE: &str = "Resources:\n  Web:\n    Type: AWS::ElasticLoadBalancingV2::Listener\n    \
        Properties:\n      Protocol: HTTPS\n      SslPolicy: ELBSecurityPolicy-TLS-1-1-2017-01\n  \
        Old:\n    Type: AWS::ElasticLoadBalancing::LoadBalancer\n    Properties:\n      Policies:\n      \
        - PolicyName: tls\n        PolicyType: SSLNegotiationPolicyType\n        Attributes:\n        \
        - Name: Reference-Security-Policy\n          Value: ELBSecurityPolicy-2015-05\n  \
        Cdn:\n    Type: AWS::CloudFront::Distribution\n    Properties:\n      DistributionConfig:\n        \
        Enabled: true\n        ViewerCertificate:\n          MinimumProtocolVersion: TLSv1.2_2018\n";

    fn named(found: &crate::model::Found) -> Vec<(String, u32)> {
        let mut out: Vec<(String, u32)> = found
            .assets
            .iter()
            .filter_map(|a| {
                let line = a.occurrences.first()?.line?;
                Some((a.properties.get(NAME)?.clone(), line))
            })
            .collect();
        out.sort_by_key(|(_, line)| *line);
        out
    }

    #[test]
    fn a_template_in_yaml_or_json_gives_each_policy_at_its_line() {
        let found = scan("template.yaml", TEMPLATE);
        assert_eq!(
            named(&found),
            [
                ("ELBSecurityPolicy-TLS-1-1-2017-01".to_string(), 6),
                ("ELBSecurityPolicy-2015-05".to_string(), 15),
                ("TLSv1.2_2018".to_string(), 22),
            ]
        );
        let template = serde_json::json!({
            "Outputs": {"Web": {"Value": {"Ref": "Web"}}},
            "Resources": {
                "Cdn": {"Type": DISTRIBUTION, "Properties": {"DistributionConfig": {
                    "ViewerCertificate": {"MinimumProtocolVersion": "TLSv1.1_2016"}}}},
                "Own": {"Type": DISTRIBUTION, "Properties": {"DistributionConfig": {
                    "ViewerCertificate": {"CloudFrontDefaultCertificate": true}}}},
                "Off": {"Type": DISTRIBUTION, "Properties": {"DistributionConfig": {
                    "Enabled": false, "ViewerCertificate": {"MinimumProtocolVersion": "SSLv3"}}}},
                "Old": {"Type": LOAD_BALANCER, "Properties": {"Policies": [{"Attributes": [
                    {"Name": "Reference-Security-Policy", "Value": "ELBSecurityPolicy-2015-03"}]}]}},
                "One": {"Type": LISTENER_V2, "Properties": {"SslPolicy": "ELBSecurityPolicy-2016-08"}},
                "Two": {"Type": LISTENER_V2, "Properties": {"SslPolicy": "ELBSecurityPolicy-2016-08"}},
            }
        });
        let text = serde_json::to_string_pretty(&template).unwrap();
        let line = |after: &str, what: &str| -> u32 {
            let start = text.find(after).unwrap();
            let at = start + text[start..].find(what).unwrap();
            u32::try_from(text[..at].matches('\n').count()).unwrap() + 1
        };
        for name in ["stack.json", "stack.template"] {
            let found = scan(name, &text);
            assert_eq!(
                named(&found),
                [
                    (
                        "TLSv1.1_2016".to_string(),
                        line("\"Cdn\": {", "MinimumProtocolVersion")
                    ),
                    (
                        "TLSv1".to_string(),
                        line("\"Own\": {", "CloudFrontDefaultCertificate")
                    ),
                    (
                        "ELBSecurityPolicy-2015-03".to_string(),
                        line("\"Old\": {", "2015-03")
                    ),
                    (
                        "ELBSecurityPolicy-2016-08".to_string(),
                        line("\"One\": {", "SslPolicy")
                    ),
                    (
                        "ELBSecurityPolicy-2016-08".to_string(),
                        line("\"Two\": {", "SslPolicy")
                    ),
                ],
                "{name}"
            );
            assert!(!found.partly_read);
        }
        // Cut short, it is not read to its end.
        assert!(scan("stack.json", &text[..text.len() - 9]).partly_read);
    }

    #[test]
    fn a_policy_that_is_not_in_the_tables_is_said_and_no_other_text_is_repeated() {
        // On the page of 2015, no longer on that of today.
        let found = listener("ELBSecurityPolicy-TLS-1-0-2015-04");
        let gone = only(&found);
        assert_eq!(gone.properties[NAME], "ELBSecurityPolicy-TLS-1-0-2015-04");
        assert!(gone.properties[NOT_READ].contains("not in this tool"));
        assert!(gone.properties.contains_key("protocol.weakVersion"));
        assert_eq!(suites_of(gone), 0);
        let found = listener("ELBSecurityPolicy-TLS13-1-2-Res-PQ-2031-01");
        assert!(only(&found).properties[NOT_READ].contains("not in this tool"));
        assert!(!only(&found).properties.contains_key("protocol.weakVersion"));
        for name in [
            "ELBSecurityPolicy-FILLER",
            "FILLER",
            "${var.FILLER}",
            "ELBSecurityPolicy-",
            "ELBSecurityPolicy-2016-08-FILLER",
            "TLSv1.2_2021",
        ] {
            let found = listener(name);
            let unread = only(&found);
            assert!(!unread.properties.contains_key(NAME), "{name}");
            assert!(unread.properties.contains_key(NOT_READ), "{name}");
            assert!(!format!("{:?}", found.assets).contains("FILLER"), "{name}");
        }
        // A function gives the value: said as not read.
        for value in [
            "!Ref Policy",
            "\n        Ref: Policy",
            "\n        Fn::If: [a, b, c]",
        ] {
            let text = TEMPLATE.replace(" ELBSecurityPolicy-TLS-1-1-2017-01", &format!(" {value}"));
            let found = scan("template.yaml", &text);
            assert!(
                found
                    .assets
                    .iter()
                    .any(|a| a.properties.contains_key(NOT_READ)),
                "{value}"
            );
        }
        let json = r#"{"Resources":{"A":{"Type":"AWS::ElasticLoadBalancingV2::Listener","Properties":{"SslPolicy":{"Ref":"P"}}}}}"#;
        assert!(only(&scan("a.json", json))
            .properties
            .contains_key(NOT_READ));
    }

    #[test]
    fn what_only_looks_like_a_setting_gives_nothing() {
        for (name, text) in [
            (
                "main.tf",
                "module \"a\" {\n  ssl_policy = \"ELBSecurityPolicy-2016-08\"\n}\n",
            ),
            (
                "main.tf",
                "resource \"aws_lb_listener\" \"a\" {\n  # ssl_policy = \"ELBSecurityPolicy-2016-08\"\n}\n",
            ),
            (
                "cdn.tf",
                "resource \"aws_cloudfront_distribution\" \"a\" {\n  origin {\n    \
                 minimum_protocol_version = \"SSLv3\"\n  }\n}\n",
            ),
            (
                "types.json",
                r#"{"types":["AWS::CloudFront::Distribution"],"SslPolicy":"ELBSecurityPolicy-2016-08"}"#,
            ),
            (
                "stack.json",
                r#"{"Resources":{"A":{"Type":"AWS::S3::Bucket","Properties":{"SslPolicy":"ELBSecurityPolicy-2016-08"}},"B":{"Type":"AWS::CloudFront::Distribution"}}}"#,
            ),
            (
                "other.yaml",
                "Resources:\n  A:\n    Type: AWS::S3::Bucket\n    Properties:\n      \
                 SslPolicy: ELBSecurityPolicy-2016-08\n  B:\n    Type: AWS::CloudFront::Distribution\n",
            ),
        ] {
            let found = scan(name, text);
            assert!(found.assets.is_empty(), "{name}: {:?}", found.assets);
        }
    }

    #[test]
    fn an_annotation_of_kubernetes_names_the_policy() {
        let found = scan(
            "ingress.yaml",
            "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  annotations:\n    \
             alb.ingress.kubernetes.io/ssl-policy: ELBSecurityPolicy-FS-2018-06\n",
        );
        assert_eq!(
            named(&found),
            [("ELBSecurityPolicy-FS-2018-06".to_string(), 5)]
        );
        let found = scan(
            "service.yaml",
            "apiVersion: v1\nkind: Service\nmetadata:\n  annotations:\n    \
             service.beta.kubernetes.io/aws-load-balancer-ssl-negotiation-policy: ELBSecurityPolicy-2015-02\n",
        );
        assert!(at(&found, 5, Family::Dh));
    }

    #[test]
    fn a_template_of_many_resources_is_read_to_a_limit_that_is_said() {
        let of = |count: usize, policy: &str| {
            let mut resources = serde_json::Map::new();
            for i in 0..count {
                let properties = serde_json::json!({ "SslPolicy": policy });
                let listener = serde_json::json!({"Type": LISTENER_V2, "Properties": properties});
                resources.insert(format!("L{i}"), listener);
            }
            let template = serde_json::json!({ "Resources": resources });
            scan(
                "stack.json",
                &serde_json::to_string_pretty(&template).unwrap(),
            )
        };
        let found = of(100, "ELBSecurityPolicy-2016-08");
        assert_eq!((named(&found).len(), found.partly_read), (100, false));
        let found = of(MOST_RESOURCES + 1, "ELBSecurityPolicy-2031-01");
        assert_eq!(
            (named(&found).len(), found.partly_read),
            (MOST_RESOURCES, true)
        );
    }
}
