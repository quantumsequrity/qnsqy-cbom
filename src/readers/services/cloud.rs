//! Explicit cloud resource policy. No template expansion or remote lookups.
use super::aws::{self, For, Kms};
use super::{
    fields, lines, off, only_what_is_left_to_the_default, say_what_is_whole, suites, text, tls,
    trim, versions, Ctx, FileView, Found, Result, Setting, DEFAULT,
};
use crate::model::{AlgorithmSpec, Curve, Family, ProtocolType};
use crate::readers::keylists::{self, Planned};
use std::collections::BTreeMap;

fn request(
    product: &'static str,
    n: u32,
    algo: &str,
    size: Option<&str>,
    rel: &str,
    out: &mut Found,
) {
    let mut s = Setting::new(product, ProtocolType::Other, n);
    // A curve is given by its name (Terraform) or its size (cert-manager).
    let bits = size
        .and_then(|v| v.strip_prefix('P').unwrap_or(v).parse::<u32>().ok())
        .filter(|b| *b > 0);
    let curve = match bits {
        Some(224) => Some(Curve::P224),
        Some(256) => Some(Curve::P256),
        Some(384) => Some(Curve::P384),
        Some(521) => Some(Curve::P521),
        _ => None,
    };
    let spec = match algo {
        "RSA" => Some(AlgorithmSpec::new(Family::Rsa).maybe_bits(bits)),
        "ECDSA" => Some(match curve {
            Some(curve) => AlgorithmSpec::new(Family::Ecdsa).on(curve),
            None => AlgorithmSpec::new(Family::Ecdsa).maybe_bits(bits),
        }),
        "Ed25519" | "ED25519" => Some(AlgorithmSpec::new(Family::EdDsa).on(Curve::Ed25519)),
        _ => None,
    };
    if let Some(spec) = spec {
        if bits.is_none() && matches!(algo, "RSA" | "ECDSA") {
            if size.is_some() {
                s.unknown("key.size.notRecognised");
            } else {
                s.note("key.size", DEFAULT);
            }
        }
        s.algorithm(n, "algorithm", spec);
    } else {
        s.unknown("key.algorithm.notRecognised");
    }
    s.emit(rel, out);
}

fn document(data: &str, offset: u32, rel: &str, out: &mut Found) {
    let template = data.contains("AWS::");
    if !template && !data.contains("kind:") {
        return;
    }
    super::kubernetes::read(data, offset, rel, out);
    let rows = fields(data, true, out);
    say_what_is_whole(&rows, out);
    if template {
        aws::yaml(&rows, offset, rel, out);
    }
    let get = |name: &str| rows.iter().find(|(_, k, _)| k == name).map(|r| r.2);
    let Some(kind) = get("kind") else {
        return;
    };
    let api = get("apiversion").unwrap_or_default();
    if kind == "Certificate" && api.starts_with("cert-manager.io/") {
        if let Some((n, _, a)) = rows
            .iter()
            .find(|(_, k, _)| k == "spec.privatekey.algorithm")
        {
            request(
                "cert-manager key request",
                offset + n,
                a,
                get("spec.privatekey.size"),
                rel,
                out,
            );
        } else if let Some((n, _, _)) = rows.iter().find(|(_, k, _)| k == "spec.privatekey.size") {
            let mut s = Setting::new("cert-manager key request", ProtocolType::Other, offset + n);
            s.note("key.algorithm", DEFAULT);
            s.unknown("key.size.notRecognised");
            s.emit(rel, out);
        }
        return;
    }
    let prefix = match kind {
        "ConfigMap" if api == "v1" => "data.",
        "Ingress" if api.starts_with("networking.k8s.io/") || api.starts_with("extensions/") => {
            "metadata.annotations."
        }
        "Service" if api == "v1" => "metadata.annotations.",
        _ => return,
    };
    for (n, k, v) in rows {
        let Some(key) = k.strip_prefix(prefix) else {
            continue;
        };
        // The load balancer of AWS that stands before it, by the pages of the
        // AWS Load Balancer Controller on annotations.
        let balancer = match (kind, key) {
            ("Ingress", "alb.ingress.kubernetes.io/ssl-policy") => {
                Some(("Kubernetes ingress", For::Listener))
            }
            ("Service", "service.beta.kubernetes.io/aws-load-balancer-ssl-negotiation-policy") => {
                Some(("Kubernetes service", For::Balancer))
            }
            _ => None,
        };
        if let Some((product, what)) = balancer {
            let mut s = tls(product, offset + n);
            aws::policy(&mut s, offset + n, v, what);
            s.emit(rel, out);
            continue;
        }
        if kind == "Service" {
            continue;
        }
        let field = key
            .strip_prefix("nginx.ingress.kubernetes.io/")
            .or_else(|| key.strip_prefix("nginx.org/"))
            .unwrap_or(key);
        // The connection to the server behind it has settings of its own.
        if kind == "Ingress" && matches!(field, "proxy-ssl-protocols" | "proxy-ssl-ciphers") {
            out.partly_read = true;
            continue;
        }
        // The versions are set in the ConfigMap alone: no controller has an
        // annotation for them.
        if field != "ssl-ciphers" && !(field == "ssl-protocols" && kind == "ConfigMap") {
            continue;
        }
        let mut s = tls("Kubernetes ingress", offset + n);
        if field == "ssl-protocols" {
            // The value goes into `ssl_protocols` of nginx as it is. nginx
            // knows the names of versions and no signs, and refuses the rest
            // (`ngx_http_ssl_protocols` in `ngx_http_ssl_module.c`).
            let signed = |word: &&str| word.starts_with(['-', '!', '+']);
            let (signs, names): (Vec<&str>, Vec<&str>) =
                v.split_ascii_whitespace().partition(signed);
            versions(&mut s, &names.join(" "));
            if !signs.is_empty() {
                s.unknown("tls.versions.notRecognised");
            }
        } else {
            suites(&mut s, offset + n, v);
        }
        s.emit(rel, out);
    }
}

/// The plain settings that stand directly in a block, by name, each with its
/// line.
type Settings<'a> = BTreeMap<&'a str, (u32, &'a str)>;

/// Where a file in the language of Terraform is being read. Only the braces
/// outside texts, comments and here-documents open and close a block.
#[derive(Default)]
struct Blocks<'a> {
    depth: usize,
    /// Inside a comment between `/*` and `*/`
    comment: bool,
    /// The word that ends a here-document
    here: Option<&'a str>,
    /// The kind of the resource whose block is open
    resource: Option<&'a str>,
    /// The line on which it opened
    at: u32,
    /// The name of the block that is open directly in it
    block: Option<&'a str>,
    settings: Settings<'a>,
    /// What the blocks `policy_attribute` of the resource set: the line, the
    /// name and the value
    attributes: Vec<(u32, &'a str, &'a str)>,
    /// The words of the list `key_opts`, and whether it is still open
    uses: Vec<&'a str>,
    in_uses: bool,
}

/// The most words of a list `key_opts` that are kept. Azure has six.
const MAX_USES: usize = 16;

impl<'a> Blocks<'a> {
    /// A piece of a line between braces: a setting of the open block.
    fn piece(&mut self, line: u32, piece: &'a str) {
        if self.in_uses {
            self.uses_in(piece);
            return;
        }
        let Some((key, value)) = piece.split_once('=') else {
            return;
        };
        let key = key.trim();
        if self.depth == 1 && key == "key_opts" {
            self.uses.clear();
            self.in_uses = value.trim_start().starts_with('[');
            self.uses_in(value);
            return;
        }
        let wanted = match (self.depth, self.block) {
            (1, _) => matches!(
                key,
                "count"
                    | "enabled"
                    | "algorithm"
                    | "rsa_bits"
                    | "ecdsa_curve"
                    | "ssl_policy"
                    | "policy_type_name"
                    | "customer_master_key_spec"
                    | "key_spec"
                    | "key_usage"
                    | "is_enabled"
                    | "enable_key_rotation"
                    | "purpose"
                    | "rotation_period"
                    | "key_type"
                    | "key_size"
                    | "curve"
            ),
            (2, Some("version_template")) => matches!(key, "algorithm" | "protection_level"),
            (2, Some("viewer_certificate")) => matches!(
                key,
                "minimum_protocol_version" | "cloudfront_default_certificate"
            ),
            (2, Some("policy_attribute")) => matches!(key, "name" | "value"),
            _ => false,
        };
        if wanted {
            self.settings.insert(key, (line, trim(value)));
        }
    }

    /// The words of a part of the list `key_opts`, up to its end.
    fn uses_in(&mut self, piece: &'a str) {
        let (words, end) = piece
            .split_once(']')
            .map_or((piece, false), |(words, _)| (words, true));
        for word in words.split(['[', ',']).map(trim) {
            if !word.is_empty() && self.uses.len() < MAX_USES {
                self.uses.push(word);
            }
        }
        self.in_uses &= !end;
    }

    /// A block directly in a resource ends.
    fn end_of_block(&mut self) {
        if self.block.take() == Some("policy_attribute") {
            let name = self.settings.remove("name");
            let value = self.settings.remove("value");
            let (Some((line, name)), Some(value)) = (name, value) else {
                return;
            };
            if name == "Reference-Security-Policy" {
                self.settings.insert("reference_policy", value);
            } else if self.attributes.len() < 1_000 {
                self.attributes.push((line, name, value.1));
            }
        }
    }

    /// Read one line. `false` for a brace that closes nothing.
    fn line(&mut self, n: u32, raw: &'a str, rel: &str, out: &mut Found) -> bool {
        if let Some(end) = self.here {
            if raw == end {
                self.here = None;
            }
            return true;
        }
        let mut start = 0;
        let mut quoted = false;
        let mut signs = raw.char_indices().peekable();
        while let Some((i, sign)) = signs.next() {
            let next = signs.peek().map(|(_, c)| *c);
            if self.comment {
                if sign == '*' && next == Some('/') {
                    signs.next();
                    self.comment = false;
                    start = i + 2;
                }
                continue;
            }
            let before = raw.get(start..i).unwrap_or_default();
            match (sign, next) {
                ('\\', _) if quoted => {
                    signs.next();
                }
                ('"', _) => quoted = !quoted,
                _ if quoted => {}
                ('#', _) | ('/', Some('/')) => {
                    self.piece(n, before);
                    return true;
                }
                ('/', Some('*')) => {
                    signs.next();
                    self.piece(n, before);
                    self.comment = true;
                }
                ('<', Some('<')) => {
                    let word = raw.get(i + 2..).unwrap_or_default().trim_start_matches('-');
                    let name = |c: char| c.is_alphanumeric() || matches!(c, '_' | '-');
                    if !word.is_empty() && word.chars().all(name) {
                        self.here = Some(word);
                        return true;
                    }
                }
                ('{', _) => {
                    if self.depth == 0 {
                        let mut words = before.split_ascii_whitespace();
                        self.settings.clear();
                        self.attributes.clear();
                        self.uses.clear();
                        self.in_uses = false;
                        self.at = n;
                        self.resource = match words.next() {
                            Some("resource") => words.next().map(trim),
                            _ => None,
                        };
                    } else if self.depth == 1 {
                        self.block = before.split_ascii_whitespace().next();
                    }
                    self.depth += 1;
                    start = i + 1;
                }
                ('}', _) => {
                    self.piece(n, before);
                    start = i + 1;
                    match self.depth.checked_sub(1) {
                        Some(depth) => self.depth = depth,
                        None => return false,
                    }
                    if self.depth == 1 {
                        self.end_of_block();
                    }
                    if self.depth == 0 {
                        if let Some(kind) = self.resource.take() {
                            if kind == "aws_load_balancer_policy" {
                                own_policy(&self.settings, &self.attributes, rel, out);
                            }
                            let own = (self.at, self.uses.as_slice());
                            resource(kind, own, &self.settings, rel, out);
                        }
                    }
                }
                _ => {}
            }
        }
        if !self.comment {
            self.piece(n, raw.get(start..).unwrap_or_default());
        }
        true
    }
}

const TERRAFORM: &str = "Terraform";

fn terraform(data: &str, rel: &str, out: &mut Found) {
    let mut blocks = Blocks::default();
    let whole = lines(data).all(|(n, line)| blocks.line(n, line, rel, out));
    out.partly_read |= !whole || blocks.depth != 0 || blocks.comment || blocks.here.is_some();
}

/// A policy of a Classic Load Balancer that the file writes itself: each
/// version and each cipher suite is an attribute with the value `true` (the
/// provider's page on `aws_load_balancer_policy`). One that names a policy of
/// AWS is read with it.
fn own_policy(
    settings: &Settings<'_>,
    attributes: &[(u32, &str, &str)],
    rel: &str,
    out: &mut Found,
) {
    let Some(&(line, kind)) = settings.get("policy_type_name") else {
        return;
    };
    let absent = settings.get("count").is_some_and(|(_, v)| *v == "0");
    if kind != "SSLNegotiationPolicyType" || settings.contains_key("reference_policy") || absent {
        return;
    }
    let is = |value: &str, word: &str| value.eq_ignore_ascii_case(word);
    let on: Vec<(u32, &str)> = attributes
        .iter()
        .filter(|(_, _, value)| is(value, "true"))
        .map(|(line, name, _)| (*line, *name))
        .collect();
    let mut s = tls(
        "Terraform listener",
        on.first().map_or(line, |(line, _)| *line),
    );
    let given: Vec<&str> = on
        .iter()
        .filter_map(|(_, name)| name.strip_prefix("Protocol-"))
        .collect();
    if !given.is_empty() {
        versions(&mut s, &given.join(" "));
    }
    for (line, name) in &on {
        if !name.starts_with("Protocol-") && *name != "Server-Defined-Cipher-Order" {
            suites(&mut s, *line, name);
        }
    }
    // A value from a variable, or attributes that something else makes.
    let open = |(_, _, value): &(u32, &str, &str)| !is(value, "true") && !is(value, "false");
    if attributes.is_empty() || attributes.iter().any(open) {
        s.unknown("terraform.sslPolicy.notRecognised");
    }
    s.emit(rel, out);
}

/// A resource of Terraform, with the line on which it opens and the words of
/// its list `key_opts`.
fn resource(
    kind: &str,
    (at, uses): (u32, &[&str]),
    settings: &Settings<'_>,
    rel: &str,
    out: &mut Found,
) {
    let get = |key: &str| settings.get(key).copied();
    let is_off = get("enabled").is_some_and(|(_, v)| off(v));
    if get("count").is_some_and(|(_, v)| v == "0")
        || is_off && kind != "aws_cloudfront_distribution"
    {
        return;
    }
    match kind {
        "tls_private_key" => {
            if let Some((line, algorithm)) = get("algorithm") {
                let size = match algorithm {
                    "RSA" => get("rsa_bits"),
                    "ECDSA" => get("ecdsa_curve"),
                    _ => None,
                };
                request(
                    "Terraform key request",
                    line,
                    algorithm,
                    size.map(|(_, v)| v),
                    rel,
                    out,
                );
            }
        }
        "aws_lb_listener" | "aws_alb_listener" | "aws_elb" | "aws_load_balancer_policy" => {
            let (setting, what) = match kind {
                "aws_load_balancer_policy" => ("reference_policy", For::Classic),
                "aws_elb" => ("ssl_policy", For::Classic),
                _ => ("ssl_policy", For::Listener),
            };
            if let Some((line, name)) = get(setting) {
                let mut s = tls("Terraform listener", line);
                aws::policy(&mut s, line, name, what);
                s.emit(rel, out);
            }
        }
        "aws_cloudfront_distribution" => aws::distribution(
            "Terraform distribution of CloudFront",
            get("enabled"),
            get("minimum_protocol_version"),
            get("cloudfront_default_certificate"),
            rel,
            out,
        ),
        "aws_kms_key" | "aws_kms_external_key" => Kms {
            line: at,
            spec: get("customer_master_key_spec").or_else(|| get("key_spec")),
            usage: get("key_usage"),
            enabled: get("is_enabled"),
            rotated: get("enable_key_rotation"),
        }
        .emit(TERRAFORM, rel, out),
        "google_kms_crypto_key" => {
            // "Default value is "ENCRYPT_DECRYPT"" (the page of the provider),
            // and a key for that is one of `GOOGLE_SYMMETRIC_ENCRYPTION` where
            // no template says another (`CryptoKeyVersionTemplate`). For any
            // other purpose the algorithm has to be written.
            let written = get("algorithm");
            // An algorithm that only signs says so in its name.
            let default = match written {
                Some((_, name)) if name.contains("_SIGN_") => "ASYMMETRIC_SIGN",
                Some((_, name)) if name.starts_with("HMAC_") => "MAC",
                _ => "ENCRYPT_DECRYPT",
            };
            let purpose = get("purpose").map_or(default, |(_, purpose)| purpose);
            Planned {
                provider: "Google Cloud KMS",
                source: TERRAFORM,
                line: written.map_or(at, |(line, _)| line),
                kind: written.map(|(_, name)| name).or_else(|| {
                    (purpose == "ENCRYPT_DECRYPT").then_some("GOOGLE_SYMMETRIC_ENCRYPTION")
                }),
                spec: None,
                uses: vec![purpose],
                hardware: match get("protection_level") {
                    Some((_, "HSM" | "HSM_SINGLE_TENANT")) => Some(true),
                    Some((_, "SOFTWARE")) => Some(false),
                    _ => None,
                },
                rotated: get("rotation_period").is_some(),
                switched_off: false,
            }
            .emit(rel, out);
        }
        "azurerm_key_vault_key" => {
            let kind = get("key_type");
            let written = kind.map_or("", |(_, name)| name);
            let bits = get("key_size").and_then(|(_, size)| size.parse::<u32>().ok());
            Planned {
                provider: "Azure Key Vault",
                source: TERRAFORM,
                line: kind.map_or(at, |(line, _)| line),
                kind: None,
                spec: match written {
                    "RSA" | "RSA-HSM" => Some(
                        AlgorithmSpec::new(Family::Rsa).maybe_bits(bits.filter(|bits| *bits > 0)),
                    ),
                    // "The API will default to `P-256` if nothing is
                    // specified" (the page of the provider).
                    "EC" | "EC-HSM" => Some(keylists::on_curve(
                        get("curve").map_or("P-256", |(_, name)| name),
                    )),
                    _ => None,
                },
                uses: uses.to_vec(),
                hardware: match written {
                    "RSA-HSM" | "EC-HSM" => Some(true),
                    "RSA" | "EC" => Some(false),
                    _ => None,
                },
                rotated: false,
                switched_off: false,
            }
            .emit(rel, out);
        }
        // The name of a policy that the project makes itself.
        "google_compute_target_https_proxy" | "google_compute_ssl_policy" => {
            if let Some((line, _)) = get("ssl_policy") {
                let mut s = tls("Terraform listener", line);
                // The policy sets both, whatever is in it.
                s.leave_out("tls.versions");
                s.leave_out("tls.cipherList");
                s.unknown("terraform.sslPolicy.notRecognised");
                s.emit(rel, out);
            }
        }
        _ => {}
    }
}

pub(crate) fn read(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    let before = out.assets.len();
    read_settings(view, cx, out)?;
    only_what_is_left_to_the_default(out, before);
    Ok(())
}

fn read_settings(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    let [balancer, cdn, kms] = aws::IN_A_TEMPLATE;
    let words: &[&str] = match view.ext() {
        "tf" => &[
            "tls_private_key",
            "ssl_policy",
            "aws_load_balancer_policy",
            "aws_cloudfront_distribution",
            "aws_kms_key",
            "aws_kms_external_key",
            "google_kms_crypto_key",
            "azurerm_key_vault_key",
        ],
        "yml" | "yaml" => &[
            "cert-manager.io/",
            "ssl-protocols",
            "ssl-ciphers",
            "kubernetes.io/ssl-policy",
            "ssl-negotiation-policy",
            "encryptionconfig",
            balancer,
            cdn,
            kms,
        ],
        "json" | "template" => &[balancer, cdn, kms],
        _ => return Ok(()),
    };
    let hcl = view.ext() == "tf";
    let json = view.ext() == "json";
    let rel = view.rel().to_string();
    let Some(data) = text(view, cx, words, out)? else {
        return Ok(());
    };
    if hcl {
        terraform(data, &rel, out);
    } else if data.contains("AWS::") && data.trim_start().starts_with('{') {
        aws::json(data, &rel, out);
    } else if !json {
        let mut start = 0;
        let mut end = 0;
        let mut offset = 0;
        for (i, line) in data.split_inclusive('\n').enumerate() {
            end += line.len();
            if line.trim_end() == "---" {
                if let Some(doc) = data.get(start..end - line.len()) {
                    document(doc, offset, &rel, out);
                }
                offset = u32::try_from(i + 1).unwrap_or(u32::MAX);
                start = end;
            }
        }
        if let Some(doc) = data.get(start..) {
            document(doc, offset, &rel, out);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn resource_lookalikes_and_zero_count_are_not_active() {
        for (name,text) in [
            ("other.yml","apiVersion: v1\nkind: Secret\ndata:\n  ssl-protocols: SSLv3\n"),
            ("other.tf","variable \"FILLER\" {\n ssl_policy = \"FILLER\"\n}"),
            ("main.tf","resource \"tls_private_key\" \"FILLER\" {\n algorithm=\"RSA\"\n count=0\n}"),
            ("other.yaml","apiVersion: example.org/v1\nkind: Certificate\nspec:\n  privateKey:\n    algorithm: RSA"),
        ]{assert!(scan(name,text).assets.is_empty(),"{name}");}
    }
    use crate::model::Family;
    use crate::readers::network::{at, scan};

    /// ingress-nginx writes the value into `ssl_protocols` of nginx, which
    /// knows no signs and no `ALL`.
    #[test]
    fn versions_with_a_sign_are_not_known_to_nginx_and_its_ingress() {
        for (value, versions, known) in [
            ("TLSv1.2 TLSv1.3", Some("TLS 1.2, TLS 1.3"), true),
            ("TLSv1.2 -SSLv3", Some("TLS 1.2"), false),
            ("-SSLv3 -TLSv1", None, false),
            ("ALL -SSLv3 -TLSv1", None, false),
            ("+TLSv1.2", None, false),
            ("!SSLv3", None, false),
        ] {
            let map = |key: &str| {
                format!(
                    "apiVersion: v1\nkind: ConfigMap\ndata:\n  {key}ssl-protocols: \"{value}\"\n"
                )
            };
            let found = scan("ingress.yaml", &map(""));
            assert_eq!(found.assets.len(), 1, "{value}");
            let of = |name: &str| found.assets[0].properties.get(name).map(String::as_str);
            assert_eq!(of("tls.versions"), versions, "{value}");
            assert_eq!(of("tls.versions.notRecognised").is_none(), known, "{value}");
            assert!(
                scan("ingress.yaml", &map("# ")).assets.is_empty(),
                "{value}"
            );
        }
    }

    #[test]
    fn separate_yaml_documents_have_scoped_ingress_and_certificate_settings() {
        let found=scan("ingress.yaml","apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: FILLER\ndata:\n  ssl-protocols: \"TLSv1 TLSv1.2\"\n  ssl-ciphers: \"DES-CBC3-SHA\"\n---\napiVersion: cert-manager.io/v1\nkind: Certificate\nspec:\n  secretName: FILLER\n  privateKey:\n    algorithm: RSA\n    size: 2048\n");
        assert!(at(&found, 7, Family::TripleDes));
        assert!(at(&found, 14, Family::Rsa));
        assert!(found.assets.iter().any(|a| a.name == "RSA-2048"));
        assert!(found.assets.iter().any(|a| a
            .properties
            .get("tls.product")
            .is_some_and(|v| v == "Kubernetes ingress")));
    }

    #[test]
    fn the_versions_of_an_ingress_are_those_that_nginx_takes() {
        let entry = |value: &str| {
            let text =
                format!("apiVersion: v1\nkind: ConfigMap\ndata:\n  ssl-protocols: {value}\n");
            let found = scan("map.yaml", &text);
            assert_eq!(found.assets.len(), 1, "{text}");
            let asset = &found.assets[0];
            assert_eq!(asset.occurrences[0].line, Some(4), "{text}");
            let get = |name: &str| asset.properties.get(name).cloned().unwrap_or_default();
            (
                get("tls.versions"),
                get("protocol.weakVersion"),
                asset.properties.contains_key("tls.versions.notRecognised"),
            )
        };
        let is = |versions: &str, weak: &str, open| (versions.to_string(), weak.to_string(), open);
        // `ngx_conf_set_bitmask_slot` compares without the case, and only warns
        // of a word that stands twice.
        for value in ["\"TLSv1.1 TLSv1.2\"", "'tlsv1.1 TLSV1.2 TLSv1.2'"] {
            let wanted = is("TLS 1.1, TLS 1.2", "TLS 1.1 is enabled", false);
            assert_eq!(entry(value), wanted, "{value}");
        }
        // It knows no `ALL`: the file is refused, and nothing is guessed.
        for value in ["\"ALL -SSLv3 -TLSv1\"", "all", "\"-ALL\""] {
            assert_eq!(entry(value), is("", "", true), "{value}");
        }
        // Commented out
        let text = "apiVersion: v1\nkind: ConfigMap\ndata:\n  # ssl-protocols: TLSv1\n  a: b\n";
        assert!(scan("map.yaml", text).assets.is_empty());
    }

    #[test]
    fn an_annotation_that_no_controller_has_sets_no_version() {
        let text = |name: &str, value: &str| {
            format!("apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  annotations:\n    nginx.ingress.kubernetes.io/ssl-ciphers: DES-CBC3-SHA\n    nginx.ingress.kubernetes.io/{name}: {value}\n")
        };
        for (name, value, partly) in [
            ("ssl-protocols", "TLSv1", false),
            // For the server behind it: not read, and said
            ("proxy-ssl-protocols", "TLSv1", true),
            ("proxy-ssl-ciphers", "RC4-SHA", true),
        ] {
            let found = scan("ingress.yaml", &text(name, value));
            assert!(at(&found, 5, Family::TripleDes), "{name}");
            let weak = |a: &crate::model::Asset| a.properties.contains_key("protocol.weakVersion");
            assert!(!found.assets.iter().any(weak), "{name}");
            assert!(!format!("{:?}", found.assets).contains("RC4"), "{name}");
            assert_eq!(found.partly_read, partly, "{name}");
        }
    }

    #[test]
    fn a_text_in_a_config_map_is_a_value_and_what_it_shows_is_none() {
        let text = "apiVersion: v1\nkind: ConfigMap\ndata:\n  ssl-ciphers: >-\n    AES128-GCM-SHA256:\n    DES-CBC3-SHA\n  values.yaml: |\n    ssl-ciphers: RC4-SHA\n  ssl-protocols: |-\n    TLSv1.2\n";
        for text in [
            text.to_string(),
            // The template of a chart is no YAML.
            format!("{{{{- if .Values.filler }}}}\n{text}{{{{- end }}}}\n"),
        ] {
            let found = scan("map.yaml", &text);
            let versions = found.assets.iter().filter_map(|a| {
                let versions = a.properties.get("tls.versions")?;
                (versions != crate::readers::network::DEFAULT).then_some(versions.as_str())
            });
            assert_eq!(versions.collect::<Vec<_>>(), ["TLS 1.2"], "{text}");
            let first = if text.starts_with('{') { 6 } else { 5 };
            assert!(at(&found, first, Family::TripleDes), "{text}");
            assert!(!format!("{:?}", found.assets).contains("RC4"), "{text}");
            assert!(!found.partly_read, "{text}");
        }
    }

    /// What is said of the keys of a file: the name, the line, and the
    /// properties that a test asks for.
    fn keys(file: &str, text: &str) -> Vec<(String, u32)> {
        let mut keys: Vec<(String, u32)> = scan(file, text)
            .assets
            .iter()
            .filter(|a| a.properties.contains_key("key.provider"))
            .map(|a| (a.name.clone(), a.occurrences[0].line.unwrap()))
            .collect();
        keys.sort();
        keys
    }

    #[test]
    fn a_key_of_aws_kms_in_terraform_has_the_algorithm_of_its_spec() {
        // Every value that the page of the provider lists.
        for (spec, name) in [
            ("SYMMETRIC_DEFAULT", "AES-256-GCM"),
            ("RSA_2048", "RSA-2048"),
            ("RSA_3072", "RSA-3072"),
            ("RSA_4096", "RSA-4096"),
            ("HMAC_224", "HMAC-SHA-224"),
            ("HMAC_256", "HMAC-SHA-256"),
            ("HMAC_384", "HMAC-SHA-384"),
            ("HMAC_512", "HMAC-SHA-512"),
            ("ECC_NIST_P256", "ECDSA-P-256"),
            ("ECC_NIST_P384", "ECDSA-P-384"),
            ("ECC_NIST_P521", "ECDSA-P-521"),
            ("ECC_SECG_P256K1", "ECDSA-secp256k1"),
            ("ECC_NIST_EDWARDS25519", "Ed25519"),
            ("ML_DSA_44", "ML-DSA-44"),
            ("ML_DSA_65", "ML-DSA-65"),
            ("ML_DSA_87", "ML-DSA-87"),
            ("SM2", "SM2"),
        ] {
            for (kind, setting) in [
                ("aws_kms_key", "customer_master_key_spec"),
                ("aws_kms_external_key", "key_spec"),
            ] {
                let text = format!(
                    "resource \"{kind}\" \"k\" {{\n  description = \"x\"\n  {setting} = \"{spec}\"\n  \
                     key_usage = \"SIGN_VERIFY\"\n}}\n"
                );
                assert_eq!(
                    keys("main.tf", &text),
                    [(format!("AWS KMS key ({name})"), 3)],
                    "{spec}"
                );
            }
        }
    }

    #[test]
    fn a_key_of_a_service_that_a_file_describes_says_what_the_file_says() {
        let text = "resource \"aws_kms_key\" \"plain\" {\n  enable_key_rotation = true\n}\n\
            resource \"aws_kms_key\" \"off\" {\n  is_enabled = false\n  \
            customer_master_key_spec = \"RSA_2048\"\n  key_usage = \"ENCRYPT_DECRYPT\"\n}\n\
            resource \"aws_kms_key\" \"open\" {\n  customer_master_key_spec = var.spec\n}\n\
            resource \"aws_kms_key\" \"none\" {\n  count = 0\n  \
            customer_master_key_spec = \"RSA_4096\"\n}\n";
        let found = scan("main.tf", text);
        let key = |line: u32| {
            found
                .assets
                .iter()
                .find(|a| {
                    a.properties.contains_key("key.provider") && a.occurrences[0].line == Some(line)
                })
                .unwrap()
        };
        assert_eq!(keys("main.tf", text).len(), 3);
        // The default of the service, where nothing is written.
        assert_eq!(key(1).name, "AWS KMS key (AES-256-GCM)");
        assert_eq!(key(1).properties["key.rotation"], "configured");
        assert_eq!(key(6).name, "AWS KMS key (RSA-2048)");
        assert_eq!(key(6).properties["key.usedForConfidentiality"], "true");
        assert_eq!(key(6).properties["key.source"], "Terraform");
        assert_eq!(crate::plan::evidence(key(6)), "configured");
        // A name of the file itself is not repeated, and is said to be open.
        assert_eq!(key(10).name, "AWS KMS key");
        assert!(key(10).properties["key.algorithm.notRecognised"].contains("settings"));
        assert!(!format!("{:?}", found.assets).contains("var.spec"));
    }

    /// The name of the only key of a file, and whether it may keep a secret.
    fn use_of(path: &str, text: &str) -> (String, Option<String>) {
        let found = scan(path, text);
        let mut keys = found
            .assets
            .iter()
            .filter(|a| a.properties.contains_key("key.provider"));
        let key = keys.next().unwrap();
        assert!(keys.next().is_none(), "{text}");
        let secrecy = key.properties.get("key.usedForConfidentiality").cloned();
        (key.name.clone(), secrecy)
    }

    #[test]
    fn a_key_that_cannot_encrypt_does_not_get_the_default_usage() {
        for (spec, usage, name, secrecy) in [
            ("SYMMETRIC_DEFAULT", "", " (AES-256-GCM)", Some("true")),
            ("RSA_2048", "", " (RSA-2048)", Some("true")),
            ("SM2", "", " (SM2)", Some("true")),
            ("ECC_NIST_P256", "", " (EC-P-256)", None),
            ("ECC_SECG_P256K1", "", " (EC-secp256k1)", None),
            ("ECC_NIST_EDWARDS25519", "", " (Ed25519)", None),
            ("HMAC_256", "", " (HMAC-SHA-256)", None),
            ("ML_DSA_65", "", " (ML-DSA-65)", None),
            (
                "ECC_NIST_P256",
                "SIGN_VERIFY",
                " (ECDSA-P-256)",
                Some("false"),
            ),
            (
                "ECC_NIST_P256",
                "KEY_AGREEMENT",
                " (ECDH-P-256)",
                Some("true"),
            ),
            (
                "HMAC_256",
                "GENERATE_VERIFY_MAC",
                " (HMAC-SHA-256)",
                Some("false"),
            ),
            ("RSA_2048", "SIGN_VERIFY", " (RSA-2048)", Some("false")),
        ] {
            let expected = (format!("AWS KMS key{name}"), secrecy.map(str::to_string));
            let set = |form: &dyn Fn(&str) -> String| match usage {
                "" => String::new(),
                _ => form(usage),
            };
            let terraform = format!(
                "resource \"aws_kms_key\" \"k\" {{\n  customer_master_key_spec = \"{spec}\"\n{}}}\n",
                set(&|usage| format!("  key_usage = \"{usage}\"\n"))
            );
            let yaml = format!(
                "Resources:\n  K:\n    Type: AWS::KMS::Key\n    Properties:\n      KeySpec: {spec}\n{}",
                set(&|usage| format!("      KeyUsage: {usage}\n"))
            );
            let json = format!(
                "{{\"Resources\": {{\"K\": {{\"Type\": \"AWS::KMS::Key\", \"Properties\": \
                 {{{}\"KeySpec\": \"{spec}\"}}}}}}}}",
                set(&|usage| format!("\"KeyUsage\": \"{usage}\", "))
            );
            assert_eq!(use_of("main.tf", &terraform), expected);
            assert_eq!(use_of("t.yaml", &yaml), expected);
            assert_eq!(use_of("t.json", &json), expected);
        }
        // The file leaves the kind open: so is the use.
        let open = "resource \"aws_kms_key\" \"k\" {\n  customer_master_key_spec = var.spec\n}\n";
        assert_eq!(use_of("main.tf", open), ("AWS KMS key".to_string(), None));
        // A usage that is commented out is none.
        let out =
            "resource \"aws_kms_key\" \"k\" {\n  customer_master_key_spec = \"ECC_NIST_P256\"\n  \
            # key_usage = \"KEY_AGREEMENT\"\n}\n";
        assert_eq!(
            use_of("main.tf", out),
            ("AWS KMS key (EC-P-256)".to_string(), None)
        );
    }

    #[test]
    fn a_key_of_google_that_only_signs_does_not_get_the_default_purpose() {
        for (algorithm, name, secrecy) in [
            ("GOOGLE_SYMMETRIC_ENCRYPTION", "AES-256-GCM", "true"),
            ("EC_SIGN_P256_SHA256", "ECDSA-P-256", "false"),
            ("HMAC_SHA256", "HMAC-SHA-256", "false"),
        ] {
            let text = format!(
                "resource \"google_kms_crypto_key\" \"k\" {{\n  version_template {{\n    \
                 algorithm = \"{algorithm}\"\n  }}\n}}\n"
            );
            let expected = format!("Google Cloud KMS key ({name})");
            assert_eq!(
                use_of("main.tf", &text),
                (expected, Some(secrecy.to_string()))
            );
        }
    }

    #[test]
    fn a_key_of_aws_that_is_switched_off_has_the_state_suspended() {
        use crate::model::{AssetKind, KeyState};
        let state = |path: &str, text: &str| {
            let found = scan(path, text);
            let states: Vec<Option<KeyState>> = found
                .assets
                .iter()
                .filter_map(|a| match &a.kind {
                    AssetKind::Material(key) => Some(key.state),
                    _ => None,
                })
                .collect();
            assert_eq!(states.len(), 1, "{text}");
            states[0]
        };
        let off = Some(KeyState::Suspended);
        for (setting, expected) in [
            ("", None),
            ("  is_enabled = true\n", None),
            ("  is_enabled = false\n", off),
            ("  is_enabled\t=\t\"false\"\n", off),
            ("  # is_enabled = false\n", None),
            ("  // is_enabled = false\n", None),
            ("  is_enabled = true\n  is_enabled = false\n", off),
            ("  is_enabled = false\n  is_enabled = true\n", None),
        ] {
            let text = format!("resource \"aws_kms_key\" \"k\" {{\n{setting}}}\n");
            assert_eq!(state("main.tf", &text), expected, "{setting}");
        }
        for (setting, expected) in [
            ("      Enabled: true\n", None),
            ("      Enabled: false\n", off),
            ("      # Enabled: false\n", None),
        ] {
            let text = format!(
                "Resources:\n  K:\n    Type: AWS::KMS::Key\n    Properties:\n      \
                 KeySpec: RSA_2048\n{setting}"
            );
            assert_eq!(state("t.yaml", &text), expected, "{setting}");
        }
        let json = "{\"Resources\": {\"K\": {\"Type\": \"AWS::KMS::Key\", \"Properties\": \
            {\"Enabled\": false}}}}";
        assert_eq!(state("t.json", json), off);
    }

    #[test]
    fn keys_of_google_and_azure_in_terraform_are_read() {
        let google = "resource \"google_kms_crypto_key\" \"a\" {\n  name = \"a\"\n}\n\
            resource \"google_kms_crypto_key\" \"b\" {\n  purpose = \"ASYMMETRIC_SIGN\"\n  \
            version_template {\n    algorithm = \"EC_SIGN_P384_SHA384\"\n    \
            protection_level = \"HSM\"\n  }\n}\n\
            resource \"google_kms_crypto_key\" \"c\" {\n  purpose = \"ASYMMETRIC_DECRYPT\"\n}\n";
        assert_eq!(
            keys("main.tf", google),
            [
                ("Google Cloud KMS key".to_string(), 11),
                ("Google Cloud KMS key (AES-256-GCM)".to_string(), 1),
                ("Google Cloud KMS key (ECDSA-P-384)".to_string(), 7),
            ]
        );
        let azure = "resource \"azurerm_key_vault_key\" \"a\" {\n  key_type = \"RSA-HSM\"\n  \
            key_size = 2048\n\n  key_opts = [\n    \"decrypt\",\n    \"wrapKey\",\n  ]\n}\n\
            resource \"azurerm_key_vault_key\" \"b\" {\n  key_type = \"EC\"\n  \
            curve = \"P-521\"\n  key_opts = [\"sign\", \"verify\"]\n}\n\
            resource \"azurerm_key_vault_key\" \"c\" {\n  key_type = \"EC\"\n  \
            key_opts = [\"sign\"]\n}\n";
        assert_eq!(
            keys("main.tf", azure),
            [
                ("Azure Key Vault key (ECDSA-P-256)".to_string(), 16),
                ("Azure Key Vault key (ECDSA-P-521)".to_string(), 11),
                ("Azure Key Vault key (RSA-2048)".to_string(), 2),
            ]
        );
        let found = scan("main.tf", azure);
        let rsa = found.assets.iter().find(|a| a.name.contains("RSA-2048)"));
        let said = &rsa.unwrap().properties;
        assert_eq!(said["key.hardware"], "yes");
        assert_eq!(said["key.usedForConfidentiality"], "true");
    }

    #[test]
    fn a_key_of_aws_kms_in_cloudformation_is_read_in_both_forms() {
        let yaml = "AWSTemplateFormatVersion: \"2010-09-09\"\nResources:\n  K:\n    \
            Type: AWS::KMS::Key\n    Properties:\n      KeySpec: RSA_2048\n      \
            KeyUsage: SIGN_VERIFY\n  D:\n    Type: AWS::KMS::Key\n    Properties:\n      \
            EnableKeyRotation: true\n  R:\n    Type: AWS::KMS::Key\n    Properties:\n      \
            KeySpec: !Ref Spec\n";
        assert_eq!(
            keys("t.yaml", yaml),
            [
                ("AWS KMS key".to_string(), 15),
                ("AWS KMS key (AES-256-GCM)".to_string(), 9),
                ("AWS KMS key (RSA-2048)".to_string(), 6),
            ]
        );
        let json = "{\"Resources\": {\n \"K\": {\"Type\": \"AWS::KMS::Key\", \"Properties\": {\n  \
            \"KeySpec\": \"ML_DSA_65\",\n  \"KeyUsage\": \"SIGN_VERIFY\"}},\n \
            \"R\": {\"Type\": \"AWS::KMS::Key\", \"Properties\": {\n  \
            \"KeySpec\": {\"Ref\": \"Spec\"}}}\n}}\n";
        assert_eq!(
            keys("t.json", json),
            [
                ("AWS KMS key".to_string(), 6),
                ("AWS KMS key (ML-DSA-65)".to_string(), 3),
            ]
        );
        // Told of in a document, and not asked for anywhere.
        let found = scan("docs/t.yaml", yaml);
        assert!(!found.assets.is_empty());
        assert!(found
            .assets
            .iter()
            .all(|a| a.basis == crate::model::Basis::Mentioned));
    }

    #[test]
    fn a_policy_that_the_file_writes_itself_is_read_beside_others() {
        let own = |attributes: &str| {
            format!(
                "resource \"aws_lb_listener\" \"a\" {{\n  \
                 ssl_policy = \"ELBSecurityPolicy-TLS13-1-3-2021-06\"\n}}\n\
                 resource \"aws_load_balancer_policy\" \"b\" {{\n  \
                 policy_type_name = \"SSLNegotiationPolicyType\"\n{attributes}}}\n"
            )
        };
        let attribute = |name: &str, value: &str| {
            format!("  policy_attribute {{\n    name = \"{name}\"\n    value = {value}\n  }}\n")
        };
        let found = scan(
            "main.tf",
            &own(&[
                attribute("RC4-MD5", "\"true\""),
                attribute("DES-CBC3-SHA", "\"false\""),
                attribute("Protocol-SSLv3", "\"true\""),
                attribute("Protocol-TLSv1.2", "true"),
                attribute("Server-Defined-Cipher-Order", "true"),
            ]
            .concat()),
        );
        assert!(at(&found, 7, Family::Rc4), "{:?}", found.assets);
        assert!(!found.assets.iter().any(|a| a.name.contains("3DES")));
        let own_one = found
            .assets
            .iter()
            .find(|a| {
                a.properties
                    .get("tls.versions")
                    .is_some_and(|v| v.contains("SSL 3.0"))
            })
            .unwrap();
        assert!(!own_one
            .properties
            .contains_key("terraform.sslPolicy.notRecognised"));
        // A name that is not known, a value from elsewhere, and no attribute.
        for attributes in [
            attribute("NEW-SUITE", "\"true\""),
            attribute("Protocol-TLSv1.2", "var.filler"),
            String::new(),
        ] {
            let found = scan("main.tf", &own(&attributes));
            assert!(
                found
                    .assets
                    .iter()
                    .any(|a| a.properties.keys().any(|k| k.ends_with(".notRecognised"))),
                "{attributes}"
            );
        }
        // Another type of policy has nothing to do with TLS.
        let sticky = "resource \"aws_load_balancer_policy\" \"c\" {\n  \
                      policy_type_name = \"PublicKeyPolicyType\"\n}\n";
        assert!(scan("main.tf", sticky).assets.is_empty());
    }

    #[test]
    fn terraform_preserves_explicit_sizes_and_distinguishes_a_named_policy() {
        let found=scan("main.tf","resource \"aws_lb_listener\" \"FILLER\" {\n  protocol = \"HTTPS\"\n  ssl_policy = \"ELBSecurityPolicy-TLS-1-0-2015-04\"\n}\nresource \"tls_private_key\" \"FILLER\" {\n algorithm=\"RSA\"\n rsa_bits=1024\n}");
        assert!(at(&found, 6, Family::Rsa));
        assert!(found.assets.iter().any(|a| a.name == "RSA-1024"));
        assert!(found.assets.iter().any(|a| a
            .properties
            .get("aws.securityPolicy")
            .is_some_and(|v| v == "ELBSecurityPolicy-TLS-1-0-2015-04")));
    }
}
