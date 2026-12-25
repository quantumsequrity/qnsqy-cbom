//! Microsoft .NET service and ASP.NET cryptographic policy.
use super::{
    items, network, text, tls, versions, xml, Ctx, FileView, Found, Result, Setting, DEFAULT,
};
use crate::model::{AlgorithmSpec, Family, ProtocolType};

fn policy(node: &xml::Element<'_>, parent: &str, rel: &str, out: &mut Found) {
    if node.disabled() {
        return;
    }
    if node.name == "machineKey" && parent == "system.web" {
        let mut s = Setting::new("ASP.NET machineKey", ProtocolType::Other, node.line);
        for (field, role, prop, unknown) in [
            (
                "validation",
                "authentication",
                "machineKey.validation",
                "machineKey.validation.notRecognised",
            ),
            (
                "decryption",
                "encryption",
                "machineKey.decryption",
                "machineKey.decryption.notRecognised",
            ),
        ] {
            let Some((_, v, n)) = node.attrs.iter().find(|a| a.0 == field) else {
                s.note(prop, DEFAULT);
                continue;
            };
            let lower = v.to_ascii_lowercase();
            if lower == "auto" {
                s.note(prop, DEFAULT);
                continue;
            }
            let spec = network::privacy(&lower).or_else(|| {
                if field != "validation" {
                    return None;
                }
                // `SHA1` stands for HMAC-SHA-1 as `HMACSHA256` does for its own
                // (`MachineKeyValidation` of .NET); `MD5` is the hash alone.
                let hmac = lower
                    .strip_prefix("hmac")
                    .or_else(|| (lower == "sha1").then_some("sha1"));
                if let Some(hash) = hmac.and_then(network::digest) {
                    return Some(AlgorithmSpec::new(Family::Hmac).with_digest(hash));
                }
                network::digest(&lower).map(|h| h.spec())
            });
            if let Some(spec) = spec {
                s.note(prop, spec.name());
                s.algorithm(*n, role, spec);
            } else {
                s.unknown(unknown);
            }
        }
        s.emit(rel, out);
    }
    if matches!(
        node.name,
        "transport"
            | "sslStreamSecurity"
            | "servicePointManager"
            | "security"
            | "binding"
            | "httpsTransport"
    ) {
        for &(_, v, n) in node.attrs.iter().filter(|a| a.0 == "sslProtocols") {
            let mut s = tls(".NET service transport", n);
            let flags = items(v)
                .map(|w| {
                    if w.eq_ignore_ascii_case("tls") {
                        "TLSv1"
                    } else {
                        w
                    }
                })
                .collect::<Vec<_>>();
            if !matches!(v, "None" | "Default" | "SystemDefault") {
                versions(&mut s, &flags.join(","));
            }
            s.emit(rel, out);
        }
    }
    for child in &node.children {
        policy(child, node.name, rel, out);
    }
}
pub(crate) fn read(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    if !matches!(view.name(), "web.config" | "machine.config") {
        return Ok(());
    }
    let rel = view.rel().to_string();
    if let Some(data) = text(view, cx, &["machinekey", "sslprotocols"], out)? {
        for root in xml::roots(data, out) {
            if root.name == "configuration" {
                policy(&root, "", &rel, out);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn unrelated_nodes_and_disabled_bindings_are_ignored() {
        let text="<configuration><!-- <machineKey validation='MD5'/> --><appSettings><machineKey decryption='3DES'/></appSettings><binding enabled='false'><transport sslProtocols='Tls'/></binding></configuration>";
        assert!(scan("web.config", text).assets.is_empty());
        assert!(scan("sample.xml","<configuration><system.web><machineKey validation='SHA1'/></system.web></configuration>").assets.is_empty());
        assert!(
            scan(
                "machine.config",
                "<configuration><system.web><machineKey validation='SHA1'/>"
            )
            .partly_read
        );
    }
    use crate::model::Family;
    use crate::readers::network::{at, scan};
    #[test]
    fn microsoft_web_policy_reads_only_the_algorithms_and_protocols() {
        for name in ["web.config", "machine.config"] {
            let found=scan(name,"<configuration>\n<system.web><machineKey validation='SHA1' decryption='3DES' validationKey='FILLER' decryptionKey='FILLER'/></system.web>\n<system.serviceModel><bindings><transport sslProtocols='Tls,Tls11'/></bindings></system.serviceModel></configuration>");
            assert!(at(&found, 2, Family::Hmac));
            assert!(found.assets.iter().any(|a| a.name == "HMAC-SHA-1"));
            assert!(at(&found, 2, Family::TripleDes));
            assert!(found
                .assets
                .iter()
                .any(|a| a.properties.contains_key("protocol.weakVersion")
                    && a.occurrences[0].line == Some(3)));
        }
    }
    #[test]
    fn unsupported_machine_algorithms_are_visible_without_their_values() {
        let found=scan("web.config","<configuration><system.web><machineKey validation='FILLER' decryption='Auto'/></system.web></configuration>");
        assert!(found.assets.iter().any(|a| a
            .properties
            .contains_key("machineKey.validation.notRecognised")));
    }
}
