//! OCSP (RFC 6960): the question whether a certificate is still good, and the
//! signed answer to it.
//!
//! Servers keep such answers in files to hand them on (OCSP stapling). An
//! answer has the algorithm of its signature and often the certificate of the
//! one who signed it. Question and answer name a certificate by a hash of its
//! issuer.

use super::{keys, x509, Ctx};
use crate::knowledge::oids;
use crate::model::{AlgorithmSpec, Asset, Basis, Found, Function, Occurrence};
use crate::parse::ber::{self, tag, AlgorithmIdentifier, Prefix, Tlv};

/// `id-pkix-ocsp-basic`: the type of answer that every client reads.
const OID_BASIC: &str = "1.3.6.1.5.5.7.48.1.1";
/// The tag numbers of ENUMERATED and of a time.
const ENUMERATED: u32 = 10;
const GENERALIZED_TIME: u32 = 24;
/// The most certificates and the most hashes read from one structure.
const MAX_CERTIFICATES: usize = 64;
const MAX_HASHES: usize = 16;

/// What a question or an answer holds.
struct Parts {
    /// `response` or `request`
    what: &'static str,
    /// The algorithm of the signature. A question may be without one.
    signature: Option<AlgorithmSpec>,
    signature_oid: String,
    /// The certificates under the signature
    certificates: Vec<Vec<u8>>,
    /// The hash functions by which certificates are named
    hashes: Vec<String>,
    /// The type of an answer that is not read
    other_type: Option<String>,
    partly_read: bool,
}

impl Parts {
    fn new(what: &'static str) -> Self {
        Self {
            what,
            signature: None,
            signature_oid: String::new(),
            certificates: Vec::new(),
            hashes: Vec::new(),
            other_type: None,
            partly_read: false,
        }
    }

    fn signed_with(&mut self, algorithm: &AlgorithmIdentifier<'_>) {
        self.signature = Some(x509::signature_spec(algorithm, None));
        self.signature_oid = algorithm.oid.clone();
    }

    /// `certs [0] EXPLICIT SEQUENCE OF Certificate OPTIONAL`, the last member
    /// of a signature.
    fn take_certificates(&mut self, wrapper: Option<Tlv<'_>>) {
        let Some(wrapper) = wrapper else {
            return;
        };
        let Some(list) = wrapper.children().take(tag::SEQUENCE) else {
            self.partly_read = true;
            return;
        };
        let mut members = list.children();
        while let Some(certificate) = members.next() {
            if self.certificates.len() >= MAX_CERTIFICATES {
                self.partly_read = true;
                return;
            }
            self.certificates.push(certificate.raw.to_vec());
        }
        self.partly_read |= members.failed();
    }

    /// The hash functions in a list whose members begin with a `CertID ::=
    /// SEQUENCE { hashAlgorithm, issuerNameHash, issuerKeyHash, serialNumber }`.
    fn take_hashes(&mut self, list: &Tlv<'_>) -> Option<()> {
        let mut members = list.children();
        while let Some(member) = members.next() {
            self.take_hash(&member)?;
        }
        self.partly_read |= members.failed();
        Some(())
    }

    fn take_hash(&mut self, member: &Tlv<'_>) -> Option<()> {
        let mut id = member.children().take(tag::SEQUENCE)?.children();
        let hash = ber::algorithm_identifier(&id.take(tag::SEQUENCE)?)?;
        id.take(tag::OCTET_STRING)?;
        id.take(tag::OCTET_STRING)?;
        id.take(tag::INTEGER)?;
        if !self.hashes.contains(&hash.oid) {
            if self.hashes.len() < MAX_HASHES {
                self.hashes.push(hash.oid);
            } else {
                self.partly_read = true;
            }
        }
        Some(())
    }
}

/// `OCSPResponse ::= SEQUENCE { responseStatus ENUMERATED, responseBytes [0]
/// EXPLICIT SEQUENCE { responseType OID, response OCTET STRING } OPTIONAL }`
/// (section 4.2.1). An answer that says "no" is not signed.
fn response(der: &[u8], depth: u32) -> Option<Parts> {
    let mut parts = Parts::new("response");
    let mut members = ber::sequence(der, depth)?;
    members.take(ENUMERATED)?;
    let Some(bytes) = members.take_context(0) else {
        return members.is_empty().then_some(parts);
    };
    let mut bytes = bytes.children().take(tag::SEQUENCE)?.children();
    let kind = bytes.take(tag::OID)?.oid()?;
    let answer = bytes.take(tag::OCTET_STRING)?.octet_string()?;
    if kind != OID_BASIC {
        parts.other_type = Some(kind);
        return Some(parts);
    }
    // BasicOCSPResponse ::= SEQUENCE { tbsResponseData, signatureAlgorithm,
    // signature BIT STRING, certs [0] }
    let mut members = ber::sequence(&answer, depth)?;
    let data = members.take(tag::SEQUENCE)?;
    let algorithm = ber::algorithm_identifier(&members.take(tag::SEQUENCE)?)?;
    members.take(tag::BIT_STRING)?;
    parts.signed_with(&algorithm);
    parts.take_certificates(members.take_context(0));
    // ResponseData ::= SEQUENCE { version [0] DEFAULT v1, responderID,
    // producedAt, responses SEQUENCE OF SingleResponse, ... }
    let mut data = data.children();
    let _version = data.take_context(0);
    let _responder = data.next()?;
    data.take(GENERALIZED_TIME)?;
    parts.take_hashes(&data.take(tag::SEQUENCE)?)?;
    Some(parts)
}

/// `OCSPRequest ::= SEQUENCE { tbsRequest SEQUENCE { version [0] DEFAULT v1,
/// requestorName [1] OPTIONAL, requestList SEQUENCE OF Request, ... },
/// optionalSignature [0] OPTIONAL }` (section 4.1.1).
fn request(der: &[u8], depth: u32) -> Option<Parts> {
    let mut parts = Parts::new("request");
    let mut members = ber::sequence(der, depth)?;
    let mut data = members.take(tag::SEQUENCE)?.children();
    let _version = data.take_context(0);
    let _name = data.take_context(1);
    parts.take_hashes(&data.take(tag::SEQUENCE)?)?;
    if let Some(signature) = members.take_context(0) {
        // Signature ::= SEQUENCE { signatureAlgorithm, signature, certs [0] }
        let mut signature = signature.children().take(tag::SEQUENCE)?.children();
        let algorithm = ber::algorithm_identifier(&signature.take(tag::SEQUENCE)?)?;
        signature.take(tag::BIT_STRING)?;
        parts.signed_with(&algorithm);
        parts.take_certificates(signature.take_context(0));
    }
    // Without a certificate that it names, nothing shows that it is one.
    (members.is_empty() && !parts.hashes.is_empty()).then_some(parts)
}

/// Read a question or an answer of OCSP. Returns whether `der` is one.
pub fn read(der: &[u8], cx: &Ctx<'_>, occurrence: &Occurrence, out: &mut Found) -> bool {
    let depth = cx.limits.der_max_depth;
    let Some(parts) = response(der, depth).or_else(|| request(der, depth)) else {
        return false;
    };
    let noted = |note: String| match &occurrence.context {
        Some(context) => occurrence.clone().context(format!("{context}, {note}")),
        None => occurrence.clone().context(note),
    };
    let what = parts.what;
    out.partly_read |= parts.partly_read;
    if let Some(oid) = &parts.other_type {
        let spec = AlgorithmSpec::unknown(format!("OCSP {what} of the type {oid} not read"));
        let asset = Asset::algorithm(spec, Basis::Assumed, occurrence.clone())
            .with("read", "false")
            .with(
                "read.reason",
                "this tool reads the basic type of answers alone",
            );
        out.add(asset);
        return true;
    }
    for (index, certificate) in parts.certificates.iter().enumerate() {
        let place = noted(format!("certificate {} in an OCSP {what}", index + 1));
        let format = "X.509 (in OCSP)";
        let read = x509::certificate(certificate, format, "", cx.now_unix, depth, &place, out);
        out.partly_read |= read.is_none();
    }
    if let Some(spec) = &parts.signature {
        let name = format!("OCSP {what} signature");
        let format = format!("OCSP {what}");
        let algorithm = (spec, Some(parts.signature_oid.as_str()));
        keys::emit_signature(out, algorithm, (&name, &format), occurrence);
    }
    for oid in &parts.hashes {
        let (spec, basis) = match oids::hash(oid) {
            Some(hash) => (hash.spec(), Basis::Read),
            None => (
                AlgorithmSpec::unknown(format!("hash algorithm OID {oid}")),
                Basis::Assumed,
            ),
        };
        let place = noted(format!("OCSP {what}, names a certificate by this hash"));
        keys::emit_algorithm(out, &spec, basis, &place, &[Function::Digest], Some(oid));
    }
    true
}

/// Whether bytes start like a signed answer: its status, and the type of what
/// follows. Tells that a file which was cut off was one.
pub fn starts_an_answer(der: &[u8], depth: u32) -> bool {
    let starts = || {
        let (head, mut members) = Prefix::new(der, depth).enter()?;
        members
            .take(ENUMERATED)
            .filter(|_| head.is(tag::SEQUENCE))?;
        let (_, mut wrapper) = members.enter()?;
        let (_, mut bytes) = wrapper.enter()?;
        bytes.take(tag::OID)?.oid()
    };
    starts().is_some_and(|kind| kind == OID_BASIC)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::parse::derw;
    use crate::readers::signify::tests::judged;
    use crate::readers::x509::tests::certificate_with;

    const SHA1: &str = "1.3.14.3.2.26";
    const SHA256: &str = "2.16.840.1.101.3.4.2.1";
    const RSA_WITH_SHA1: &str = "1.2.840.113549.1.1.5";
    const ECDSA_WITH_SHA256: &str = "1.2.840.10045.4.3.2";

    fn algorithm(oid: &str) -> Vec<u8> {
        derw::sequence(&[&derw::oid(oid).unwrap()])
    }

    /// The name of a certificate by hashes, in the list of a question or of
    /// an answer.
    fn named(hash: &str) -> Vec<u8> {
        let id = derw::sequence(&[
            &algorithm(hash),
            &derw::element(0x04, &[1; 20]),
            &derw::element(0x04, &[2; 20]),
            &derw::element(0x02, &[77]),
        ]);
        derw::sequence(&[&id])
    }

    fn answer(kind: &str, hashes: &[&str], signature: &str, certificates: &[u8]) -> Vec<u8> {
        let time = derw::element(0x18, b"20260101000000Z");
        let list: Vec<Vec<u8>> = hashes.iter().map(|hash| named(hash)).collect();
        let data = derw::sequence(&[
            &derw::element(0xA2, &derw::element(0x04, &[3; 20])),
            &time,
            &derw::sequence(&[&list.concat()]),
        ]);
        let mut basic = vec![data, algorithm(signature), derw::bit_string(&[4; 64])];
        if !certificates.is_empty() {
            basic.push(derw::element(0xA0, &derw::sequence(&[certificates])));
        }
        let basic = derw::sequence(&[&basic.concat()]);
        let bytes = derw::sequence(&[&derw::oid(kind).unwrap(), &derw::element(0x04, &basic)]);
        derw::sequence(&[&derw::element(0x0A, &[0]), &derw::element(0xA0, &bytes)])
    }

    /// An answer with the certificate of its signer.
    pub(in crate::readers) fn an_answer() -> Vec<u8> {
        let certificate = certificate_with(&[]);
        answer(OID_BASIC, &[SHA1], RSA_WITH_SHA1, &certificate)
    }

    #[test]
    fn an_answer_gives_its_signature_its_certificate_and_its_hashes() {
        let certificate = certificate_with(&[]);
        let der = answer(
            OID_BASIC,
            &[SHA1, SHA256, SHA1],
            RSA_WITH_SHA1,
            &certificate,
        );
        for name in ["a.ocsp", "a.resp", "a.der"] {
            let (said, partly) = judged(name, &der);
            assert!(!partly, "{name}");
            for want in [
                "OCSP response signature (RSA-PKCS1-1.5-SHA-1): quantum/signature, \
                 weak/sha1-signature",
                "SHA-1: lifecycle/hash-function-ends",
                "SHA-256: ",
            ] {
                assert!(said.iter().any(|entry| entry == want), "{want}: {said:?}");
            }
            let public_key = |entry: &&String| entry.starts_with("EC-P-256 public key");
            assert_eq!(said.iter().filter(public_key).count(), 1, "{said:?}");
        }
        // Without the certificate, and with an algorithm that nobody knows.
        let (said, partly) = judged("a.resp", &answer(OID_BASIC, &[SHA256], "1.2.3.4", &[]));
        let unknown = "OCSP response signature (Unknown (signature algorithm OID 1.2.3.4)): \
                       review/not-identified";
        assert!(said.iter().any(|entry| entry == unknown), "{said:?}");
        assert!(!partly);
        // A certificate that cannot be read.
        let broken = derw::sequence(&[&derw::sequence(&[])]);
        assert!(
            judged(
                "a.resp",
                &answer(OID_BASIC, &[SHA256], ECDSA_WITH_SHA256, &broken)
            )
            .1
        );
    }

    #[test]
    fn a_question_gives_its_hash_and_a_signature_when_it_has_one() {
        let data = derw::sequence(&[&derw::sequence(&[&named(SHA1)])]);
        let (said, partly) = judged("a.req", &derw::sequence(&[&data]));
        assert_eq!(said, ["SHA-1: lifecycle/hash-function-ends"]);
        assert!(!partly);
        let signature =
            derw::sequence(&[&algorithm(ECDSA_WITH_SHA256), &derw::bit_string(&[4; 64])]);
        let signed = derw::sequence(&[&data, &derw::element(0xA0, &signature)]);
        let (said, _) = judged("a.req", &signed);
        let want = "OCSP request signature (ECDSA-SHA-256): quantum/signature";
        assert!(said.iter().any(|entry| entry == want), "{said:?}");
    }

    #[test]
    fn what_was_cut_off_or_has_another_type_is_said() {
        let der = an_answer();
        for length in [60, der.len() / 2, der.len() - 1] {
            assert!(judged("a.resp", &der[..length]).1, "{length}");
        }
        let (said, _) = judged("a.resp", &answer("1.2.3.4", &[SHA1], RSA_WITH_SHA1, &[]));
        let want = "Unknown (OCSP response of the type 1.2.3.4 not read): review/not-identified";
        assert_eq!(said, [want]);
        // An answer that says "try later" is not signed.
        let (said, partly) = judged("a.der", &derw::sequence(&[&derw::element(0x0A, &[3])]));
        assert_eq!((said.len(), partly), (0, false), "{said:?}");
    }
}
