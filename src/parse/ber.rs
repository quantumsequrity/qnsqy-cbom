//! A small, bounded reader for ASN.1 in BER and DER.
//!
//! It reads the outer structure of keys, keystores and CMS messages: enough
//! to find algorithm identifiers and sizes. It does not validate that an
//! encoding is canonical DER, because real keystores and mail use BER
//! (indefinite lengths, segmented strings) and an inventory has to read what
//! exists.
//!
//! Every function returns `None` on input it cannot read. Nothing here can
//! read outside the slice it was given, and nesting is bounded by a depth
//! that the caller passes in.

/// Universal tag numbers used by this tool.
pub mod tag {
    /// BOOLEAN
    pub const BOOLEAN: u32 = 1;
    /// INTEGER
    pub const INTEGER: u32 = 2;
    /// BIT STRING
    pub const BIT_STRING: u32 = 3;
    /// OCTET STRING
    pub const OCTET_STRING: u32 = 4;
    /// NULL
    pub const NULL: u32 = 5;
    /// OBJECT IDENTIFIER
    pub const OID: u32 = 6;
    /// SEQUENCE
    pub const SEQUENCE: u32 = 16;
    /// SET
    pub const SET: u32 = 17;
}

/// One element: its tag, its content, and the bytes of the whole element.
#[derive(Debug, Clone, Copy)]
pub struct Tlv<'a> {
    /// Tag class: 0 universal, 1 application, 2 context-specific, 3 private
    pub class: u8,
    /// Whether the element is constructed (holds other elements)
    pub constructed: bool,
    /// The tag number
    pub number: u32,
    /// The content octets. For an indefinite length, without the end marker.
    pub content: &'a [u8],
    /// The whole element: header, content and, for an indefinite length, the
    /// end marker
    pub raw: &'a [u8],
    depth_left: u32,
}

impl<'a> Tlv<'a> {
    /// Whether this is a universal element with the given tag number.
    #[must_use]
    pub fn is(&self, number: u32) -> bool {
        self.class == 0 && self.number == number
    }

    /// Whether this is a context-specific element with the given tag number.
    #[must_use]
    pub fn is_context(&self, number: u32) -> bool {
        self.class == 2 && self.number == number
    }

    /// A reader over the elements inside this one. Empty when the element is
    /// primitive or the nesting bound is used up.
    #[must_use]
    pub fn children(&self) -> Reader<'a> {
        if self.constructed && self.depth_left > 0 {
            Reader {
                rest: self.content,
                depth_left: self.depth_left - 1,
                failed: false,
            }
        } else {
            Reader {
                rest: &[],
                depth_left: 0,
                failed: !self.constructed || self.depth_left == 0,
            }
        }
    }

    /// The content as a dotted object identifier.
    #[must_use]
    pub fn oid(&self) -> Option<String> {
        if self.is(tag::OID) {
            oid_to_string(self.content)
        } else {
            None
        }
    }

    /// The bit length of an INTEGER's magnitude (leading zero octets and bits
    /// not counted). `None` for an element that is not a non-negative
    /// INTEGER.
    #[must_use]
    pub fn uint_bits(&self) -> Option<u32> {
        if self.is(tag::INTEGER) {
            uint_bits(self.content)
        } else {
            None
        }
    }

    /// The value of a small non-negative INTEGER.
    #[must_use]
    pub fn uint(&self) -> Option<u64> {
        if !self.is(tag::INTEGER) || self.content.is_empty() {
            return None;
        }
        if self.content.first().is_some_and(|b| b & 0x80 != 0) {
            return None;
        }
        let digits: Vec<u8> = self
            .content
            .iter()
            .copied()
            .skip_while(|b| *b == 0)
            .collect();
        if digits.len() > 8 {
            return None;
        }
        Some(
            digits
                .iter()
                .fold(0u64, |acc, b| (acc << 8) | u64::from(*b)),
        )
    }

    /// The bytes of a BIT STRING without its unused-bits octet. For a
    /// segmented (constructed) string the segments are joined.
    #[must_use]
    pub fn bit_string(&self) -> Option<Vec<u8>> {
        if !self.is(tag::BIT_STRING) {
            return None;
        }
        if self.constructed {
            let mut out = Vec::new();
            let mut parts = self.children();
            while let Some(part) = parts.next() {
                out.extend_from_slice(&part.bit_string()?);
                if out.len() > MAX_JOINED {
                    return None;
                }
            }
            return if parts.failed() { None } else { Some(out) };
        }
        self.content.get(1..).map(<[u8]>::to_vec)
    }

    /// The bytes of an OCTET STRING. For a segmented (constructed) string
    /// the segments are joined.
    #[must_use]
    pub fn octet_string(&self) -> Option<Vec<u8>> {
        if !self.is(tag::OCTET_STRING) {
            return None;
        }
        self.string_bytes()
    }

    /// The bytes of a string element of any tag, joining the segments of a
    /// constructed string. Used for implicitly tagged OCTET STRINGs.
    #[must_use]
    pub fn string_bytes(&self) -> Option<Vec<u8>> {
        if !self.constructed {
            return Some(self.content.to_vec());
        }
        let mut out = Vec::new();
        let mut parts = self.children();
        while let Some(part) = parts.next() {
            out.extend_from_slice(&part.string_bytes()?);
            if out.len() > MAX_JOINED {
                return None;
            }
        }
        if parts.failed() {
            None
        } else {
            Some(out)
        }
    }
}

/// The largest string this reader joins from segments.
const MAX_JOINED: usize = 64 * 1024 * 1024;

/// A reader over a run of elements.
#[derive(Debug, Clone)]
pub struct Reader<'a> {
    rest: &'a [u8],
    depth_left: u32,
    failed: bool,
}

impl<'a> Reader<'a> {
    /// A reader over `data`, allowing `depth` levels of nesting below it.
    #[must_use]
    pub fn new(data: &'a [u8], depth: u32) -> Self {
        Self {
            rest: data,
            depth_left: depth,
            failed: false,
        }
    }

    /// Whether every byte was consumed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    /// Whether an element could not be read. After a failure `next` returns
    /// `None` for good.
    #[must_use]
    pub fn failed(&self) -> bool {
        self.failed
    }

    /// The bytes not read yet.
    #[must_use]
    pub fn rest(&self) -> &'a [u8] {
        self.rest
    }

    /// The next element, or `None` at the end or on input that cannot be
    /// read (see [`Reader::failed`]).
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Option<Tlv<'a>> {
        if self.failed || self.rest.is_empty() {
            return None;
        }
        match parse(self.rest, self.depth_left) {
            Some((tlv, rest)) => {
                self.rest = rest;
                Some(tlv)
            }
            None => {
                self.failed = true;
                None
            }
        }
    }

    /// The next element without consuming it.
    #[must_use]
    pub fn peek(&self) -> Option<Tlv<'a>> {
        if self.failed || self.rest.is_empty() {
            return None;
        }
        parse(self.rest, self.depth_left).map(|(tlv, _)| tlv)
    }

    /// The next element when it is universal with the given tag number;
    /// otherwise nothing is consumed.
    pub fn take(&mut self, number: u32) -> Option<Tlv<'a>> {
        let tlv = self.peek()?;
        if tlv.is(number) {
            self.next()
        } else {
            None
        }
    }

    /// The next element when it is context-specific with the given tag
    /// number; otherwise nothing is consumed.
    pub fn take_context(&mut self, number: u32) -> Option<Tlv<'a>> {
        let tlv = self.peek()?;
        if tlv.is_context(number) {
            self.next()
        } else {
            None
        }
    }
}

/// Read one element from the start of `input`.
///
/// Returns the element and the bytes after it. `depth` bounds the nesting
/// that an indefinite length may need to be measured.
#[must_use]
pub fn parse(input: &[u8], depth: u32) -> Option<(Tlv<'_>, &[u8])> {
    let first = *input.first()?;
    let class = first >> 6;
    let constructed = first & 0x20 != 0;
    let mut pos = 1usize;
    let mut number = u32::from(first & 0x1f);
    if number == 0x1f {
        // High tag number: base 128, most significant group first.
        number = 0;
        let mut groups = 0;
        loop {
            let b = *input.get(pos)?;
            pos += 1;
            groups += 1;
            if groups > 4 {
                return None;
            }
            number = (number << 7) | u32::from(b & 0x7f);
            if b & 0x80 == 0 {
                break;
            }
        }
    }
    let len_byte = *input.get(pos)?;
    pos += 1;
    if len_byte == 0x80 {
        // Indefinite length: the content runs to an end-of-contents marker
        // (two zero octets) at this level. Only constructed elements may
        // use it.
        if !constructed || depth == 0 {
            return None;
        }
        let body = input.get(pos..)?;
        let mut rest = body;
        loop {
            if rest.len() >= 2 && rest.first() == Some(&0) && rest.get(1) == Some(&0) {
                let content_len = body.len() - rest.len();
                let content = body.get(..content_len)?;
                let total = pos + content_len + 2;
                let raw = input.get(..total)?;
                let after = input.get(total..)?;
                return Some((
                    Tlv {
                        class,
                        constructed,
                        number,
                        content,
                        raw,
                        depth_left: depth,
                    },
                    after,
                ));
            }
            let (_, next) = parse(rest, depth - 1)?;
            rest = next;
        }
    }
    let len = if len_byte < 0x80 {
        usize::from(len_byte)
    } else {
        let count = usize::from(len_byte & 0x7f);
        if count == 0 || count > 4 {
            return None;
        }
        let mut len = 0usize;
        for _ in 0..count {
            let b = *input.get(pos)?;
            pos += 1;
            len = (len << 8) | usize::from(b);
        }
        len
    };
    let end = pos.checked_add(len)?;
    let content = input.get(pos..end)?;
    let raw = input.get(..end)?;
    let after = input.get(end..)?;
    Some((
        Tlv {
            class,
            constructed,
            number,
            content,
            raw,
            depth_left: depth,
        },
        after,
    ))
}

/// The header of an element whose content may be cut short.
#[derive(Debug, Clone, Copy)]
pub struct Header {
    /// Tag class: 0 universal, 1 application, 2 context-specific, 3 private
    pub class: u8,
    /// Whether the element is constructed
    pub constructed: bool,
    /// The tag number
    pub number: u32,
    /// The length the header states; `None` for an indefinite length
    pub stated_len: Option<usize>,
}

impl Header {
    /// Whether this is a universal element with the given tag number.
    #[must_use]
    pub fn is(&self, number: u32) -> bool {
        self.class == 0 && self.number == number
    }

    /// Whether this is a context-specific element with the given tag number.
    #[must_use]
    pub fn is_context(&self, number: u32) -> bool {
        self.class == 2 && self.number == number
    }
}

/// A cursor over the start of a large structure of which only the first
/// bytes are in memory. [`Prefix::enter`] steps into an element whose
/// content may run past the bytes at hand; [`Prefix::next`] reads an element
/// that must be there in full.
#[derive(Debug, Clone)]
pub struct Prefix<'a> {
    rest: &'a [u8],
    depth_left: u32,
}

impl<'a> Prefix<'a> {
    /// A cursor over `data`, allowing `depth` levels of nesting.
    #[must_use]
    pub fn new(data: &'a [u8], depth: u32) -> Self {
        Self {
            rest: data,
            depth_left: depth,
        }
    }

    /// The header of the next element, without consuming it.
    #[must_use]
    pub fn peek(&self) -> Option<Header> {
        header(self.rest).map(|(h, _)| h)
    }

    /// Step into the next element: its header, and a cursor over the part of
    /// its content that is present. This cursor moves past the element when
    /// the whole of it is present, and to the end of the data when it is
    /// not.
    pub fn enter(&mut self) -> Option<(Header, Prefix<'a>)> {
        if self.depth_left == 0 {
            return None;
        }
        let (head, header_len) = header(self.rest)?;
        // An element that is present in full is read with the strict
        // reader, which also finds the end of an indefinite length, so the
        // cursor can go on after it.
        if let Some((tlv, after)) = parse(self.rest, self.depth_left) {
            self.rest = after;
            return Some((
                head,
                Prefix {
                    rest: tlv.content,
                    depth_left: self.depth_left - 1,
                },
            ));
        }
        let body = self.rest.get(header_len..)?;
        let (content, after): (&[u8], &[u8]) = match head.stated_len {
            Some(len) if len <= body.len() => (body.get(..len)?, body.get(len..)?),
            // Cut short, or of indefinite length: everything that is left
            // belongs to this element as far as this cursor can tell.
            _ => (body, &[]),
        };
        self.rest = after;
        Some((
            head,
            Prefix {
                rest: content,
                depth_left: self.depth_left - 1,
            },
        ))
    }

    /// The next element, which must be present in full.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Option<Tlv<'a>> {
        // The end-of-contents marker of an indefinite length is not an
        // element.
        if self.rest.starts_with(&[0, 0]) {
            return None;
        }
        let (tlv, after) = parse(self.rest, self.depth_left)?;
        self.rest = after;
        Some(tlv)
    }

    /// The next element when it is universal with the given tag number.
    pub fn take(&mut self, number: u32) -> Option<Tlv<'a>> {
        if self.peek()?.is(number) {
            self.next()
        } else {
            None
        }
    }

    /// Whether nothing is left.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rest.is_empty() || self.rest.starts_with(&[0, 0])
    }
}

/// The header of the element at the start of `input`, and its length in
/// bytes.
fn header(input: &[u8]) -> Option<(Header, usize)> {
    let first = *input.first()?;
    let class = first >> 6;
    let constructed = first & 0x20 != 0;
    let mut pos = 1usize;
    let mut number = u32::from(first & 0x1f);
    if number == 0x1f {
        number = 0;
        let mut groups = 0;
        loop {
            let b = *input.get(pos)?;
            pos += 1;
            groups += 1;
            if groups > 4 {
                return None;
            }
            number = (number << 7) | u32::from(b & 0x7f);
            if b & 0x80 == 0 {
                break;
            }
        }
    }
    let len_byte = *input.get(pos)?;
    pos += 1;
    let stated_len = if len_byte == 0x80 {
        if !constructed {
            return None;
        }
        None
    } else if len_byte < 0x80 {
        Some(usize::from(len_byte))
    } else {
        let count = usize::from(len_byte & 0x7f);
        if count == 0 || count > 8 {
            return None;
        }
        let mut len = 0usize;
        for _ in 0..count {
            let b = *input.get(pos)?;
            pos += 1;
            len = len.checked_mul(256)?.checked_add(usize::from(b))?;
        }
        Some(len)
    };
    Some((
        Header {
            class,
            constructed,
            number,
            stated_len,
        },
        pos,
    ))
}

/// Read one element that must be a SEQUENCE and return a reader over its
/// members.
#[must_use]
pub fn sequence(input: &[u8], depth: u32) -> Option<Reader<'_>> {
    let (tlv, _) = parse(input, depth)?;
    if tlv.is(tag::SEQUENCE) {
        Some(tlv.children())
    } else {
        None
    }
}

/// The dotted form of an encoded object identifier.
#[must_use]
pub fn oid_to_string(content: &[u8]) -> Option<String> {
    if content.is_empty() || content.len() > 64 {
        return None;
    }
    let mut arcs: Vec<u64> = Vec::new();
    let mut value: u64 = 0;
    let mut in_arc = false;
    for &b in content {
        if !in_arc && b == 0x80 {
            // A leading 0x80 is not a minimal encoding.
            return None;
        }
        if value > (u64::MAX >> 7) {
            return None;
        }
        value = (value << 7) | u64::from(b & 0x7f);
        in_arc = true;
        if b & 0x80 == 0 {
            arcs.push(value);
            value = 0;
            in_arc = false;
        }
    }
    if in_arc {
        return None;
    }
    let first = *arcs.first()?;
    let (a, b) = if first < 40 {
        (0, first)
    } else if first < 80 {
        (1, first - 40)
    } else {
        (2, first - 80)
    };
    let mut out = format!("{a}.{b}");
    for arc in arcs.iter().skip(1) {
        out.push('.');
        out.push_str(&arc.to_string());
    }
    Some(out)
}

/// The bit length of a non-negative INTEGER's content octets.
#[must_use]
pub fn uint_bits(content: &[u8]) -> Option<u32> {
    let first = *content.first()?;
    if first & 0x80 != 0 {
        // Negative: not a size.
        return None;
    }
    let mut digits = content;
    while let Some((&0, rest)) = digits.split_first() {
        digits = rest;
    }
    match digits.first() {
        None => Some(0),
        Some(&top) => {
            let whole = u32::try_from(digits.len() - 1).ok()?.checked_mul(8)?;
            whole.checked_add(8 - top.leading_zeros())
        }
    }
}

/// An `AlgorithmIdentifier`: the dotted identifier and the parameters.
#[derive(Debug, Clone)]
pub struct AlgorithmIdentifier<'a> {
    /// The algorithm's object identifier, dotted
    pub oid: String,
    /// The parameters element, when present
    pub parameters: Option<Tlv<'a>>,
}

/// Read an `AlgorithmIdentifier` from a SEQUENCE element.
#[must_use]
pub fn algorithm_identifier<'a>(element: &Tlv<'a>) -> Option<AlgorithmIdentifier<'a>> {
    if !element.is(tag::SEQUENCE) {
        return None;
    }
    let mut members = element.children();
    let oid = members.next()?.oid()?;
    let parameters = members.next();
    Some(AlgorithmIdentifier { oid, parameters })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_definite_sequence() {
        // SEQUENCE { INTEGER 5, OCTET STRING "ab" }
        let der = [0x30, 0x07, 0x02, 0x01, 0x05, 0x04, 0x02, b'a', b'b'];
        let (seq, rest) = parse(&der, 8).unwrap();
        assert!(rest.is_empty());
        assert!(seq.is(tag::SEQUENCE));
        let mut members = seq.children();
        assert_eq!(members.next().unwrap().uint(), Some(5));
        assert_eq!(members.next().unwrap().octet_string().unwrap(), b"ab");
        assert!(members.next().is_none());
        assert!(!members.failed());
    }

    #[test]
    fn reads_an_indefinite_sequence_with_a_segmented_string() {
        // SEQUENCE (indefinite) { OCTET STRING (constructed, indefinite) { "ab", "cd" } } EOC
        let ber = [
            0x30, 0x80, 0x24, 0x80, 0x04, 0x02, b'a', b'b', 0x04, 0x02, b'c', b'd', 0x00, 0x00,
            0x00, 0x00,
        ];
        let (seq, rest) = parse(&ber, 8).unwrap();
        assert!(rest.is_empty());
        assert_eq!(seq.raw.len(), ber.len());
        let inner = seq.children().next().unwrap();
        assert_eq!(inner.octet_string().unwrap(), b"abcd");
    }

    #[test]
    fn a_length_past_the_end_is_refused() {
        assert!(parse(&[0x30, 0x05, 0x02, 0x01], 8).is_none());
        assert!(parse(&[0x04, 0x84, 0xff, 0xff, 0xff, 0xff, 0x00], 8).is_none());
        assert!(parse(&[0x04, 0x85, 1, 1, 1, 1, 1], 8).is_none());
        assert!(parse(&[], 8).is_none());
        assert!(parse(&[0x30], 8).is_none());
    }

    #[test]
    fn an_indefinite_length_without_an_end_is_refused() {
        assert!(parse(&[0x30, 0x80, 0x02, 0x01, 0x05], 8).is_none());
        // Primitive elements cannot have an indefinite length.
        assert!(parse(&[0x04, 0x80, 0x00, 0x00], 8).is_none());
    }

    #[test]
    fn nesting_is_bounded() {
        // 40 nested indefinite SEQUENCEs.
        let mut ber = Vec::new();
        for _ in 0..40 {
            ber.extend_from_slice(&[0x30, 0x80]);
        }
        for _ in 0..40 {
            ber.extend_from_slice(&[0x00, 0x00]);
        }
        assert!(parse(&ber, 16).is_none());
        assert!(parse(&ber, 64).is_some());
        // Definite nesting: children() stops handing out readers at the bound.
        let mut der = vec![0x05, 0x00];
        for _ in 0..10 {
            let mut outer = vec![0x30, u8::try_from(der.len()).unwrap()];
            outer.extend_from_slice(&der);
            der = outer;
        }
        let (mut cur, _) = parse(&der, 3).unwrap();
        let mut levels = 0;
        while let Some(child) = cur.children().next() {
            cur = child;
            levels += 1;
        }
        assert_eq!(levels, 3);
    }

    #[test]
    fn object_identifiers_are_decoded() {
        // 1.2.840.113549.1.1.1
        let rsa = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
        assert_eq!(oid_to_string(&rsa).unwrap(), "1.2.840.113549.1.1.1");
        // 2.16.840.1.101.3.4.2.1
        let sha256 = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
        assert_eq!(oid_to_string(&sha256).unwrap(), "2.16.840.1.101.3.4.2.1");
        // 1.3.101.112
        assert_eq!(oid_to_string(&[0x2b, 0x65, 0x70]).unwrap(), "1.3.101.112");
        // 2.999 (first arc 2 allows a second arc of 40 or more)
        assert_eq!(oid_to_string(&[0x88, 0x37]).unwrap(), "2.999");
        assert!(oid_to_string(&[]).is_none());
        assert!(oid_to_string(&[0x2a, 0x86]).is_none());
        assert!(oid_to_string(&[0x2a, 0x80, 0x01]).is_none());
    }

    #[test]
    fn integer_sizes_ignore_leading_zeros() {
        assert_eq!(uint_bits(&[0x00, 0x80]), Some(8));
        assert_eq!(uint_bits(&[0x01, 0x00]), Some(9));
        assert_eq!(uint_bits(&[0x00]), Some(0));
        assert_eq!(uint_bits(&[0x7f]), Some(7));
        assert_eq!(uint_bits(&[0x80]), None);
        assert_eq!(uint_bits(&[]), None);
        let mut modulus = vec![0x00];
        modulus.extend(std::iter::repeat_n(0xff, 256));
        assert_eq!(uint_bits(&modulus), Some(2048));
    }

    #[test]
    fn high_tag_numbers_are_read() {
        // Context-specific, primitive, tag number 31, length 1.
        let (tlv, _) = parse(&[0x9f, 0x1f, 0x01, 0xaa], 4).unwrap();
        assert_eq!(tlv.class, 2);
        assert_eq!(tlv.number, 31);
        assert_eq!(tlv.content, &[0xaa]);
        // More than four groups is refused.
        assert!(parse(&[0x9f, 0x81, 0x81, 0x81, 0x81, 0x01, 0x00], 4).is_none());
    }

    #[test]
    fn an_algorithm_identifier_is_read_with_its_parameters() {
        // SEQUENCE { OID rsaEncryption, NULL }
        let der = [
            0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05,
            0x00,
        ];
        let (seq, _) = parse(&der, 4).unwrap();
        let alg = algorithm_identifier(&seq).unwrap();
        assert_eq!(alg.oid, "1.2.840.113549.1.1.1");
        assert!(alg.parameters.unwrap().is(tag::NULL));
    }

    #[test]
    fn a_prefix_cursor_reads_the_start_of_a_structure_cut_short() {
        // SEQUENCE (length 1000, only a few bytes present) {
        //   OID 1.2.840.113549.1.7.3, [0] (length 900) { INTEGER 0, ... } }
        let mut data = vec![0x30, 0x82, 0x03, 0xe8];
        data.extend([
            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x03,
        ]);
        data.extend([0xa0, 0x82, 0x03, 0x84]);
        data.extend([0x02, 0x01, 0x00]);
        data.extend([0x31, 0x82, 0x02, 0x00, 0xaa, 0xbb]);
        // The strict reader refuses the cut structure.
        assert!(parse(&data, 8).is_none());
        let mut top = Prefix::new(&data, 8);
        let (head, mut inside) = top.enter().unwrap();
        assert!(head.is(tag::SEQUENCE));
        assert_eq!(head.stated_len, Some(1000));
        assert_eq!(
            inside.next().unwrap().oid().unwrap(),
            "1.2.840.113549.1.7.3"
        );
        let (wrapper, mut content) = inside.enter().unwrap();
        assert!(wrapper.is_context(0));
        assert_eq!(content.take(tag::INTEGER).unwrap().uint(), Some(0));
        // The next element is cut short: it can be entered, not read whole.
        assert!(content.clone().next().is_none());
        let (set, _) = content.enter().unwrap();
        assert!(set.is(tag::SET));
        assert!(top.is_empty());
    }

    #[test]
    fn a_prefix_cursor_handles_indefinite_lengths_and_depth() {
        let ber = [0x30, 0x80, 0x02, 0x01, 0x07, 0x00, 0x00];
        let mut top = Prefix::new(&ber, 2);
        let (head, mut inside) = top.enter().unwrap();
        assert_eq!(head.stated_len, None);
        assert_eq!(inside.next().unwrap().uint(), Some(7));
        assert!(inside.is_empty());
        assert!(inside.next().is_none());
        let mut none = Prefix::new(&ber, 0);
        assert!(none.enter().is_none());
    }

    #[test]
    fn take_consumes_only_a_matching_element() {
        let der = [0x02, 0x01, 0x05, 0x04, 0x01, 0x41];
        let mut r = Reader::new(&der, 2);
        assert!(r.take(tag::OCTET_STRING).is_none());
        assert_eq!(r.take(tag::INTEGER).unwrap().uint(), Some(5));
        assert!(r.take_context(0).is_none());
        assert!(r.take(tag::OCTET_STRING).is_some());
        assert!(r.is_empty());
    }
}
